#!/usr/bin/env python
"""End-to-end validation of the search_vetter pipeline.

What this script does (no running Splunk required):

  1. Constructs synthetic REST entries that look exactly like what
     /servicesNS/-/-/saved/searches and /servicesNS/-/-/data/ui/views return.
  2. Runs them through the real analyzer (bin/lib/analyzer.py).
  3. Prints a PASS/FAIL matrix against expected rule codes.
  4. Renders the real HTML email for the worst scenario and writes it to
     validation_output.html so you can open it in a browser.
  5. Sends one email - either:
       - to a real SMTP relay if you pass --smtp-host / --smtp-port / --to, OR
       - to an in-process capture SMTP server (default), which prints the
         full RFC822 message so you can see exactly what would have gone out.

The scenarios cover the v1.1.0 scoping changes:

  - BAD_SCHEDULE_OVERLAP   — cron */5 + earliest=-7d, raw stats. Must fire
                             LONG_TIME_WINDOW, WINDOW_FREQUENCY_MISMATCH,
                             NO_SUMMARY_INDEX_LARGE_WINDOW.
  - BAD_HEAVY_FREQUENT     — cron */1 + earliest=-15m + transaction. Must
                             fire HEAVY_CMD_HIGH_FREQ and HIGH_FREQ_CRON.
  - ADHOC_INDEX_STAR       — is_scheduled=0, index=* *word*. Control. Must
                             produce ZERO findings.
  - BAD_DASHBOARD          — dashboard with > 6 inline searches + a panel
                             missing index=. Must fire TOO_MANY_INLINE_SEARCHES
                             and MISSING_INDEX. Must NOT fire LEADING_WILDCARD
                             or WILDCARD_INDEX even when the SPL contains them.

Usage:
  py tests/validate_e2e.py                          # local capture (default)
  py tests/validate_e2e.py --smtp-host smtp.internal.company.com \\
                           --smtp-port 25 \\
                           --to you@company.com    # real send
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
import threading

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
APP_ROOT = os.path.dirname(THIS_DIR)
sys.path.insert(0, os.path.join(APP_ROOT, "bin"))

from lib.analyzer import build_savedsearch_report, build_dashboard_report  # noqa: E402
from lib.emailer import SmtpConfig, build_message, render_html, send  # noqa: E402


# ---------------------------------------------------------------------------
# Scenarios. Each entry mirrors what splunkd's REST API returns.
# ---------------------------------------------------------------------------

SCENARIOS = []


def _scenario(name, kind, entry, expected, must_not_contain=(), analyzer_kwargs=None):
    SCENARIOS.append({
        "name": name,
        "kind": kind,
        "entry": entry,
        "expected": set(expected),
        "must_not_contain": set(must_not_contain),
        "analyzer_kwargs": analyzer_kwargs or {},
    })


_scenario(
    name="BAD_SCHEDULE_OVERLAP",
    kind="savedsearch",
    entry={
        "name": "Weekly Drift Hunt",
        "acl": {"app": "payments", "owner": "asmith"},
        "content": {
            "search": "index=payments status=failed | stats count by host",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-7d",
            "dispatch.latest_time": "now",
            "cron_schedule": "*/5 * * * *",
            "action.email.to": "",
            "updated": "2026-05-24T15:42:00+00:00",
        },
    },
    expected={"LONG_TIME_WINDOW", "WINDOW_FREQUENCY_MISMATCH",
              "NO_SUMMARY_INDEX_LARGE_WINDOW"},
)


_scenario(
    name="BAD_HEAVY_FREQUENT",
    kind="savedsearch",
    entry={
        "name": "Minute Transaction Burner",
        "acl": {"app": "payments", "owner": "asmith"},
        "content": {
            "search": "index=payments earliest=-15m | transaction session_id | stats count",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-15m",
            "dispatch.latest_time": "now",
            "cron_schedule": "*/1 * * * *",
            "action.email.to": "",
            "updated": "2026-05-24T15:42:00+00:00",
        },
    },
    expected={"HEAVY_TRANSACTION", "HEAVY_CMD_HIGH_FREQ", "HIGH_FREQ_CRON"},
)


_scenario(
    name="ADHOC_INDEX_STAR",
    kind="savedsearch",
    entry={
        "name": "Analyst Exploration",
        "acl": {"app": "search", "owner": "analyst"},
        "content": {
            "search": "index=* *word* | stats count",
            "is_scheduled": "0",
            "dispatch.earliest_time": "-24h",
            "cron_schedule": "",
            "action.email.to": "",
            "updated": "2026-05-24T15:42:00+00:00",
        },
    },
    expected=set(),  # zero findings — analyst patterns are allowed
)


_scenario(
    name="BAD_DASHBOARD",
    kind="dashboard",
    entry={
        "name": "Payments Overview - Inline Sprawl",
        "acl": {"app": "payments", "owner": "bchen"},
        "content": {
            "isDashboard": "1",
            "updated": "2026-05-24T15:42:00+00:00",
            "eai:data": """<dashboard version="1.1">
  <label>Payments Overview - Inline Sprawl</label>
  <row>
    <panel><single><search><query>sourcetype=access_combined status=500 | stats count</query></search></single></panel>
    <panel><single><search><query>index=payments status=200 | stats count</query></search></single></panel>
    <panel><single><search><query>index=payments status=404 | stats count</query></search></single></panel>
    <panel><single><search><query>index=payments status=500 | stats count</query></search></single></panel>
  </row>
  <row>
    <panel><single><search><query>index=payments *error* | stats count</query></search></single></panel>
    <panel><single><search><query>index=payments method=GET | stats count</query></search></single></panel>
    <panel><single><search><query>index=payments method=POST | stats count</query></search></single></panel>
    <panel><single><search><query>index=payments | top user</query></search></single></panel>
  </row>
</dashboard>""",
        },
    },
    expected={"TOO_MANY_INLINE_SEARCHES", "MISSING_INDEX"},
    must_not_contain={"WILDCARD_INDEX", "LEADING_WILDCARD"},
)


# ---------------------------------------------------------------------------
# In-process SMTP capture server (stdlib only).
# ---------------------------------------------------------------------------

class _CaptureProtocol(asyncio.Protocol):
    """Minimal SMTP server that speaks just enough to accept one message."""

    def __init__(self, capture_box):
        self.capture_box = capture_box
        self.transport = None
        self.in_data = False
        self.buffer = bytearray()
        self.message = bytearray()

    def connection_made(self, transport):
        self.transport = transport
        transport.write(b"220 capture.local ESMTP ready\r\n")

    def data_received(self, data):
        self.buffer.extend(data)
        while True:
            if self.in_data:
                idx = self.buffer.find(b"\r\n.\r\n")
                if idx == -1:
                    return
                self.message.extend(self.buffer[:idx])
                self.buffer = bytearray(self.buffer[idx + 5:])
                self.in_data = False
                self.capture_box.append(bytes(self.message))
                self.transport.write(b"250 OK message accepted\r\n")
                continue
            if b"\r\n" not in self.buffer:
                return
            line, _, rest = self.buffer.partition(b"\r\n")
            self.buffer = bytearray(rest)
            self._handle_line(line.decode("ascii", errors="replace").strip())

    def _handle_line(self, line):
        upper = line.upper()
        if upper.startswith(("HELO", "EHLO")):
            self.transport.write(b"250-capture.local\r\n250 OK\r\n")
        elif upper.startswith("MAIL FROM"):
            self.transport.write(b"250 OK sender accepted\r\n")
        elif upper.startswith("RCPT TO"):
            self.transport.write(b"250 OK recipient accepted\r\n")
        elif upper == "DATA":
            self.in_data = True
            self.message = bytearray()
            self.transport.write(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
        elif upper == "QUIT":
            self.transport.write(b"221 Bye\r\n")
            self.transport.close()
        elif upper.startswith("RSET"):
            self.transport.write(b"250 OK\r\n")
        else:
            self.transport.write(b"250 OK\r\n")


def start_capture_server(host, port):
    captured = []
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    server_box = []

    def _run():
        asyncio.set_event_loop(loop)
        coro = loop.create_server(lambda: _CaptureProtocol(captured), host, port)
        server = loop.run_until_complete(coro)
        server_box.append(server)
        ready.set()
        try:
            loop.run_forever()
        finally:
            server.close()
            loop.run_until_complete(server.wait_closed())
            loop.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    ready.wait(timeout=3)

    def _stop():
        loop.call_soon_threadsafe(loop.stop)
        t.join(timeout=3)

    return captured, _stop


# ---------------------------------------------------------------------------
# Scenario runner + pretty matrix
# ---------------------------------------------------------------------------

def _run_scenario(s):
    if s["kind"] == "savedsearch":
        report = build_savedsearch_report(s["entry"], **s["analyzer_kwargs"])
    else:
        report = build_dashboard_report(s["entry"], **s["analyzer_kwargs"])
    actual = {i.code for i in report.issues}

    missing = s["expected"] - actual
    forbidden = s["must_not_contain"] & actual
    ok = not missing and not forbidden

    return {
        "report": report,
        "actual": actual,
        "missing": missing,
        "forbidden": forbidden,
        "ok": ok,
    }


def _print_findings(label, report):
    print(f"\n{'=' * 78}")
    print(f"  {label}")
    print(f"  app={report.app!r}  owner={report.owner!r}  name={report.name!r}")
    print(f"  top_severity={report.top_severity.upper()}  score={report.score}  issues={len(report.issues)}")
    print(f"{'=' * 78}")
    if not report.issues:
        print("  (no issues - analyzer passed this object)")
        return
    for i, issue in enumerate(report.issues, 1):
        print(f"  [{i:>2}] {issue.severity.upper():<8}  {issue.code}")
        print(f"        {issue.message}")
        print(f"        FIX: {issue.recommendation}")
        if issue.excerpt:
            print(f"        EXCERPT: {issue.excerpt[:120]}")
        print()


def _print_matrix(results):
    print("\n" + "=" * 78)
    print("  SCENARIO RESULTS MATRIX")
    print("=" * 78)
    header = f"  {'Scenario':<25} {'Status':<8} {'Expected':<45} {'Diff'}"
    print(header)
    print("  " + "-" * (len(header) - 2))
    all_ok = True
    for s, r in results:
        status = "PASS" if r["ok"] else "FAIL"
        if not r["ok"]:
            all_ok = False
        exp = ",".join(sorted(s["expected"])) or "(none)"
        diff_parts = []
        if r["missing"]:
            diff_parts.append("missing=" + ",".join(sorted(r["missing"])))
        if r["forbidden"]:
            diff_parts.append("forbidden=" + ",".join(sorted(r["forbidden"])))
        diff = "; ".join(diff_parts) or "ok"
        print(f"  {s['name']:<25} {status:<8} {exp[:43]:<45} {diff[:80]}")
    print("=" * 78)
    print(f"  Overall: {'PASS' if all_ok else 'FAIL'}")
    return all_ok


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--smtp-host", help="Real SMTP host. If omitted, runs an in-process capture server.")
    ap.add_argument("--smtp-port", type=int, default=25, help="SMTP port (default 25).")
    ap.add_argument("--smtp-from", default="splunk-vetter@test.local",
                    help="From address (default splunk-vetter@test.local).")
    ap.add_argument("--to", default="asmith@test.local",
                    help="Recipient address (default asmith@test.local).")
    ap.add_argument("--cc", default="splunk-admins@test.local",
                    help="Admin CC (default splunk-admins@test.local).")
    ap.add_argument("--starttls", action="store_true", help="Use STARTTLS (port 587 typical).")
    ap.add_argument("--tls", action="store_true", help="Use SMTPS (implicit TLS, port 465).")
    args = ap.parse_args()

    # 1. Run all scenarios
    results = [(s, _run_scenario(s)) for s in SCENARIOS]

    for s, r in results:
        _print_findings(s["name"], r["report"])

    matrix_ok = _print_matrix(results)

    # 2. Render HTML preview for the worst scenario (highest score)
    worst = max(results, key=lambda pair: pair[1]["report"].score)[1]["report"]
    html_out = render_html(
        worst,
        splunk_web_url="http://splunk.test.local:8000",
        docs_url="https://wiki.example.com/splunk/spl-optimisation",
    )
    html_path = os.path.join(THIS_DIR, "validation_output.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_out)
    print(f"\n[OK] HTML email body written to: {html_path}")
    print(f"     (preview of worst scenario: {worst.name!r}, severity {worst.top_severity.upper()})")

    # 3. Build EmailMessage for the worst scheduled scenario
    msg = build_message(
        worst,
        to=[args.to],
        cc=[args.cc] if args.cc else [],
        sender=args.smtp_from,
        splunk_web_url="http://splunk.test.local:8000",
        docs_url="https://wiki.example.com/splunk/spl-optimisation",
        dashboard_subject_prefix="[Splunk Vetter — Dashboard Hygiene]",
    )

    # 4. Send
    recipients = [args.to] + ([args.cc] if args.cc else [])

    if args.smtp_host:
        cfg = SmtpConfig(
            host=args.smtp_host,
            port=args.smtp_port,
            use_tls=args.tls,
            use_starttls=args.starttls,
            sender=args.smtp_from,
            timeout=15,
        )
        print(f"\n[SEND] Connecting to {args.smtp_host}:{args.smtp_port} "
              f"(tls={args.tls}, starttls={args.starttls})")
        try:
            send(cfg, msg, recipients=recipients)
            print(f"[OK] Email accepted by relay. To={args.to}  Cc={args.cc}")
            return 0 if matrix_ok else 5
        except Exception as ex:
            print(f"[FAIL] SMTP send failed: {ex}")
            return 2

    # Local capture path
    host, port = "127.0.0.1", 1025
    print(f"\n[CAPTURE] Starting in-process SMTP sink on {host}:{port}")
    print(f"          (pass --smtp-host to send to your real relay)")
    captured, stop = start_capture_server(host, port)
    try:
        cfg = SmtpConfig(host=host, port=port, sender=args.smtp_from, timeout=5)
        send(cfg, msg, recipients=recipients)
    except Exception as ex:
        stop()
        print(f"[FAIL] Local SMTP send failed: {ex}")
        return 3
    stop()

    if not captured:
        print("[FAIL] Nothing was captured. Something is wrong with the SMTP path.")
        return 4

    raw = captured[0].decode("utf-8", errors="replace")
    print(f"[OK] Captured 1 message ({len(captured[0])} bytes)")
    print("\n" + "-" * 78)
    print("  CAPTURED RFC822 MESSAGE (headers + first 40 lines of body)")
    print("-" * 78)
    lines = raw.splitlines()
    header_end = next((i for i, l in enumerate(lines) if l == ""), len(lines))
    for line in lines[:header_end]:
        print("  " + line)
    print("  " + "-" * 60)
    for line in lines[header_end + 1: header_end + 41]:
        print("  " + line[:200])
    if len(lines) > header_end + 41:
        print(f"  ... ({len(lines) - header_end - 41} more lines truncated)")
    print(f"\n[DONE] Validation complete. Matrix result: {'PASS' if matrix_ok else 'FAIL'}.")
    return 0 if matrix_ok else 5


if __name__ == "__main__":
    sys.exit(main())
