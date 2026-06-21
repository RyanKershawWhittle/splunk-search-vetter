#!/usr/bin/env python
"""Modular input entry point for the Search Vetter app.

Runs every `interval` seconds. Polls saved searches and dashboards via the
splunkd REST API, compares them against the `vetting_state` KV collection,
and for any new or modified objects:

  1. Runs the analyzer (bin/lib/analyzer.py).
  2. Writes one `finding` audit event per issue into _internal
     (sourcetype=search_vetter:audit, event_type=finding).
  3. Writes a `run_summary` audit event so admins can confirm health.

Email delivery is no longer the responsibility of this script. A saved
search inside the app (``[Search Vetter - Critical Findings]``) reads the
``event_type=finding severity=critical is_new=true`` events and uses
Splunk's built-in `action.email` alert action to notify owners. This keeps
the Python footprint pure-stdlib and avoids carrying SMTP credentials in
the modular-input stanza.

Strictly passive — never disables, edits, or quarantines user content.
"""
from __future__ import annotations

import json
import os
import sys
import time
import traceback

# Splunk drops splunklib on sys.path when running modular inputs through
# `splunk cmd`. For local pytest, callers add the SPLUNK_HOME/lib path
# themselves; the analyzer module is pure stdlib.
APP_BIN = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP_BIN)
sys.path.insert(0, os.path.join(APP_BIN, "lib"))

from splunklib.modularinput import Script, Scheme, Argument, Event  # noqa: E402

from lib.analyzer import (  # noqa: E402
    build_savedsearch_report,
    build_dashboard_report,
    savedsearch_checksum,
    dashboard_checksum,
    analyze_estate,
    SEVERITY_ORDER,
)
from lib.splunk_client import SplunkRestClient  # noqa: E402
from lib.state_store import StateStore  # noqa: E402


# ---------------------------------------------------------------------------
# Argument parsing helpers
# ---------------------------------------------------------------------------

def _as_bool(v, default=False) -> bool:
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _as_int(v, default: int) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _as_csv(v, default=None) -> list:
    if not v:
        return list(default or [])
    return [s.strip() for s in str(v).split(",") if s.strip()]


# ---------------------------------------------------------------------------
# Estate-stub + run-summary helpers (module-level so tests can import them
# without going through the splunklib-dependent SearchVetterInput class).
# ---------------------------------------------------------------------------


class _EstateStub:
    """Minimal Report-shaped object for cache-hit entries.

    analyze_estate only reads ``is_scheduled`` and ``cron_interval_seconds``,
    so a stub is enough — we avoid running the full rule engine on unchanged
    objects but still keep their cron metadata in the concurrency math.
    """
    __slots__ = ("is_scheduled", "cron_interval_seconds")

    def __init__(self, is_scheduled, cron_interval_seconds):
        self.is_scheduled = is_scheduled
        self.cron_interval_seconds = cron_interval_seconds


def _estate_stub_from_entry(entry: dict):
    """Build an _EstateStub from a /saved/searches REST entry."""
    from lib.analyzer import cron_to_interval_seconds  # local to avoid cycles
    content = (entry or {}).get("content") or {}
    is_scheduled = str(content.get("is_scheduled", "0")).lower() in ("1", "true")
    cron = content.get("cron_schedule") or ""
    interval = cron_to_interval_seconds(cron)
    return _EstateStub(is_scheduled, interval)


def build_run_summary(*, scanned, issues_total, actionable_total, skipped_adhoc,
                      scheduled_only, duration_secs, first_run_suppressed,
                      cache_hits, cache_misses, estate) -> dict:
    """Compose the run_summary JSON payload.

    Extracted to module level so test_v1_6_aggregate_and_cache.py can assert
    against it without instantiating SearchVetterInput (which requires
    splunklib).
    """
    return {
        "event_type": "run_summary",
        "objects_scanned": scanned,
        "issues_found": issues_total,
        "actionable_objects": actionable_total,
        "skipped_adhoc": skipped_adhoc,
        "scheduled_only": scheduled_only,
        "duration_secs": duration_secs,
        "first_run_suppressed": first_run_suppressed,
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "estate": {
            "scheduled_count": estate.scheduled_count,
            "dispatches_per_minute": estate.dispatches_per_minute,
            "sub_5m_count": estate.sub_5m_count,
            "cpu_count": estate.cpu_count,
            "concurrency_cap": estate.concurrency_cap,
        },
        "aggregate_findings": [
            {
                "code": i.code,
                "severity": i.severity,
                "category": i.category,
                "message": i.message,
            }
            for i in estate.issues
        ],
    }


# ---------------------------------------------------------------------------
# Modular input
# ---------------------------------------------------------------------------

class SearchVetterInput(Script):

    def get_scheme(self) -> Scheme:
        s = Scheme("Search Vetter")
        s.description = "Vets saved searches and dashboards for SPL anti-patterns."
        s.use_external_validation = False
        # IMPORTANT: must be False so splunkd honors the per-stanza `interval`
        # and relaunches the script on schedule. In single-instance mode
        # splunkd starts one persistent process and logs
        # 'Ignoring parameter "interval" for modular input "search_vetter"',
        # so the vetter only ever ran when (re)enabled. There is a single
        # stanza (main) and all aggregation happens per-stanza in _run_one,
        # so nothing depends on single-instance behavior.
        s.use_single_instance = False
        s.streaming_mode = Scheme.streaming_mode_xml

        for name, desc, required in [
            ("exclude_apps", "Apps to skip", False),
            ("severity_threshold", "Minimum severity to record as actionable (low|medium|high|critical)", False),
            ("suppress_first_run", "Skip findings on cold start", False),
            ("scheduled_only", "Skip ad-hoc saved searches (default true)", False),
            ("allow_surrounded_wildcards", "Treat *word* as acceptable (default true)", False),
            ("accelerated_indexes", "Comma-separated indexes with data-model acceleration", False),
            ("long_window_threshold_secs", "Window size threshold for LONG_TIME_WINDOW", False),
            ("window_overlap_multiplier", "Multiplier for WINDOW_FREQUENCY_MISMATCH", False),
            ("workload_management_enforced", "Suppress WILDCARD_INDEX when WLM caps broad-search runtime (default true)", False),
            ("max_objects_per_run", "Max objects to vet in one run", False),
            ("http_timeout_secs", "HTTP timeout in seconds", False),
            ("concurrency_risk_threshold",
             "Per-CPU multiplier for SEARCH_CONCURRENCY_RISK (default 4)", False),
            ("starvation_threshold",
             "Sub-5m scheduled-search count threshold for SCHEDULER_STARVATION (default 50)", False),
        ]:
            arg = Argument(name)
            arg.description = desc
            arg.required_on_create = required
            arg.data_type = Argument.data_type_string
            s.add_argument(arg)
        return s

    def stream_events(self, inputs, ew):
        for stanza_name, stanza in inputs.inputs.items():
            try:
                self._run_one(stanza_name, stanza, ew)
            except Exception:
                ew.log("ERROR", f"search_vetter failure in stanza {stanza_name}: {traceback.format_exc()}")

    # -- core run -----------------------------------------------------------

    def _run_one(self, stanza_name: str, stanza: dict, ew):
        started = time.time()
        session_key = self._input_definition.metadata["session_key"]
        splunkd_url = self._input_definition.metadata.get("server_uri", "https://127.0.0.1:8089")

        # Config
        exclude_apps = set(_as_csv(stanza.get("exclude_apps"), default=[
            "search", "launcher", "splunk_monitoring_console",
            "splunk_instrumentation", "SplunkForwarder", "SplunkLightForwarder",
            "search_vetter",
        ]))
        threshold = (stanza.get("severity_threshold") or "medium").lower()
        if threshold not in SEVERITY_ORDER:
            threshold = "medium"
        suppress_first_run = _as_bool(stanza.get("suppress_first_run"), default=True)
        max_objects = _as_int(stanza.get("max_objects_per_run"), 500)
        timeout = _as_int(stanza.get("http_timeout_secs"), 30)

        # v1.1.0 scoping and rule tuning
        scheduled_only = _as_bool(stanza.get("scheduled_only"), default=True)
        analyzer_kwargs = {
            "allow_surrounded_wildcards": _as_bool(
                stanza.get("allow_surrounded_wildcards"), default=True),
            "long_window_threshold_secs": _as_int(
                stanza.get("long_window_threshold_secs"), 86400),
            "window_overlap_multiplier": _as_int(
                stanza.get("window_overlap_multiplier"), 3),
            "accelerated_indexes": _as_csv(stanza.get("accelerated_indexes")),
            "workload_management_enforced": _as_bool(
                stanza.get("workload_management_enforced"), default=True),
        }

        # v1.6.0 aggregate-detector tunables.
        concurrency_risk_threshold = _as_int(
            stanza.get("concurrency_risk_threshold"), 4)
        starvation_threshold = _as_int(
            stanza.get("starvation_threshold"), 50)

        rest = SplunkRestClient(splunkd_url, session_key, timeout=timeout)
        state = StateStore(splunkd_url, session_key, timeout=timeout)
        first_run = suppress_first_run and state.is_empty()

        scanned = 0
        issues_total = 0
        actionable_total = 0
        skipped_adhoc = 0
        cache_hits = 0
        cache_misses = 0
        # Track reports for estate-level aggregate analysis. Cache hits are
        # NOT analyzed, but we still need their cron metadata for accurate
        # concurrency math — we synthesize a thin Report stand-in from the
        # current entry without invoking the rule engine.
        scheduled_for_estate = []

        for entry in rest.list_saved_searches():
            if scanned >= max_objects:
                break
            app = (entry.get("acl") or {}).get("app", "")
            if app in exclude_apps:
                continue
            content = entry.get("content") or {}
            if scheduled_only and str(content.get("is_scheduled", "0")).lower() not in ("1", "true"):
                skipped_adhoc += 1
                continue
            scanned += 1
            key = self._key_for(entry, "savedsearch")
            prior = state.get(key)
            current_hash = savedsearch_checksum(entry)
            if prior is not None and prior.get("checksum") == current_hash:
                # Content unchanged — skip rule execution entirely. Refresh
                # the last_vetted timestamp so the row doesn't look stale.
                cache_hits += 1
                self._touch_state(state, key, prior)
                scheduled_for_estate.append(_estate_stub_from_entry(entry))
                continue
            cache_misses += 1
            report = build_savedsearch_report(entry, **analyzer_kwargs)
            updated = content.get("updated", "")
            if self._handle_report(report, updated, state, ew, threshold, first_run, stanza_name):
                actionable_total += 1
            issues_total += len(report.issues)
            if report.is_scheduled and report.cron_interval_seconds:
                scheduled_for_estate.append(report)

        # Dashboards always run regardless of scheduled_only.
        dashboard_kwargs = {
            "allow_surrounded_wildcards": analyzer_kwargs["allow_surrounded_wildcards"],
        }
        for entry in rest.list_dashboards():
            if scanned >= max_objects:
                break
            app = (entry.get("acl") or {}).get("app", "")
            if app in exclude_apps:
                continue
            scanned += 1
            key = self._key_for(entry, "dashboard")
            prior = state.get(key)
            current_hash = dashboard_checksum(entry)
            if prior is not None and prior.get("checksum") == current_hash:
                cache_hits += 1
                self._touch_state(state, key, prior)
                continue
            cache_misses += 1
            report = build_dashboard_report(entry, **dashboard_kwargs)
            updated = (entry.get("content") or {}).get("updated", "")
            if self._handle_report(report, updated, state, ew, threshold, first_run, stanza_name):
                actionable_total += 1
            issues_total += len(report.issues)

        # Estate-level aggregate analysis: cross-search rules computed once
        # per run, emitted as finding events with kind=estate and surfaced in
        # the run_summary so admins can see them even without alert routing.
        estate = analyze_estate(
            scheduled_for_estate,
            concurrency_risk_threshold=concurrency_risk_threshold,
            starvation_threshold=starvation_threshold,
        )
        for issue in estate.issues:
            ev = Event()
            ev.stanza = stanza_name
            ev.sourcetype = "search_vetter:audit"
            ev.data = json.dumps({
                "event_type": "finding",
                "kind": "estate",
                "app": "",
                "owner": "",
                "name": "<estate>",
                "code": issue.code,
                "severity": issue.severity,
                "category": issue.category,
                "advisory": issue.advisory,
                "message": issue.message,
                "recommendation": issue.recommendation,
                "suggested_rewrite": issue.suggested_rewrite,
                "excerpt": issue.excerpt,
                "is_new": True,
                "is_changed": False,
                "first_run_suppressed": first_run,
            })
            ew.write_event(ev)

        # Run-summary event
        summary = Event()
        summary.stanza = stanza_name
        summary.sourcetype = "search_vetter:audit"
        summary.data = json.dumps(build_run_summary(
            scanned=scanned,
            issues_total=issues_total,
            actionable_total=actionable_total,
            skipped_adhoc=skipped_adhoc,
            scheduled_only=scheduled_only,
            duration_secs=round(time.time() - started, 3),
            first_run_suppressed=first_run,
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            estate=estate,
        ))
        ew.write_event(summary)

    # -- per-object pipeline ------------------------------------------------

    @staticmethod
    def _key_for(entry: dict, kind: str) -> str:
        acl = entry.get("acl") or {}
        return (f"{kind}::{acl.get('app', '')}::"
                f"{acl.get('owner', '')}::{entry.get('name', '')}")

    @staticmethod
    def _touch_state(state, key: str, prior: dict) -> None:
        """Refresh last_vetted on a cache-hit row without re-running rules."""
        row = {k: v for k, v in prior.items() if k != "_key"}
        row["last_vetted"] = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        state.upsert(key, row)

    def _handle_report(self, report, updated, state, ew, threshold, first_run, stanza_name) -> bool:
        """Write finding events into _internal. Returns True if report was actionable."""
        key = f"{report.kind}::{report.app}::{report.owner}::{report.name}"
        prior = state.get(key)
        is_new = prior is None
        is_changed = prior is not None and prior.get("checksum") != report.checksum

        # Always update state, even when no finding is actionable, so we don't
        # re-process unchanged content next interval.
        state.upsert(key, {
            "kind": report.kind,
            "app": report.app,
            "owner": report.owner,
            "name": report.name,
            "updated": updated,
            "last_vetted": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "checksum": report.checksum,
            "last_severity": report.top_severity,
            "last_issue_count": len(report.issues),
        })

        # Emit one finding event per issue. The saved-search alert in
        # default/savedsearches.conf reads these and triggers email delivery
        # via Splunk's built-in action.email.
        for issue in report.issues:
            ev = Event()
            ev.stanza = stanza_name
            ev.sourcetype = "search_vetter:audit"
            ev.data = json.dumps({
                "event_type": "finding",
                "kind": report.kind,
                "app": report.app,
                "owner": report.owner,
                "name": report.name,
                "code": issue.code,
                "severity": issue.severity,
                "category": issue.category,
                "advisory": issue.advisory,
                "message": issue.message,
                "recommendation": issue.recommendation,
                "suggested_rewrite": issue.suggested_rewrite,
                "excerpt": issue.excerpt,
                "cost_score": report.cost_score,
                "operational_risk": report.operational_risk,
                "is_new": is_new,
                "is_changed": is_changed,
                "first_run_suppressed": first_run,
            })
            ew.write_event(ev)

        if first_run:
            return False
        if not (is_new or is_changed):
            return False
        return report.is_actionable(threshold)


if __name__ == "__main__":
    sys.exit(SearchVetterInput().run(sys.argv))
