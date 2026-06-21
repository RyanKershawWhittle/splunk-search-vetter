# search_vetter — Passive SPL & Dashboard Vetter

A Splunk app that periodically scans newly created or modified **saved searches**
and **dashboards** for SPL anti-patterns, writes structured findings into
`_internal`, and lets Splunk's built-in alert email action notify owners. The
Splunk Admin team is CC'd on every notification.

> **Passive only.** This app never disables, edits, or quarantines user
> content. It analyzes, audits, and recommends — nothing more.

> **v1.3.0:** Email delivery has moved out of Python. Notifications are now
> driven entirely by the `Search Vetter - Critical Findings` saved search,
> which keys off the per-finding events the modular input writes. See
> *Architecture* below.

---

## What it catches

| Severity | Code | What |
|---|---|---|
| critical | `MISSING_INDEX` | Search has no `index=` filter |
| critical | `WILDCARD_INDEX` | `index=*` |
| high     | `LEADING_WILDCARD` | `*foo` or `field=*foo` |
| high     | `UNBOUNDED_TIME` | Scheduled search with no `earliest`/`latest` |
| high     | `HEAVY_TRANSACTION` | Use of `\| transaction` |
| high     | `REALTIME_SEARCH` | `rt-...` time bound |
| medium   | `HEAVY_JOIN` | Use of `\| join` |
| medium   | `HEAVY_DEDUP` | Use of `\| dedup` on large result sets |
| medium   | `HEAVY_APPEND` | Use of `\| append` |
| medium   | `HIGH_FREQ_CRON` | `* * * * *` or `*/[1-4] * * * *` |
| medium   | `TOO_MANY_INLINE_SEARCHES` | Dashboard with more than 6 inline `<search>` panels |
| low      | `DASHBOARD_PARSE_ERROR` | XML failed to parse |

Plus the v1.2 timing rules (`LONG_TIME_WINDOW`, `WINDOW_FREQUENCY_MISMATCH`,
`CRON_VS_DISPATCH_MISMATCH`, `NO_SUMMARY_INDEX_LARGE_WINDOW`,
`HEAVY_CMD_HIGH_FREQ`, `NO_TSTATS_ON_ACCEL_INDEX`, `FILTER_AFTER_TRANSFORM`,
`SORT_ZERO`, `MAP_USAGE`, `APPENDCOLS_USAGE`, `MVEXPAND_UNBOUNDED`,
`NESTED_SUBSEARCH`).

Each detection becomes an `Issue { code, severity, message, recommendation,
excerpt }`. The rollup score is a weighted sum
(`low=1, medium=3, high=7, critical=15`).

Critical findings (`MISSING_INDEX`, `WILDCARD_INDEX`) and `LEADING_WILDCARD`
are **disabled on ad-hoc SPL** by default — only scheduled saved searches
and dashboards are flagged.

---

## Architecture

```
   splunkd (every `interval` secs)
        │
        ▼
   bin/vet_searches.py  ── REST: /servicesNS/-/-/saved/searches
                        ── REST: /servicesNS/-/-/data/ui/views
                        │
                        ├─▶ bin/lib/analyzer.py     (regex + XML rules)
                        ├─▶ bin/lib/state_store.py  ◀── KV `vetting_state`
                        │
                        └─▶ stdout → _internal
                              sourcetype = search_vetter:audit
                              event_type = finding | run_summary

   ─────────────────────────────────────────────────────────────────────

   Splunk scheduler (every 10 minutes)
        │
        ▼
   [Search Vetter - Critical Findings]   ◀── default/savedsearches.conf
        │   index=_internal sourcetype=search_vetter:audit
        │   event_type=finding severity=critical is_new=true
        │
        └─▶ action.email
              to = $result.recipient$         (owner@company.com)
              cc = splunk-admins@company.com
              subject = [Splunk Vetter] CRITICAL: $result.name$
              format = html, sendresults = 1
```

The `vetting_state` KV collection tracks each object's `checksum` and
`updated` timestamp so unchanged content is never re-flagged. `is_new=true`
on a finding means the object was first seen this run — that flag is what
the alert keys on, so users only get one email per new critical issue.

Python carries **no SMTP code** as of v1.3.0. Splunk's built-in email
action handles delivery, which means:

- SMTP settings live in *Settings → Server settings → Email settings*,
  not in `inputs.conf` or `passwords.conf`.
- Splunk Cloud customers get email delivery without an outbound-allowlist
  ticket — Cloud relays mail itself.
- AppInspect surface area is smaller (no `smtplib` / `ssl` imports).

---

## Quick start (Splunk Enterprise on-prem, test environment)

1. **Copy the app:**

   ```bash
   cp -r search_vetter $SPLUNK_HOME/etc/apps/
   ```

2. **Configure Splunk's outbound email** — *Settings → Server settings →
   Email settings*. Set Mail host, From address, and TLS as required by
   your relay.

3. **(Optional) edit the alert recipient suffix** — by default the saved
   search uses `owner."@company.com"`. Open
   `default/savedsearches.conf` (or override in `local/savedsearches.conf`)
   and change the `eval recipient = ...` line plus the `action.email.cc`
   admin address.

4. **Restart Splunk:**

   ```bash
   $SPLUNK_HOME/bin/splunk restart
   ```

5. **Verify the modular input is registered:** *Settings → Data Inputs →
   Search Vetter*.

6. **Wait one interval** (default 10 minutes), then check:

   ```spl
   index=_internal sourcetype=search_vetter:audit | head 50
   ```

7. **Verify the alert is scheduled:** *Settings → Searches, reports and
   alerts → Search Vetter - Critical Findings*. The next-run time should
   tick forward on the `*/10 * * * *` cron.

---

## Splunk Cloud notes

- Run `splunk-appinspect inspect search_vetter.tar.gz --included-tags cloud`
  before uploading. The app is structured for Cloud compatibility (no
  `server.conf`/`web.conf`/`limits.conf`/`indexes.conf`, and no outbound
  SMTP code).
- Email is delivered by the Cloud stack's managed relay — no support
  ticket required to add an SMTP destination.
- Upload via Splunk Web (*Apps → Install app from file*) or ACS API.
- In a search head cluster, ship via the deployer;
  `use_single_instance = true` on the modular input keeps duplicate runs
  at bay, and the saved-search alert is replicated automatically.

---

## Running the unit tests

```bash
cd search_vetter
pip install pytest
pytest -v
```

Tests are stdlib-only and do not require a running Splunk.

---

## End-to-end email format check

The notification format is whatever Splunk's built-in `action.email`
renders — this app carries no email templating code. To verify the
output without waiting for a real critical finding to land naturally,
inject a synthetic one over HEC:

```powershell
$env:SPLUNK_HEC_URL   = "https://localhost:8088"
$env:SPLUNK_HEC_TOKEN = "<hec token with _internal access>"
.\scripts\inject_test_finding.ps1
```

Then either wait for the `*/10 * * * *` cron, or run *Searches → "Search
Vetter - Critical Findings" → Run* in Splunk Web. The email that lands
is exactly what production users will see.

---

## Configuration reference

See `README/inputs.conf.spec` for every supported modular-input stanza
key. The notification stanza is documented inline at the top of
`default/savedsearches.conf`.
