# Splunk Search Vetter

A passive Splunk app that continuously audits your **saved searches and dashboards** for SPL anti-patterns and scheduling cost problems. Findings are written as structured events and critical issues trigger email alerts via Splunk's built-in `action.email` — no Python SMTP code, no stored credentials.

> **Passive only.** This app never disables, edits, or quarantines user content. It analyses, audits, and recommends — nothing more.

---

## What it catches

| Severity | Code | Description |
|---|---|---|
| critical | `MISSING_INDEX` | Search has no `index=` filter — scans every index the role can read |
| critical | `WILDCARD_INDEX` | `index=*` on a scheduled search |
| high | `LEADING_WILDCARD` | `*foo` or `field=*foo` cannot use the index lexicon |
| high | `UNBOUNDED_TIME` | Scheduled search with no `earliest`/`latest` |
| high | `HEAVY_TRANSACTION` | `| transaction` — reconstructs events in memory |
| high | `REALTIME_SEARCH` | `rt-...` time bound holds a search slot indefinitely |
| high | `LONG_TIME_WINDOW` | Scheduled search scans more than 24h on every run |
| high | `WINDOW_FREQUENCY_MISMATCH` | Dispatch window much larger than the cron interval |
| high | `HEAVY_CMD_HIGH_FREQ` | Heavy command running more than once every 15 min |
| high | `MAP_USAGE` | `| map` issues a search per inbound row — unbounded multiplier |
| high | `APPENDCOLS_USAGE` | Columns joined by position, silently wrong on result-set drift |
| high | `OUTPUTLOOKUP_OVERWRITE` | `outputlookup` without `append=t` silently overwrites the table |
| high | `REX_MAX_MATCH_UNBOUNDED` | `rex max_match=0` extracts every match per event |
| high | `REX_REDOS_RISK` | `rex` pattern contains a catastrophic-backtracking shape |
| medium | `HEAVY_JOIN` | `| join` materialises both sets in memory, capped at 50 k rows |
| medium | `HEAVY_DEDUP` | `| dedup` memory-intensive and truncates silently |
| medium | `HEAVY_APPEND` | `| append` scans the dataset twice |
| medium | `HIGH_FREQ_CRON` | Schedule fires every minute or few minutes |
| medium | `TOO_MANY_INLINE_SEARCHES` | Dashboard with more than 6 independent inline searches |
| medium | `FILTER_AFTER_TRANSFORM` | Filter placed after a transforming command |
| medium | `SORT_ZERO` | `| sort 0` loads every row into search-head memory |
| medium | `MVEXPAND_UNBOUNDED` | `| mvexpand` with no `limit=` fans out unboundedly |
| medium | `NESTED_SUBSEARCH` | Subsearch nested inside another subsearch |
| medium | `STATS_BY_HIGH_CARDINALITY` | Aggregation groups by a near-unique field |
| medium | `EVENTSTATS_EARLY` | `eventstats` runs before any dataset reduction |
| medium | `UNCONSTRAINED_LOOKUP` | Lookup enriches the full set before filtering |
| low | `DASHBOARD_PARSE_ERROR` | Dashboard XML failed to parse |
| advisory | `NO_TSTATS_ON_ACCEL_INDEX` | Optimisation hint: `| tstats` available for this index |

**Estate-level (aggregate) detectors:**

| Code | Description |
|---|---|
| `SEARCH_CONCURRENCY_RISK` | Estate-wide dispatch rate exceeds the safe per-CPU cap |
| `SCHEDULER_STARVATION` | Too many sub-5-minute scheduled searches on one SHC member |

Every finding ships with a `suggested_rewrite` containing actionable SPL.

---

## Architecture

```
splunkd (every interval seconds)
     |
     v
bin/vet_searches.py -- REST: /servicesNS/-/-/saved/searches
                     -- REST: /servicesNS/-/-/data/ui/views
                     |
                     +-> bin/lib/analyzer.py     (rule engine - pure Python, no SDK)
                     +-> bin/lib/state_store.py  <-- KV Store: vetting_state
                     |
                     +-> stdout --> index=search_vetter_audit
                                       sourcetype=search_vetter:audit
                                       event_type=finding | run_summary

Splunk scheduler (every 10 minutes)
     |
     v
[Search Vetter - Critical Findings]  <-- default/savedsearches.conf
     | index=search_vetter_audit sourcetype=search_vetter:audit
     | event_type=finding severity=critical is_new=true
     |
     +-> action.email
           to   = splunk-team@your-org.com   (configure in savedsearches.conf)
           subj = [Splunk Vetter] Critical finding: <name> (owner: <owner>)
```

The `vetting_state` KV Store tracks each object's checksum so unchanged content is never re-analysed.
`is_new=true` means first seen this run — that flag drives the one-email-per-finding guarantee.

---

## Repo contents

| Directory | Purpose |
|---|---|
| `search_vetter/` | Splunk Enterprise app |
| `search_vetter_cloud/` | Splunk Cloud variant — AppInspect-ready (`--included-tags cloud`) |

---

## Quick start — Splunk Enterprise

1. Copy the app:
   ```bash
   cp -r search_vetter $SPLUNK_HOME/etc/apps/
   ```

2. Create the audit index (or point it to an existing one):
   ```ini
   [search_vetter_audit]
   homePath   = $SPLUNK_DB/search_vetter_audit/db
   coldPath   = $SPLUNK_DB/search_vetter_audit/colddb
   thawedPath = $SPLUNK_DB/search_vetter_audit/thaweddb
   ```
   To use a different index, update `index =` in `default/inputs.conf` and the `index=` references in `default/savedsearches.conf`.

3. Configure Splunk email: *Settings > Server settings > Email settings*.

4. Set the alert recipient in `local/savedsearches.conf`:
   ```ini
   [Search Vetter - Critical Findings]
   action.email.to = splunk-team@your-org.com
   ```

5. Restart Splunk and verify the input is registered:
   *Settings > Data Inputs > Search Vetter*

6. After one interval (default 10 min) check that events are landing:
   ```spl
   index=search_vetter_audit sourcetype=search_vetter:audit | head 20
   ```

---

## Quick start — Splunk Cloud

Use `search_vetter_cloud/`. Run AppInspect before uploading:
```bash
splunk-appinspect inspect search_vetter_cloud.tar.gz --included-tags cloud
```
Upload via Splunk Web (*Apps > Install app from file*) or the ACS API.
Email is delivered by the Cloud managed relay — no SMTP allowlist ticket required.

---

## Configuration reference

All tuning is in `default/inputs.conf` (override in `local/inputs.conf`):

| Key | Default | Description |
|---|---|---|
| `interval` | `600` | Seconds between vetting runs |
| `severity_threshold` | `medium` | Minimum severity to record as actionable |
| `suppress_first_run` | `true` | Skip findings on cold start — prevents day-one alert flood |
| `scheduled_only` | `true` | Skip ad-hoc analyst searches; dashboards are always scanned |
| `allow_surrounded_wildcards` | `true` | Treat `*word*` as acceptable |
| `accelerated_indexes` | `web,security,auth` | Indexes with data-model acceleration (for `NO_TSTATS_ON_ACCEL_INDEX`) |
| `workload_management_enforced` | `true` | Suppress `WILDCARD_INDEX` when WLM caps broad-search runtime |
| `long_window_threshold_secs` | `86400` | Seconds above which `LONG_TIME_WINDOW` fires |
| `window_overlap_multiplier` | `3` | Multiplier for `WINDOW_FREQUENCY_MISMATCH` |
| `max_objects_per_run` | `500` | Hard cap on objects vetted per interval |
| `concurrency_risk_threshold` | `4` | Per-CPU multiplier for `SEARCH_CONCURRENCY_RISK` |
| `starvation_threshold` | `50` | Sub-5-minute search count threshold for `SCHEDULER_STARVATION` |

Full spec: `README/inputs.conf.spec`.

---

## Running the tests

Tests are pure Python and do not require a running Splunk instance:
```bash
cd search_vetter
pip install pytest
pytest -v
```

---

## License

MIT
