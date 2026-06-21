[search_vetter://<name>]
* Modular input that periodically polls saved searches and dashboards across
* all apps, runs them through the SPL/XML analyzer, and emits finding events
* into _internal. Email notifications are produced by the "Search Vetter -
* Critical Findings" saved search (see default/savedsearches.conf), not by
* this input.

interval = <integer>
* How often (seconds) to poll the REST API. Default: 600 (10 minutes)

exclude_apps = <comma-separated string>
* Apps whose content should be skipped. Default: system apps + search_vetter itself.

severity_threshold = <string>
* Minimum severity at which a finding is considered "actionable". One of:
* low | medium | high | critical. Affects the run_summary tally only — the
* alert pipeline keys off the per-finding severity field.
* Default: medium

suppress_first_run = <boolean>
* If true and the KV state collection is empty, record a baseline without
* marking findings as actionable. Prevents day-one flooding. Default: true

scheduled_only = <boolean>
* If true (default), only saved searches with is_scheduled = 1 are vetted.
* Ad-hoc reports and on-demand searches are skipped entirely.

allow_surrounded_wildcards = <boolean>
* If true (default), `*word*` is treated as an accepted workplace pattern
* and does not fire LEADING_WILDCARD. Bare leading wildcards (`*word`)
* still fire on scheduled searches.

accelerated_indexes = <comma-separated string>
* Indexes that have data-model acceleration. Used by NO_TSTATS_ON_ACCEL_INDEX
* to nudge users from `| stats` to `| tstats` on those indexes.

long_window_threshold_secs = <integer>
* Window size (seconds) above which a scheduled search fires
* LONG_TIME_WINDOW. Default: 86400 (24h).

window_overlap_multiplier = <integer>
* WINDOW_FREQUENCY_MISMATCH fires when dispatch window exceeds cron
* interval by this multiplier. Default: 3.

workload_management_enforced = <boolean>
* If true (default), suppress WILDCARD_INDEX because Splunk Workload Management
* already caps index=* runtime. Set to false in environments without WLM.

max_objects_per_run = <integer>
* Hard cap per invocation. Default: 500

http_timeout_secs = <integer>
* Default: 30

concurrency_risk_threshold = <integer>
* Per-CPU multiplier for SEARCH_CONCURRENCY_RISK. Flags when estate-wide
* scheduled dispatch rate per minute exceeds cpu_count * this value. Default: 4

starvation_threshold = <integer>
* Count of sub-5-minute scheduled searches that triggers SCHEDULER_STARVATION
* on a single search head. Default: 50
