"""SPL and dashboard XML anti-pattern detector.

Pure-Python, no Splunk SDK dependency, so the rules are easy to unit-test
outside Splunk. The caller (`vet_searches.py`) wraps these results with
REST metadata, KV state, and email delivery.

Scope (v1.2.0)
--------------
Vetting is centred on **scheduled** saved searches. Ad-hoc analyst queries
(including ``index=*`` and surrounded wildcards like ``*word*``) are NOT flagged
in this codebase's default configuration. The expensive rules below only
emit when ``is_scheduled=True``. Dashboards run with ``is_scheduled=False``
and get a deliberately small subset of hygiene rules.

Architecture
------------
1. ``AnalysisContext`` performs a single-pass parse of the SPL: quoted-string
   stripping, base-segment extraction, command tokenisation, index extraction
   and heavy-command lookup all happen once per search.
2. ``RULE_METADATA`` centralises severity, category, message templates, and
   recommendations for every rule code. Policy can be overridden by editing
   this table without touching rule logic.
3. ``RULES`` is a list of stateless ``(code, callable)`` pairs. Each callable
   takes an ``AnalysisContext`` and yields zero or more ``Issue`` objects.
4. A separate cost engine derives an operational-risk score from the same
   context, independent of how many findings fire. Scheduler / search-head /
   indexer pressure is what we ultimately care about.

False-positive discipline
-------------------------
This environment deliberately permits ``index=*`` and ``*word*`` and analyst
hunting SPL. Detectors must be conservatively gated. Rules that can fire on
exploratory ad-hoc SPL are restricted to ``is_scheduled=True``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field, asdict, fields as dc_fields
from functools import lru_cache
from typing import Callable, Iterable, Iterator, List, Optional, Sequence, Tuple


# Python 3.10+ supports dataclass slots. Older releases fall back to no-slots
# so the app keeps working on Splunk's bundled Python if it ever lags.
_DC_KW = {"slots": True} if sys.version_info >= (3, 10) else {}


SEVERITY_WEIGHT = {"low": 1, "medium": 3, "high": 7, "critical": 15}
SEVERITY_ORDER = ["low", "medium", "high", "critical"]

# Codes that describe scheduling/timing cost rather than SPL syntax.
# vet_searches.py / emailer.py use this to drive the "cost story" lead line.
TIMING_CODES = {
    "LONG_TIME_WINDOW",
    "WINDOW_FREQUENCY_MISMATCH",
    "CRON_VS_DISPATCH_MISMATCH",
    "NO_SUMMARY_INDEX_LARGE_WINDOW",
    "HEAVY_CMD_HIGH_FREQ",
}

OPERATIONAL_RISK_ORDER = ["minimal", "moderate", "elevated", "severe"]


# ---------------------------------------------------------------------------
# Public data classes
# ---------------------------------------------------------------------------

@dataclass(**_DC_KW)
class Issue:
    code: str
    severity: str  # low | medium | high | critical
    message: str
    recommendation: str
    excerpt: str = ""
    # Optional auto-remediation hint (preserves semantics where possible).
    suggested_rewrite: str = ""
    # Categorical tag from RULE_METADATA, useful for filtering/reporting.
    category: str = ""
    # Advisory findings are optimization recommendations only — they are NOT
    # governance findings. The deterministic engine excludes them from risk
    # scoring and actionability (see `_rollup` / `Report.is_actionable`), so
    # they never drive a warn/disable/escalate decision. They are still
    # emitted so the Claude remediation layer can surface them as suggestions.
    advisory: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(**_DC_KW)
class Report:
    kind: str  # savedsearch | dashboard
    app: str
    owner: str
    name: str
    spl: str = ""
    issues: List[Issue] = field(default_factory=list)
    score: int = 0
    top_severity: str = "low"
    checksum: str = ""
    # Scheduling metadata surfaced to the emailer for subject/lead lines.
    is_scheduled: bool = False
    cron_schedule: str = ""
    dispatch_earliest: str = ""
    dispatch_latest: str = ""
    window_seconds: Optional[int] = None
    cron_interval_seconds: Optional[int] = None
    # Operational cost (independent of issue count — see cost engine).
    cost_score: int = 0
    operational_risk: str = "minimal"

    def is_actionable(self, threshold: str) -> bool:
        if not self.issues:
            return False
        threshold_idx = SEVERITY_ORDER.index(threshold)
        # Advisory (optimization-only) findings never make a report actionable —
        # they are guidance for the Claude layer, not governance enforcement.
        return any(
            (not i.advisory) and SEVERITY_ORDER.index(i.severity) >= threshold_idx
            for i in self.issues
        )

    def has_timing_findings(self) -> bool:
        return any(i.code in TIMING_CODES for i in self.issues)


# ---------------------------------------------------------------------------
# Compiled regex catalog. Compiled once at module load.
# ---------------------------------------------------------------------------

_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')
_TRIPLE_BACKTICK_COMMENT = re.compile(r"```[\s\S]*?```")
_INDEX_KEYWORD = re.compile(r"\bindex\s*=\s*(\S+)", re.IGNORECASE)
# Splunk 9+ `index IN (a, b, c)` form — counts as an explicit index clause.
_INDEX_IN_KEYWORD = re.compile(r"\bindex\s+IN\s*\(([^)]+)\)", re.IGNORECASE)
_EARLIEST_IN_SPL = re.compile(r"\b(earliest|_index_earliest)\s*=", re.IGNORECASE)

# Generating commands that legitimately have NO `index=` clause. When the SPL
# begins with `| <cmd>` and <cmd> is in this set, MISSING_INDEX must not fire.
_GENERATING_COMMANDS = frozenset({
    "tstats", "mstats", "datamodel", "pivot", "from",
    "inputlookup", "inputcsv", "makeresults", "rest", "loadjob",
    "dbinspect", "metadata", "savedsearch", "union", "multisearch",
    "eventcount", "history",
})

# Strict leading-wildcard regexes (flag *word regardless of trailing star).
_LEADING_WILDCARD = re.compile(r"(?:^|[\s(])(\*\w+)")
_FIELD_LEADING_WILDCARD = re.compile(r"\b\w+\s*=\s*(\*\w+)")

# Relaxed leading-wildcard regexes that IGNORE surrounded forms like *word*.
_BARE_LEADING_WILDCARD = re.compile(r"(?:^|[\s(])(\*\w+)(?![\w*])")
_BARE_FIELD_LEADING_WILDCARD = re.compile(r"\b\w+\s*=\s*(\*\w+)(?![\w*])")

_SUMMARY_HINT = re.compile(
    r"\|\s*(collect|sistats|sitimechart|sichart|sitop|sirare|tstats|datamodel|summaryindex|mcollect)\b",
    re.IGNORECASE,
)
_TSTATS_USAGE = re.compile(r"\btstats\b", re.IGNORECASE)
_STATS_USAGE = re.compile(r"\|\s*stats\b", re.IGNORECASE)

_CRON_HIGH_FREQ = re.compile(r"^\s*(\*|\*/[1-4])\s+\*\s+\*\s+\*\s+\*\s*$")
_REALTIME_TIME = re.compile(r"\brt(-\d+[smhd])?\b", re.IGNORECASE)

# Macro invocation: `\`macro_name\`` or `\`macro_name(arg1, arg2)\``.
# Used to detect macro-only searches that legitimately have no `index=`
# clause visible (the macro expands to one at runtime).
_MACRO_INVOCATION = re.compile(r"`[A-Za-z_][\w]*(?:\([^)]*\))?`")

# Performance-risky rex patterns. `max_match=0` means unbounded extraction
# per event, which compounds on high-volume sourcetypes.
_REX_MAX_MATCH_ZERO = re.compile(r"\bmax_match\s*=\s*0\b", re.IGNORECASE)
# Catastrophic-backtracking heuristics — common ReDoS shapes.
_REX_REDOS_HINTS = re.compile(r"\((?:[^()]+)(?:\)\+|\)\*)\+|\(\.\*\)\+|\(\.\+\)\+")

# `lookup local=t` forces SH-local execution, bypassing indexer parallelism.
_LOOKUP_LOCAL = re.compile(r"\blocal\s*=\s*(?:t|true|1)\b", re.IGNORECASE)

# `outputlookup` without `append=t` silently overwrites the entire lookup
# table — a governance hazard on shared lookups.
_OUTPUTLOOKUP_NO_APPEND = re.compile(r"\bappend\s*=\s*(?:t|true|1)\b", re.IGNORECASE)

# Field-extraction commands used by EXCESSIVE_FIELD_EXTRACTION.
_FIELD_EXTRACTION_COMMANDS = frozenset({"rex", "extract", "kv", "xmlkv", "spath", "multikv"})

# Commands that should never appear in a scheduled search.
_FORBIDDEN_SCHEDULED_COMMANDS = frozenset({"delete", "crawl", "script"})

# Pipeline tokenisation. Split on `|` that is not inside `[...]` or quotes.
# We already strip quotes before tokenising, so we only have to track bracket
# depth here.
_COMMAND_NAME_RE = re.compile(r"^\s*([A-Za-z_][\w]*)")


# Heavy-command catalogue. Order matters only for tie-breaking in tests
# (they use sets), but stable iteration keeps audit events deterministic.
_HEAVY_COMMANDS: Tuple[Tuple[str, str], ...] = (
    ("transaction", "HEAVY_TRANSACTION"),
    ("join",        "HEAVY_JOIN"),
    ("dedup",       "HEAVY_DEDUP"),
    ("append",      "HEAVY_APPEND"),
    ("appendpipe",  "HEAVY_APPENDPIPE"),
    ("selfjoin",    "HEAVY_SELFJOIN"),
)
_HEAVY_CMD_TO_CODE = dict(_HEAVY_COMMANDS)
_HEAVY_CODES = {code for _, code in _HEAVY_COMMANDS}

# Transforming / aggregating commands. Used by the pipeline-order rule.
# `eventstats`/`streamstats` are deliberately EXCLUDED — they are commonly
# followed by `| where` to filter on a derived statistic, which is legitimate.
_TRANSFORMING_COMMANDS = frozenset({
    "stats", "sistats",
    "chart", "sichart",
    "timechart", "sitimechart",
    "top", "sitop",
    "rare", "sirare",
    "transaction",
    "tstats",
    "table",
})

# Commands that act as a literal-term filter step after data has been
# transformed. `where` is INTENTIONALLY EXCLUDED — `| stats count by x |
# where count > 100` is the only way to filter on a derived statistic.
_FILTER_COMMANDS = frozenset({"search", "regex"})

# ---- v1.7.0 ordering / cardinality helpers --------------------------------

# Commands that meaningfully reduce or aggregate the result set. Used by the
# ordering rules (EVENTSTATS_EARLY, UNCONSTRAINED_LOOKUP, dedup escalation) to
# decide whether reduction has already happened at a given pipeline position.
_REDUCTION_COMMANDS = frozenset({
    "stats", "tstats", "sistats", "mstats",
    "chart", "sichart", "timechart", "sitimechart",
    "top", "sitop", "rare", "sirare",
    "dedup", "head", "where", "search", "regex", "table", "fields",
})

# Stats-family commands whose `by` clause is inspected for high-cardinality
# grouping. `eventstats`/`streamstats` included — grouping by an id there is
# just as memory-heavy.
_STATS_FAMILY_COMMANDS = frozenset({
    "stats", "sistats", "eventstats", "streamstats",
    "chart", "sichart", "timechart", "sitimechart",
})

# High-cardinality field detection. Exact names plus suffix/substring shapes
# that almost always denote a near-unique value per event.
_HIGH_CARD_EXACT = frozenset({
    "_raw", "_time", "_cd", "_indextime", "_bkt", "punct",
    "uri", "uri_path", "uri_query", "url", "user_agent", "useragent",
    "cookie", "referer", "message", "msg",
})
_HIGH_CARD_SUFFIXES = ("_id", "_uuid", "_guid", "uuid", "guid")
_HIGH_CARD_SUBSTR = ("session", "trace", "request", "correlation", "transaction")
# `values(*)` / `list(*)` — star aggregation pulls every field into memory.
_STAR_AGG = re.compile(r"\b(?:values|list|earliest|latest|first|last)\s*\(\s*\*\s*\)", re.IGNORECASE)
# `by` clause extractor for the stats family.
_BY_CLAUSE = re.compile(r"\bby\b(.+)$", re.IGNORECASE | re.DOTALL)


# ---------------------------------------------------------------------------
# Rule metadata registry — single source of truth for severity/category/text.
# ---------------------------------------------------------------------------

RULE_METADATA = {
    "MISSING_INDEX": dict(
        severity="critical", category="indexer_pressure",
        message="No `index=` filter found in the base search.",
        recommendation=(
            "Always start with `index=<name>`. Searches without an index scan every index "
            "the user can read and can saturate indexer I/O."
        ),
        rewrite="index=<your_index> {excerpt}",
    ),
    "WILDCARD_INDEX": dict(
        severity="critical", category="indexer_pressure",
        message="Scheduled search uses `index=*` - every run scans every index the role can read.",
        recommendation=(
            "Replace `index=*` with the specific index name(s). If you genuinely need several, "
            "use `(index=a OR index=b OR index=c)`. NB: in environments where Workload "
            "Management caps `index=*` runtime, this is policy-enforced - but the rewrite "
            "still saves indexer cycles."
        ),
        rewrite="(index=<primary> OR index=<secondary>) ...rest of search...",
    ),
    "LEADING_WILDCARD": dict(
        severity="medium", category="indexer_pressure",
        message="Leading wildcard term `{term}` cannot use the index lexicon.",
        recommendation=(
            "Anchor the term: prefer `foo*` (trailing) or `*foo*` (surrounded - accepted here). "
            "For scheduled jobs, extract the field and filter post-pipe if you must."
        ),
        rewrite="... {term_trailing}* ...   # or:  ... | where like(<field>, \"%{term_inner}%\")",
    ),
    "UNBOUNDED_TIME": dict(
        severity="high", category="scheduler_protection",
        message="Scheduled search has no `earliest`/`latest` (runs over All Time).",
        recommendation=(
            "Set both `dispatch.earliest_time` and `dispatch.latest_time` in savedsearches.conf, "
            "AND add `earliest=` / `latest=` to the SPL itself so they cannot drift apart."
        ),
        rewrite="earliest=-15m latest=now ...rest of search...   # + set dispatch.earliest_time=-15m / dispatch.latest_time=now",
    ),
    "HEAVY_TRANSACTION": dict(
        severity="high", category="search_head_risk",
        message="`transaction` reconstructs events in memory and is one of the most expensive SPL commands.",
        recommendation=(
            "Use `stats` with `earliest()`/`latest()`/`range()` by a grouping field. Only keep "
            "`transaction` when you genuinely need event ordering or per-transaction "
            "maxpause/maxspan semantics that `stats` cannot express."
        ),
    ),
    "HEAVY_JOIN": dict(
        severity="medium", category="search_head_risk",
        message="`join` materializes both result sets in memory and is capped at 50,000 rows on the subsearch by default.",
        recommendation=(
            "Use `stats` with multiple `eval`s or a `lookup` to enrich the main result set instead. "
            "For two indexes, `| stats values(...) by key` typically replaces `join`."
        ),
    ),
    "HEAVY_DEDUP": dict(
        severity="low", category="search_head_risk",
        message="`dedup` is memory-intensive on large result sets and silently truncates if memory limits are hit.",
        recommendation=(
            "Replace `| dedup field` with `| stats latest(*) as * by field` or "
            "`| stats values(field) by ...`."
        ),
    ),
    "HEAVY_APPEND": dict(
        severity="medium", category="search_head_risk",
        message="`append` scans the entire dataset twice and is subject to subsearch limits.",
        recommendation=(
            "Use `| union` on tstats-friendly searches, or restructure with "
            "`eventstats`/`streamstats`."
        ),
    ),
    "HIGH_FREQ_CRON": dict(
        severity="medium", category="scheduler_protection",
        message="Schedule `{cron}` runs every minute (or every few minutes).",
        recommendation=(
            "Use 5-minute granularity at minimum (`*/5 * * * *`). For aggregations, prefer "
            "summary indexing or accelerated data models over re-scanning raw events at "
            "high frequency."
        ),
        rewrite="cron_schedule = */5 * * * *   # in savedsearches.conf, plus dispatch.earliest_time=-5m",
    ),
    "REALTIME_SEARCH": dict(
        severity="high", category="scheduler_protection",
        message="Real-time search detected (`rt`-prefixed time bound).",
        recommendation=(
            "Convert to a short scheduled window (`*/1 * * * *` or `*/5 * * * *`). Real-time "
            "searches hold a search slot indefinitely and are a leading cause of search head "
            "pressure."
        ),
        rewrite="cron_schedule = */1 * * * *\\ndispatch.earliest_time = -1m\\ndispatch.latest_time = now",
    ),
    "LONG_TIME_WINDOW": dict(
        severity="high", category="scheduler_protection",
        message="Scheduled search covers a {window} window every run (threshold is {threshold}).",
        recommendation=(
            "Long windows on a schedule mean every run re-scans days of data. Move heavy "
            "aggregation to summary indexing, an accelerated data model, or `tstats` - then "
            "have this search read the summary."
        ),
        rewrite="# Step 1: daily roll-up search (writes to summary index):\\n  index=<src> earliest=-1d@d latest=@d | sistats count by <fields> | collect index=summary_<name>\\n# Step 2: this search becomes:\\n  index=summary_<name> earliest={window_ago} | stats sum(count) by <fields>",
    ),
    "WINDOW_FREQUENCY_MISMATCH": dict(
        severity="high", category="scheduler_protection",
        message=(
            "Search runs every {interval} but scans the last {window} - roughly {overlap}x "
            "overlap between consecutive runs."
        ),
        recommendation=(
            "Either widen the cron interval so the window is covered once, or shrink the "
            "earliest bound. For dashboards built off this, prefer summary indexing."
        ),
        rewrite="dispatch.earliest_time = -{interval}   # match the cron interval ({interval})",
    ),
    "CRON_VS_DISPATCH_MISMATCH": dict(
        severity="medium", category="scheduler_protection",
        message=(
            "Schedule fires every {interval} but only looks at the last {window} - data "
            "between runs is silently dropped."
        ),
        recommendation=(
            "Align the dispatch window with the cron interval (window >= interval), or move "
            "to summary indexing so no events are missed."
        ),
        rewrite="dispatch.earliest_time = -{interval}   # widen window to >= cron interval",
    ),
    "NO_SUMMARY_INDEX_LARGE_WINDOW": dict(
        severity="medium", category="indexer_pressure",
        message=(
            "Window is {window} but the SPL does not use `tstats`, `datamodel`, `collect`, "
            "`sistats`, or a summary index."
        ),
        recommendation=(
            "For windows over 7 days, repeated full scans are wasteful. Pre-aggregate into a "
            "summary index, an accelerated data model, or use `tstats` against indexed fields."
        ),
    ),
    "NO_TSTATS_ON_ACCEL_INDEX": dict(
        severity="low", category="optimization", advisory=True,
        message=(
            "Index `{indexes}` has data-model acceleration available, but the search uses "
            "`| stats` against raw events."
        ),
        recommendation=(
            "Optimization only (not a governance finding): `| tstats ... FROM datamodel:<model>` "
            "can give an order-of-magnitude speed-up on accelerated indexes. Many valid searches "
            "intentionally read raw events, so this is advisory and does not affect risk scoring."
        ),
    ),
    "HEAVY_CMD_HIGH_FREQ": dict(
        severity="high", category="search_head_risk",
        message=(
            "Heavy command(s) {commands} run every {interval} - this is what melts search heads."
        ),
        recommendation=(
            "Either eliminate the heavy command (`stats` instead of `transaction`/`dedup`, "
            "`lookup` instead of `join`) or widen the schedule to 15 minutes or more."
        ),
        rewrite="cron_schedule = */15 * * * *   # widen to 15-minute interval; also see per-command rewrites for {commands}",
    ),
    # ---- v1.2.0 additions ------------------------------------------------
    "FILTER_AFTER_TRANSFORM": dict(
        severity="medium", category="indexer_pressure",
        message=(
            "Filter command (`{filter_cmd}`) appears AFTER transforming command "
            "(`{transform_cmd}`) - filtering should happen first."
        ),
        recommendation=(
            "Move the `search`/`where` clause before `{transform_cmd}` so the indexers do the "
            "filtering, not the search head. Example:  "
            "`index=foo error | transaction user`  not  `index=foo | transaction user | search error`."
        ),
        rewrite="index=<idx> <filter terms> | {transform_cmd} ...   # filter BEFORE {transform_cmd}, not after",
    ),
    "SORT_ZERO": dict(
        severity="medium", category="search_head_risk",
        message="`| sort 0` is unbounded - it loads every row into memory on the search head.",
        recommendation=(
            "Provide an explicit limit: `| sort 1000 - _time` (or whatever fits). `sort 0` "
            "with a large result set is a search-head OOM vector."
        ),
        rewrite="| sort 1000 - _time",
    ),
    "MAP_USAGE": dict(
        severity="high", category="search_head_risk",
        message="`| map` issues a fresh search per inbound row - the multiplier is unbounded.",
        recommendation=(
            "Replace with a `lookup`, a subsearch + `stats`, or a `join`/`union`. `map` is one "
            "of the most expensive operations on a search head and is rarely the right answer "
            "in a scheduled context."
        ),
        rewrite="| lookup <table> <key> OUTPUT <fields>   # or:  | join <key> [search index=<idx> ...]",
    ),
    "APPENDCOLS_USAGE": dict(
        severity="high", category="search_head_risk",
        message="`| appendcols` adds columns by position, not by key - silently wrong on result-set drift.",
        recommendation=(
            "Use `| join key [...]` or `| stats values(...) by key` so rows are matched by key. "
            "`appendcols` is correct only when both result sets are guaranteed identical length "
            "and order."
        ),
        rewrite="| join <key> [search index=<idx> ... | fields <key>, <new_columns>]",
    ),
    "MVEXPAND_UNBOUNDED": dict(
        severity="medium", category="search_head_risk",
        message="`| mvexpand` with no `limit=` can fan out a single row into thousands.",
        recommendation=(
            "Either add `limit=N` to cap the expansion, or pre-filter the multi-value field. "
            "Unbounded `mvexpand` on a high-cardinality field is a quiet way to OOM."
        ),
        rewrite="| mvexpand <field> limit=100",
    ),
    "NESTED_SUBSEARCH": dict(
        severity="medium", category="search_head_risk",
        message="Subsearch nested inside another subsearch - each level multiplies the wait.",
        recommendation=(
            "Flatten with `lookup` or two passes via summary indexing. Splunk evaluates "
            "subsearches serially and caps each level at 50k rows."
        ),
        rewrite="# Precompute the inner subsearch as a lookup table, then:\\n  index=<idx> [| inputlookup <precomputed>.csv | fields <key>] | ...",
    ),
    "DASHBOARD_PARSE_ERROR": dict(
        severity="low", category="dashboard_hygiene",
        message="Dashboard XML failed to parse: {error}",
        recommendation="Open the dashboard source in Splunk Web and validate the XML structure.",
        rewrite="# Validate locally:  xmllint --noout dashboard.xml   # or paste into Splunk Web > Dashboards > Edit Source",
    ),
    "TOO_MANY_INLINE_SEARCHES": dict(
        severity="medium", category="dashboard_hygiene",
        message="Dashboard has {count} inline searches (each dispatches independently).",
        recommendation=(
            "Consolidate to a single `<search id='base'>` then add panels with "
            "`<search base='base'>` post-process clauses. Keep inline searches under {limit}."
        ),
        rewrite="<search id=\"base\"><query>index=&lt;idx&gt; earliest=-15m</query></search>\\n<panel><table><search base=\"base\"><query>| stats count by host</query></search></table></panel>",
    ),
    "DUPLICATE_PANEL_SEARCHES": dict(
        severity="medium", category="dashboard_hygiene",
        message="{count} panels run an identical search - each one is a separate dispatch.",
        recommendation=(
            "Promote the duplicated query to a base `<search id='...'>` and reference it via "
            "`<search base='...'>` in each panel."
        ),
        rewrite="<search id=\"shared\"><query>{excerpt}</query></search>\\n  ...then in each panel:  <search base=\"shared\"><query>| stats ...</query></search>",
    ),
    "REPEATED_RAW_INDEX_SCAN": dict(
        severity="medium", category="dashboard_hygiene",
        message="{count} panels independently scan `index={index}` - same index, no shared base.",
        recommendation=(
            "Define one base search over `index={index}` with a sensible window, then have "
            "the panels post-process it."
        ),
        rewrite="<search id=\"base_{index}\"><query>index={index} earliest=-15m</query></search>\\n  ...then each panel:  <search base=\"base_{index}\"><query>| stats count by host</query></search>",
    ),
    # ---- v1.5.0 additions: heavy commands & enterprise rules -----------
    "HEAVY_APPENDPIPE": dict(
        severity="medium", category="search_head_risk",
        message="`appendpipe` runs its subpipeline against the entire result set in memory.",
        recommendation=(
            "Use `eventstats` or `streamstats` to compute aggregates inline, or rewrite the "
            "search with `stats values()` so you don't need a second pass over the data."
        ),
        rewrite="| eventstats <agg> as <field>   # instead of | appendpipe [stats ...]",
    ),
    "HEAVY_SELFJOIN": dict(
        severity="medium", category="search_head_risk",
        message="`selfjoin` materializes both sides of the result set in memory.",
        recommendation=(
            "Use `stats values()` or `eventstats` keyed on the join field instead. `selfjoin` "
            "is rarely the right choice and has the same 50k-row subsearch cap as `join`."
        ),
        rewrite="| stats values(<field1>) values(<field2>) by <join_key>",
    ),
    "REX_MAX_MATCH_UNBOUNDED": dict(
        severity="high", category="search_head_risk",
        message="`rex max_match=0` extracts every match per event - unbounded by design.",
        recommendation=(
            "Set an explicit cap (`max_match=10`) or restructure with `mvexpand` after a "
            "bounded extraction. On a high-volume sourcetype this can multiply CPU 100x."
        ),
        rewrite="| rex max_match=10 \"<pattern>\"   # cap the per-event matches",
    ),
    "REX_REDOS_RISK": dict(
        severity="high", category="search_head_risk",
        message="`rex` pattern contains a catastrophic-backtracking shape (e.g. `(.*)+`, `(.+)+`).",
        recommendation=(
            "Rewrite without nested unbounded quantifiers. Prefer possessive/atomic groups, "
            "non-greedy matchers, or pre-anchored patterns. ReDoS shapes can hang an entire "
            "search-head pipeline on a single pathological event."
        ),
        rewrite="| rex \"<anchored, non-greedy pattern>\"   # avoid (.*)+/.+)+ nesting",
    ),
    "EXPENSIVE_LOOKUP_LOCAL": dict(
        severity="medium", category="indexer_pressure",
        message="`lookup local=t` forces search-head-local execution, bypassing indexer parallelism.",
        recommendation=(
            "Remove `local=t` unless the lookup is genuinely SH-only (e.g. modifies session "
            "state). Indexer-side execution scales linearly with peer count."
        ),
        rewrite="| lookup <table> <key> OUTPUT <fields>   # drop local=t for indexer-side exec",
    ),
    "EXCESSIVE_FIELD_EXTRACTION": dict(
        severity="medium", category="search_head_risk",
        message="Search chains {count} field-extraction commands (`rex`/`extract`/`spath`/`kv`).",
        recommendation=(
            "Define recurring extractions as field aliases or calculated fields in `props.conf` "
            "so they happen once at search time, not on every event in every search."
        ),
        rewrite="# In props.conf:  [<sourcetype>]\\n  EXTRACT-<name> = <regex>\\n# Then remove the inline rex commands.",
    ),
    "OUTPUTLOOKUP_OVERWRITE": dict(
        severity="high", category="governance",
        message="`outputlookup` without `append=t` silently overwrites the entire lookup table.",
        recommendation=(
            "Add `append=t` if you intend to extend the table. If overwrite is intentional, "
            "add a comment in the SPL noting the intent so future readers don't get burned."
        ),
        rewrite="| outputlookup append=t <table>.csv   # or document the overwrite intent",
    ),
    "DELETE_COMMAND": dict(
        severity="critical", category="governance",
        message="`| delete` deletes events from the index - never appropriate in a scheduled search.",
        recommendation=(
            "Remove the `delete` command. Index-data retention should be managed via "
            "`indexes.conf` (frozenTimePeriodInSecs), not ad-hoc deletes from a scheduled job."
        ),
        rewrite="# Configure retention in indexes.conf instead:\\n  [<index>]\\n  frozenTimePeriodInSecs = <seconds>",
    ),
    "SCRIPT_COMMAND": dict(
        severity="high", category="governance",
        message="`| script` runs a custom external command - untrusted code in a scheduled context.",
        recommendation=(
            "Replace with a sanctioned `| rex`, `| eval`, or a vetted custom-search-command "
            "app. Custom `script` commands bypass Splunk's command sandbox."
        ),
        rewrite="# Use a vetted SPL command instead, or wrap the logic in a custom-search-command app.",
    ),
    "CRAWL_COMMAND": dict(
        severity="high", category="governance",
        message="`| crawl` is deprecated and triggers indexer-side filesystem walks.",
        recommendation=(
            "Migrate to monitored inputs (`inputs.conf [monitor://...]`) or HEC. `crawl` "
            "is no longer supported on modern Splunk releases and produces unpredictable load."
        ),
        rewrite="# Configure monitored inputs in inputs.conf:\\n  [monitor:///path/to/logs]\\n  index = <idx>",
    ),
    "SUBSEARCH_NO_BOUND": dict(
        severity="medium", category="search_head_risk",
        message="Subsearch has no explicit `head N`, `| stats`, or `| dedup` to bound its output.",
        recommendation=(
            "Splunk silently truncates subsearches at 50,000 rows (`maxout`) and 60 seconds "
            "(`maxtime`). Add `| head <N>` or `| stats values(...)` to make the cap explicit "
            "and visible to future readers."
        ),
        rewrite="[search index=<idx> ... | head 10000 | fields <key>]   # explicit bound",
    ),
    "MACRO_OPAQUE": dict(
        severity="low", category="search_head_risk",
        message="Search is macro-only - rules that need to see the expanded SPL are skipped.",
        recommendation=(
            "Resolve macros via REST (`/servicesNS/-/-/admin/macros/`) before vetting, or "
            "inline the macro body during development. Macro-only searches are passed through "
            "without deep analysis."
        ),
    ),
    # ---- v1.7.0 additions: cardinality / ordering rules ------------------
    "STATS_BY_HIGH_CARDINALITY": dict(
        severity="medium", category="search_head_risk",
        message=(
            "Aggregation groups by a high-cardinality field ({fields}) - one row per "
            "distinct value is held on the search head."
        ),
        recommendation=(
            "Group by a low-cardinality field, or pre-aggregate. Avoid `by _raw`, "
            "`by <id>`/`by session_id`, and `values(*)`/`list(*)` star aggregations - "
            "they can hold millions of rows in search-head memory and OOM the search."
        ),
        rewrite="| stats count by <low_cardinality_field>   # avoid by _raw / *_id / session_id; avoid values(*)",
    ),
    "EVENTSTATS_EARLY": dict(
        severity="medium", category="search_head_risk",
        message=(
            "`eventstats` runs before any dataset reduction - it centralizes every "
            "event on the search head before filtering."
        ),
        recommendation=(
            "Filter or aggregate first (`where`/`search`/`stats`/`dedup`), then run "
            "`eventstats` over the reduced set. `eventstats` always pulls results to the "
            "search head, so the earlier it runs the more it costs."
        ),
        rewrite="index=<idx> <filter terms> | where <reduce> | eventstats <agg> as <field>",
    ),
    "UNCONSTRAINED_LOOKUP": dict(
        severity="medium", category="search_head_risk",
        message=(
            "`lookup` enriches the full result set before it is reduced - enrichment "
            "should happen after filtering."
        ),
        recommendation=(
            "Move the `lookup` after the `where`/`search`/`stats` that shrinks the result "
            "set, so the lookup runs over fewer rows. Enriching pre-reduction multiplies "
            "the lookup cost by every event you were about to discard."
        ),
        rewrite="index=<idx> <filter terms> | stats ... | lookup <table> <key> OUTPUT <fields>   # enrich AFTER reduction",
    ),
    # ---- v1.7.0 additions: dashboard governance rules --------------------
    "BASE_SEARCH_NOT_USED": dict(
        severity="medium", category="dashboard_hygiene",
        message=(
            "{count} panels run nearly-identical searches over `{base}` instead of a "
            "shared base search."
        ),
        recommendation=(
            "Promote the common data-fetch to a single `<search id='base'>` and have "
            "each panel post-process it with `<search base='base'>`. Near-duplicate "
            "panel searches each dispatch independently and re-scan the same data."
        ),
        rewrite="<search id=\"base\"><query>{base} earliest=-15m</query></search>\\n  ...then each panel:  <search base=\"base\"><query>| stats ...</query></search>",
    ),
    "EXCESSIVE_PANEL_COUNT": dict(
        severity="medium", category="dashboard_hygiene",
        message="Dashboard has {count} panels (threshold {threshold}).",
        recommendation=(
            "Large dashboards dispatch many searches and are slow to render. Split into "
            "focused dashboards, collapse panels behind tabs/drilldowns, or drive panels "
            "from a shared base search."
        ),
    ),
    "HEAVY_PANEL_SEARCH": dict(
        severity="medium", category="dashboard_hygiene",
        message="Panel search(es) use expensive command(s) {commands} that slow dashboard load.",
        recommendation=(
            "Replace `transaction`/`join` with `stats`, `map`/`appendcols` with `lookup` "
            "or keyed `join`, and give `sort` an explicit limit. Heavy commands run on "
            "every dashboard load, not just once on a schedule."
        ),
        rewrite="| stats values(...) by <key>   # instead of transaction/join; | lookup ... instead of map/appendcols; | sort 1000 -_time",
    ),
    "AUTO_REFRESH_AGGRESSIVE": dict(
        severity="medium", category="dashboard_hygiene",
        message="Dashboard auto-refreshes every {interval}s (under the 60s floor).",
        recommendation=(
            "Set refresh to 60s or more. Sub-60s refresh on a shared dashboard re-dispatches "
            "every panel continuously and is a sustained source of scheduler pressure."
        ),
        rewrite="<option name=\"refresh.auto.interval\">300</option>   # 5 min; >= 60s",
    ),
    "NO_TIME_PICKER": dict(
        severity="medium", category="dashboard_hygiene",
        message=(
            "Dashboard uses a large fixed time window ({window}) with no time-range input - "
            "users cannot narrow the scope."
        ),
        recommendation=(
            "Add a `<input type=\"time\">` (Simple XML) or a time-range input (Studio) and "
            "bind panels to it, so viewers can reduce the window instead of always scanning "
            "the full fixed range."
        ),
        rewrite="<fieldset submitButton=\"false\"><input type=\"time\" token=\"tr\"><default><earliest>-24h</earliest><latest>now</latest></default></input></fieldset>",
    ),
    "SHARED_DASHBOARD_BLAST_RADIUS": dict(
        severity="high", category="dashboard_hygiene",
        message=(
            "Globally-shared dashboard with auto-refresh and {count} searches - high blast "
            "radius (load multiplies by every concurrent viewer)."
        ),
        recommendation=(
            "Reduce the multiplier: raise/disable auto-refresh, cut the search count via a "
            "shared base search, or restrict sharing. A moderately inefficient dashboard seen "
            "by many users can outweigh a single poorly-written scheduled search."
        ),
    ),
    # ---- v1.6.0 estate-level (aggregate) detectors -----------------------
    "SEARCH_CONCURRENCY_RISK": dict(
        severity="high", category="scheduler_protection",
        message=(
            "Estate-wide scheduled dispatch rate {dispatch_rate}/min exceeds the safe cap "
            "{cap}/min (cpu_count={cpu_count} x multiplier={multiplier})."
        ),
        recommendation=(
            "Splunk's scheduler caps concurrent searches at roughly max_searches_per_cpu x "
            "cpu_count. A dispatch rate above that starves on-demand searches and queues "
            "scheduled ones. Widen cron intervals on the highest-frequency searches, move "
            "common aggregations to summary indexing, or scale the SHC."
        ),
    ),
    "SCHEDULER_STARVATION": dict(
        severity="high", category="scheduler_protection",
        message=(
            "{count} scheduled searches run every 5 minutes or less per SHC member "
            "(threshold {threshold}). Sub-5m scheduling crowds out interactive searches."
        ),
        recommendation=(
            "Audit the sub-5m searches: most can move to 5-15m intervals plus summary "
            "indexing without losing detection latency. Reserve sub-5m intervals for "
            "genuine real-time-detection use cases."
        ),
    ),
}


# ---------------------------------------------------------------------------
# Time / cron helpers — cached, stdlib only, intentionally approximate.
# ---------------------------------------------------------------------------

_TIME_UNIT_SECS = {
    "s": 1, "m": 60, "h": 3600,
    "d": 86400, "w": 86400 * 7, "M": 86400 * 30, "y": 86400 * 365,
}

_TIME_MODIFIER_RE = re.compile(r"^[-+]?(\d+)([smhdwMy])(?:@\w+(?:[+-]\d+\w)?)?$")


@lru_cache(maxsize=2048)
def parse_splunk_time_modifier(token):
    """Convert a Splunk relative-time string to approximate seconds.

    Returns an int >= 0 representing "seconds away from now" (sign-agnostic).
    Returns None for values we treat as "unbounded / not-a-time" - empty
    string, ``"0"`` literal, real-time (``rt-...``), or anything unparseable.

        >>> parse_splunk_time_modifier("-7d")
        604800
        >>> parse_splunk_time_modifier("-1h@h")
        3600
        >>> parse_splunk_time_modifier("now")
        0
        >>> parse_splunk_time_modifier("")  # -> None
        >>> parse_splunk_time_modifier("0")  # -> None (All Time sentinel)
    """
    if token is None:
        return None
    t = str(token).strip()
    if not t or t == "0":
        return None
    if t.lower() == "now":
        return 0
    if _REALTIME_TIME.search(t):
        return None
    if t.startswith("@"):
        snap = t[1:].lower()
        approximations = {
            "y": 365 * 86400, "mon": 30 * 86400, "w": 7 * 86400,
            "d": 12 * 3600,   "h": 30 * 60,
        }
        return approximations.get(snap)
    m = _TIME_MODIFIER_RE.match(t)
    if not m:
        return None
    qty = int(m.group(1))
    unit = m.group(2)
    return qty * _TIME_UNIT_SECS[unit]


@lru_cache(maxsize=512)
def cron_to_interval_seconds(cron):
    """Approximate the interval between two consecutive runs of a cron string.

    Handles only the patterns Splunk schedulers actually produce. For anything
    exotic (lists, ranges, day-of-week-specific) the function returns None and
    the caller skips the heuristic.

        >>> cron_to_interval_seconds("* * * * *")
        60
        >>> cron_to_interval_seconds("*/5 * * * *")
        300
        >>> cron_to_interval_seconds("0 * * * *")
        3600
    """
    if not cron or not str(cron).strip():
        return None
    parts = str(cron).strip().split()
    if len(parts) != 5:
        return None
    minute, hour, dom, month, dow = parts

    # --- minute field ------------------------------------------------------
    if minute == "*":
        return 60
    if minute.startswith("*/"):
        try:
            n = int(minute[2:])
        except ValueError:
            return None
        return max(60, n * 60)
    if "," in minute:
        # Comma list: take the worst-case (smallest) gap between consecutive
        # values so the rule treats this as the tightest cadence it actually runs.
        try:
            vals = sorted({int(p) for p in minute.split(",")})
        except ValueError:
            return None
        if len(vals) >= 2:
            gaps = [vals[i + 1] - vals[i] for i in range(len(vals) - 1)]
            gaps.append(60 - vals[-1] + vals[0])  # wrap-around to next hour
            return max(60, min(gaps) * 60)
    if "-" in minute and "/" not in minute:
        # Plain range e.g. `5-10` → fires every minute within the range.
        return 60

    # --- hour field --------------------------------------------------------
    if hour == "*":
        return 3600
    if hour.startswith("*/"):
        try:
            n = int(hour[2:])
        except ValueError:
            return None
        return max(3600, n * 3600)
    if "," in hour:
        try:
            vals = sorted({int(p) for p in hour.split(",")})
        except ValueError:
            return None
        if len(vals) >= 2:
            gaps = [vals[i + 1] - vals[i] for i in range(len(vals) - 1)]
            gaps.append(24 - vals[-1] + vals[0])
            return max(3600, min(gaps) * 3600)
    if "-" in hour:
        # Range e.g. `9-17` — fires hourly within the range. Use 1h interval.
        return 3600

    if dom == "*" and month == "*" and dow == "*":
        return 86400
    if dow != "*" and dom == "*" and month == "*":
        return 7 * 86400
    if dom != "*" and month == "*" and dow == "*":
        return 30 * 86400
    return None


def _window_seconds(earliest, latest):
    if not earliest or not str(earliest).strip() or str(earliest).strip() == "0":
        return None
    e = parse_splunk_time_modifier(earliest)
    if e is None:
        return None
    latest = latest if latest is not None else "now"
    l_str = str(latest).strip() or "now"
    l = parse_splunk_time_modifier(l_str)
    if l is None:
        return None
    return abs(e - l)


def _format_secs(secs):
    if secs is None:
        return "unbounded"
    if secs >= 86400:
        return f"{secs // 86400}d"
    if secs >= 3600:
        return f"{secs // 3600}h"
    if secs >= 60:
        return f"{secs // 60}m"
    return f"{secs}s"


# ---------------------------------------------------------------------------
# Single-pass SPL tokenizer + AnalysisContext.
# ---------------------------------------------------------------------------

def _strip_quoted(spl: str) -> str:
    # Strip triple-backtick block comments first, then quoted strings.
    # Both are replaced with empty quotes so bracket / pipe counters stay
    # aligned. Escaped quotes (`\"`) are handled by the regex itself.
    cleaned = _TRIPLE_BACKTICK_COMMENT.sub('""', spl)
    return _QUOTED.sub('""', cleaned)


@dataclass(**_DC_KW)
class PipelineCommand:
    """One segment of a `|`-separated pipeline."""
    name: str          # lowercased command name, or "" for the base segment
    text: str          # raw segment text (post-quote-strip)
    start: int         # offset into the stripped SPL
    end: int


def _tokenize_pipeline(stripped: str) -> Tuple[List[PipelineCommand], int]:
    """Split SPL into pipeline segments, respecting bracket depth.

    The first segment is the base (command name == ""). Returns the list plus
    the maximum subsearch nesting depth (1 = one `[...]` level, 2 = nested).
    """
    segments: List[PipelineCommand] = []
    depth = 0
    max_depth = 0
    start = 0
    i = 0
    n = len(stripped)
    while i < n:
        c = stripped[i]
        if c == "[":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        elif c == "]":
            if depth > 0:
                depth -= 1
        elif c == "|" and depth == 0:
            segments.append(_make_segment(stripped, start, i, first=not segments))
            start = i + 1
        i += 1
    segments.append(_make_segment(stripped, start, n, first=not segments))
    return segments, max_depth


def _make_segment(text: str, start: int, end: int, first: bool) -> PipelineCommand:
    body = text[start:end]
    if first:
        return PipelineCommand(name="", text=body, start=start, end=end)
    m = _COMMAND_NAME_RE.match(body)
    name = m.group(1).lower() if m else ""
    return PipelineCommand(name=name, text=body, start=start, end=end)


@dataclass(**_DC_KW)
class AnalysisContext:
    """Pre-tokenised state shared across every rule for a single SPL string.

    Rules read from this object instead of re-scanning the SPL with regexes,
    so we pay parsing cost exactly once even when 15+ rules run.
    """
    spl: str
    stripped: str
    base: str
    base_lower: str
    commands: List[PipelineCommand]
    command_names: List[str]
    indexes_used: List[str]
    has_index_clause: bool
    has_inline_time: bool
    has_summary_hint: bool
    has_tstats: bool
    has_stats: bool
    has_realtime: bool
    heavy_codes_seen: List[str]
    subsearch_depth: int
    cron_schedule: str
    dispatch_earliest: str
    dispatch_latest: str
    is_scheduled: bool
    allow_surrounded_wildcards: bool
    long_window_threshold_secs: int
    window_overlap_multiplier: int
    accelerated_indexes: frozenset
    window_seconds: Optional[int]
    cron_interval_seconds: Optional[int]
    # When True (default in this environment), `index=*` on scheduled
    # searches is NOT flagged because Splunk Workload Management caps
    # broad-search runtime. Flip to False for stricter environments.
    workload_management_enforced: bool = True
    # First real (non-base) command name, lowercased. Empty if the SPL has
    # a non-empty base segment (i.e. starts with terms, not a `|`).
    first_command: str = ""
    # True when the SPL begins with `|` and the first real command is in
    # `_GENERATING_COMMANDS` — these do not need an `index=` clause.
    is_generating: bool = False
    # True when the SPL body is only macro invocations (and optional
    # comments / whitespace). Rules that need the expanded SPL skip these.
    is_macro_only: bool = False
    # Count of field-extraction commands in the pipeline.
    field_extraction_count: int = 0


def build_context(
    spl: str,
    *,
    dispatch_earliest: Optional[str] = None,
    dispatch_latest: Optional[str] = None,
    cron_schedule: Optional[str] = None,
    is_scheduled: bool = False,
    allow_surrounded_wildcards: bool = True,
    long_window_threshold_secs: int = 86400,
    window_overlap_multiplier: int = 3,
    accelerated_indexes: Optional[Iterable[str]] = None,
    workload_management_enforced: bool = True,
) -> AnalysisContext:
    spl = spl or ""
    stripped = _strip_quoted(spl)
    commands, subsearch_depth = _tokenize_pipeline(stripped)
    base = commands[0].text if commands else stripped
    base_lower = base.lower()

    # Index extraction: support both `index=foo` and `index IN (a,b,c)`.
    index_matches = _INDEX_KEYWORD.findall(base)
    indexes_used = [idx.strip() for idx in index_matches]
    for group in _INDEX_IN_KEYWORD.findall(base):
        for name in group.split(","):
            name = name.strip().strip('"\'')
            if name:
                indexes_used.append(name)
    has_index_clause = bool(indexes_used)

    # Detect generating-command leading-pipe SPL ( `| tstats ...`, etc. ).
    # `commands[0].name` is "" for the base segment; if base is empty and the
    # next command is generating, no `index=` is required.
    base_is_empty = not base.strip()
    first_command = commands[1].name if (base_is_empty and len(commands) > 1) else ""
    is_generating = bool(first_command and first_command in _GENERATING_COMMANDS)

    # Macro-only detection: strip all macro invocations and whitespace from
    # the stripped SPL — if nothing is left, the search body is opaque.
    macro_residue = _MACRO_INVOCATION.sub(" ", stripped).strip()
    is_macro_only = (not has_index_clause) and (not macro_residue or macro_residue in ("|", ""))

    # Count field-extraction commands across the whole pipeline.
    field_extraction_count = sum(
        1 for seg in commands[1:] if seg.name in _FIELD_EXTRACTION_COMMANDS
    )

    heavy_codes_seen: List[str] = []
    for seg in commands[1:]:
        code = _HEAVY_CMD_TO_CODE.get(seg.name)
        if code:
            heavy_codes_seen.append(code)

    has_realtime = bool(
        _REALTIME_TIME.search(spl) or _REALTIME_TIME.search(dispatch_earliest or "")
    )

    return AnalysisContext(
        spl=spl,
        stripped=stripped,
        base=base,
        base_lower=base_lower,
        commands=commands,
        command_names=[c.name for c in commands],
        indexes_used=indexes_used,
        has_index_clause=has_index_clause,
        has_inline_time=bool(_EARLIEST_IN_SPL.search(spl)),
        has_summary_hint=bool(_SUMMARY_HINT.search(stripped)),
        has_tstats=bool(_TSTATS_USAGE.search(stripped)),
        has_stats=bool(_STATS_USAGE.search(stripped)),
        has_realtime=has_realtime,
        heavy_codes_seen=heavy_codes_seen,
        subsearch_depth=subsearch_depth,
        cron_schedule=cron_schedule or "",
        dispatch_earliest=dispatch_earliest or "",
        dispatch_latest=dispatch_latest or "",
        is_scheduled=is_scheduled,
        allow_surrounded_wildcards=allow_surrounded_wildcards,
        long_window_threshold_secs=long_window_threshold_secs,
        window_overlap_multiplier=window_overlap_multiplier,
        accelerated_indexes=frozenset(accelerated_indexes or ()),
        window_seconds=_window_seconds(dispatch_earliest, dispatch_latest),
        cron_interval_seconds=cron_to_interval_seconds(cron_schedule or ""),
        workload_management_enforced=workload_management_enforced,
        first_command=first_command,
        is_generating=is_generating,
        is_macro_only=is_macro_only,
        field_extraction_count=field_extraction_count,
    )


# ---------------------------------------------------------------------------
# Rule helpers — small, focused, stateless.
# ---------------------------------------------------------------------------

def _meta(code: str) -> dict:
    return RULE_METADATA[code]


def _issue(code: str, *, excerpt: str = "", message: Optional[str] = None,
           recommendation: Optional[str] = None,
           suggested_rewrite: str = "", severity: Optional[str] = None,
           **fmt) -> Issue:
    meta = _meta(code)
    msg = (message if message is not None else meta["message"]).format(**fmt)
    rec = (recommendation if recommendation is not None else meta["recommendation"]).format(**fmt)
    # If the caller didn't supply a literal rewrite, fall back to the
    # metadata template so every finding ships with actionable SPL.
    if not suggested_rewrite and meta.get("rewrite"):
        # Make {excerpt}/{term_trailing}/{term_inner} available without
        # requiring every callsite to pass them explicitly.
        fmt_kwargs = dict(fmt)
        fmt_kwargs.setdefault("excerpt", excerpt)
        if "term" in fmt and "term_trailing" not in fmt_kwargs:
            stripped = str(fmt["term"]).lstrip("*")
            fmt_kwargs["term_trailing"] = stripped or "<term>"
            fmt_kwargs["term_inner"] = stripped or "<term>"
        try:
            suggested_rewrite = meta["rewrite"].format(**fmt_kwargs)
        except (KeyError, IndexError):
            suggested_rewrite = meta["rewrite"]
    return Issue(
        code=code,
        severity=severity if severity is not None else meta["severity"],
        category=meta.get("category", ""),
        message=msg,
        recommendation=rec,
        excerpt=excerpt,
        suggested_rewrite=suggested_rewrite,
        advisory=meta.get("advisory", False),
    )


# ---------------------------------------------------------------------------
# Rules.
#
# Each rule is a generator that takes an AnalysisContext and yields Issues.
# No side effects, no shared state. New rules go below + into RULES.
# ---------------------------------------------------------------------------

def rule_missing_index(ctx: AnalysisContext) -> Iterator[Issue]:
    if ctx.has_index_clause:
        return
    # Generating commands (tstats, inputlookup, makeresults, datamodel, etc.)
    # legitimately have no index= clause — they don't read raw events.
    if ctx.is_generating:
        return
    # Macro-only searches: the macro likely expands to include `index=`, and
    # we can't see inside without REST expansion. Emit MACRO_OPAQUE instead.
    if ctx.is_macro_only:
        return
    yield _issue("MISSING_INDEX", excerpt=ctx.base.strip()[:200])


def rule_macro_opaque(ctx: AnalysisContext) -> Iterator[Issue]:
    # Surface a low-severity note so reviewers know analysis was shallow.
    if ctx.is_macro_only and ctx.is_scheduled:
        yield _issue("MACRO_OPAQUE", excerpt=ctx.stripped.strip()[:120])


def rule_wildcard_index(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or not ctx.has_index_clause:
        return
    # In environments where Workload Management caps `index=*` runtime,
    # this rule is policy-redundant — suppress it to avoid noisy duplicate
    # detections. Flip `workload_management_enforced=False` for strict envs.
    if ctx.workload_management_enforced:
        return
    if any(idx == "*" for idx in ctx.indexes_used):
        yield _issue("WILDCARD_INDEX", excerpt=ctx.base.strip()[:200])


def rule_leading_wildcard(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    if ctx.allow_surrounded_wildcards:
        bare_re, field_re = _BARE_LEADING_WILDCARD, _BARE_FIELD_LEADING_WILDCARD
    else:
        bare_re, field_re = _LEADING_WILDCARD, _FIELD_LEADING_WILDCARD
    terms = bare_re.findall(ctx.base) + field_re.findall(ctx.base)
    for term in terms:
        yield _issue("LEADING_WILDCARD", excerpt=term, term=term)


def rule_unbounded_time(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    has_dispatch = bool(ctx.dispatch_earliest.strip() and ctx.dispatch_earliest.strip() != "0")
    if has_dispatch or ctx.has_inline_time:
        return
    yield _issue("UNBOUNDED_TIME", excerpt=ctx.cron_schedule.strip())


def rule_heavy_commands(ctx: AnalysisContext) -> Iterator[Issue]:
    # Heavy commands fire regardless of schedule (an ad-hoc `transaction` over
    # weeks of data is still expensive). Use the tokenized command list so we
    # don't re-regex the SPL per command.
    for idx, seg in enumerate(ctx.commands[1:], start=1):
        code = _HEAVY_CMD_TO_CODE.get(seg.name)
        if not code:
            continue
        excerpt = seg.text.strip()[:80]
        rewrite = _heavy_rewrite_hint(seg.name, seg.text)
        # HEAVY_DEDUP is low severity by default (v1.7); escalate to medium when
        # the dedup runs BEFORE filtering (no reducing command precedes it) or
        # over a very large / unbounded time window — the cases where dedup
        # genuinely materializes a large set in search-head memory.
        severity = None
        if code == "HEAVY_DEDUP" and _dedup_should_escalate(ctx, idx):
            # Escalate to medium, but never DOWNgrade a higher configured
            # severity — keep the metadata as the source of truth otherwise.
            default_sev = RULE_METADATA["HEAVY_DEDUP"]["severity"]
            if SEVERITY_ORDER.index("medium") > SEVERITY_ORDER.index(default_sev):
                severity = "medium"
        yield _issue(code, excerpt=excerpt, suggested_rewrite=rewrite, severity=severity)


def _dedup_should_escalate(ctx: AnalysisContext, dedup_idx: int) -> bool:
    """Escalate HEAVY_DEDUP when it is operationally expensive.

    Two triggers:
      * dedup-before-filtering — no reducing command appears before the dedup,
        so it runs over the full unreduced result set, or
      * very large / unbounded scheduled window — large input to dedup.
    """
    preceded_by_reduction = any(
        seg.name in _REDUCTION_COMMANDS for seg in ctx.commands[1:dedup_idx]
    )
    if not preceded_by_reduction:
        return True
    if ctx.is_scheduled:
        # Unbounded (All Time) or >= 7-day window counts as "very large".
        if ctx.window_seconds is None or ctx.window_seconds >= 7 * 86400:
            return True
    return False


def _heavy_rewrite_hint(cmd: str, text: str) -> str:
    """Best-effort SPL rewrite preserving semantics where possible."""
    if cmd == "transaction":
        m = re.match(r"\s*transaction\s+([\w,\s]+)", text, re.IGNORECASE)
        if m:
            fields = ",".join(f.strip() for f in m.group(1).split(",") if f.strip())
            return f"| stats earliest(_time) as start, latest(_time) as end, range(_time) as duration by {fields}"
    if cmd == "dedup":
        m = re.match(r"\s*dedup\s+([\w,\s]+)", text, re.IGNORECASE)
        if m:
            fields = ",".join(f.strip() for f in m.group(1).split(",") if f.strip())
            return f"| stats latest(*) as * by {fields}"
    if cmd == "join":
        return "| stats values(...) by <key>   # or  | lookup <table> <key> OUTPUT <fields>"
    if cmd == "append":
        return "| union [search ...] [search ...]   # or eventstats/streamstats"
    return ""


def rule_high_freq_cron(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or not ctx.cron_schedule:
        return
    if _CRON_HIGH_FREQ.match(ctx.cron_schedule):
        yield _issue("HIGH_FREQ_CRON", excerpt=ctx.cron_schedule, cron=ctx.cron_schedule)


def rule_realtime(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.has_realtime:
        return
    src = ctx.spl if _REALTIME_TIME.search(ctx.spl) else ctx.dispatch_earliest
    yield _issue("REALTIME_SEARCH", excerpt=src.strip()[:120])


def rule_long_time_window(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or ctx.window_seconds is None:
        return
    if ctx.window_seconds <= ctx.long_window_threshold_secs:
        return
    yield _issue(
        "LONG_TIME_WINDOW",
        excerpt=f"earliest={ctx.dispatch_earliest!r} latest={ctx.dispatch_latest or 'now'!r}",
        window=_format_secs(ctx.window_seconds),
        threshold=_format_secs(ctx.long_window_threshold_secs),
    )


def rule_window_frequency_mismatch(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or ctx.window_seconds is None or ctx.cron_interval_seconds is None:
        return
    if ctx.window_seconds <= ctx.cron_interval_seconds * ctx.window_overlap_multiplier:
        return
    overlap = ctx.window_seconds // max(ctx.cron_interval_seconds, 1)
    yield _issue(
        "WINDOW_FREQUENCY_MISMATCH",
        excerpt=f"cron={ctx.cron_schedule!r} earliest={ctx.dispatch_earliest!r}",
        interval=_format_secs(ctx.cron_interval_seconds),
        window=_format_secs(ctx.window_seconds),
        overlap=overlap,
    )


def rule_cron_vs_dispatch_mismatch(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or ctx.window_seconds is None or ctx.cron_interval_seconds is None:
        return
    slack = max(60, ctx.window_seconds // 4)
    if ctx.cron_interval_seconds <= ctx.window_seconds + slack:
        return
    yield _issue(
        "CRON_VS_DISPATCH_MISMATCH",
        excerpt=f"cron={ctx.cron_schedule!r} earliest={ctx.dispatch_earliest!r}",
        interval=_format_secs(ctx.cron_interval_seconds),
        window=_format_secs(ctx.window_seconds),
    )


def rule_no_summary_index_large_window(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or ctx.window_seconds is None:
        return
    if ctx.window_seconds < 7 * 86400:
        return
    if ctx.has_summary_hint or ctx.has_tstats:
        return
    yield _issue(
        "NO_SUMMARY_INDEX_LARGE_WINDOW",
        excerpt=f"earliest={ctx.dispatch_earliest!r} window={_format_secs(ctx.window_seconds)}",
        window=_format_secs(ctx.window_seconds),
        suggested_rewrite="| tstats count where index=<idx> by <field>",
    )


def rule_no_tstats_on_accel_index(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or not ctx.accelerated_indexes or not ctx.indexes_used:
        return
    using_accel = [i for i in ctx.indexes_used if i in ctx.accelerated_indexes and i != "*"]
    if not (using_accel and ctx.has_stats and not ctx.has_tstats):
        return
    yield _issue(
        "NO_TSTATS_ON_ACCEL_INDEX",
        excerpt=", ".join(using_accel),
        indexes=",".join(using_accel),
        suggested_rewrite="| tstats count FROM datamodel:<model> by <field>",
    )


def rule_heavy_cmd_high_freq(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled or ctx.cron_interval_seconds is None:
        return
    if ctx.cron_interval_seconds >= 15 * 60 or not ctx.heavy_codes_seen:
        return
    yield _issue(
        "HEAVY_CMD_HIGH_FREQ",
        excerpt=f"cron={ctx.cron_schedule!r}",
        commands=sorted(set(ctx.heavy_codes_seen)),
        interval=_format_secs(ctx.cron_interval_seconds),
    )


# ---- v1.2.0 additions -----------------------------------------------------

def rule_filter_after_transform(ctx: AnalysisContext) -> Iterator[Issue]:
    """`| stats ... | search foo` style — should filter pre-transform.

    Conservative: scheduled only, and we ignore `eventstats`/`streamstats`
    because filtering on a derived statistic after them is legitimate.
    """
    if not ctx.is_scheduled or len(ctx.commands) < 3:
        return
    transform_idx = -1
    transform_name = ""
    for i, seg in enumerate(ctx.commands):
        if seg.name in _TRANSFORMING_COMMANDS:
            transform_idx = i
            transform_name = seg.name
            break
    if transform_idx == -1:
        return
    for seg in ctx.commands[transform_idx + 1:]:
        if seg.name in _FILTER_COMMANDS:
            yield _issue(
                "FILTER_AFTER_TRANSFORM",
                excerpt=f"...| {transform_name} ... | {seg.name} ...",
                filter_cmd=seg.name,
                transform_cmd=transform_name,
            )
            return  # one finding per search is enough


def rule_sort_zero(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for seg in ctx.commands[1:]:
        if seg.name != "sort":
            continue
        # Detect "sort 0" or "sort 0 -_time" etc. — explicit zero limit.
        if re.match(r"\s*sort\s+0(\s|$|[-+])", seg.text, re.IGNORECASE):
            yield _issue("SORT_ZERO", excerpt=seg.text.strip()[:80])
            return


def rule_map_usage(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for seg in ctx.commands[1:]:
        if seg.name == "map":
            yield _issue("MAP_USAGE", excerpt=seg.text.strip()[:80])
            return


def rule_appendcols(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for seg in ctx.commands[1:]:
        if seg.name == "appendcols":
            yield _issue("APPENDCOLS_USAGE", excerpt=seg.text.strip()[:80])
            return


def rule_mvexpand_unbounded(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for seg in ctx.commands[1:]:
        if seg.name != "mvexpand":
            continue
        if re.search(r"\blimit\s*=\s*\d+", seg.text, re.IGNORECASE):
            continue
        yield _issue("MVEXPAND_UNBOUNDED", excerpt=seg.text.strip()[:80])
        return


def rule_nested_subsearch(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    if ctx.subsearch_depth >= 2:
        yield _issue(
            "NESTED_SUBSEARCH",
            excerpt=f"subsearch depth={ctx.subsearch_depth}",
        )


# ---- v1.5.0 enterprise detectors ------------------------------------------

# Subsearches considered "bounded" if they contain any of these tokens.
_SUBSEARCH_BOUND_TOKENS = re.compile(
    r"\|\s*(?:head|tail|stats|tstats|dedup|inputlookup|return|fields)\b",
    re.IGNORECASE,
)


def _iter_subsearches(stripped: str) -> Iterator[str]:
    """Yield the body of each top-level subsearch in the stripped SPL."""
    depth = 0
    start = -1
    for i, c in enumerate(stripped):
        if c == "[":
            if depth == 0:
                start = i + 1
            depth += 1
        elif c == "]" and depth > 0:
            depth -= 1
            if depth == 0 and start >= 0:
                yield stripped[start:i]
                start = -1


def rule_subsearch_no_bound(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for body in _iter_subsearches(ctx.stripped):
        if not body.strip():
            continue
        if _SUBSEARCH_BOUND_TOKENS.search(body):
            continue
        yield _issue("SUBSEARCH_NO_BOUND",
                    excerpt=("[" + body.strip()[:80] + "]"))
        return  # one finding per search is enough


def rule_rex_unbounded(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for seg in ctx.commands[1:]:
        if seg.name != "rex":
            continue
        if _REX_MAX_MATCH_ZERO.search(seg.text):
            yield _issue("REX_MAX_MATCH_UNBOUNDED", excerpt=seg.text.strip()[:120])
            return


def rule_rex_redos(ctx: AnalysisContext) -> Iterator[Issue]:
    # The quote stripper removes regex bodies from `ctx.stripped`, so we have
    # to scan the original SPL. Only fire if the SPL contains a `rex` command
    # AND a catastrophic-backtracking pattern shape — keeps false-positives
    # low on legitimate non-rex SPL that happens to contain similar glyphs.
    if not ctx.is_scheduled:
        return
    if not any(seg.name == "rex" for seg in ctx.commands[1:]):
        return
    m = _REX_REDOS_HINTS.search(ctx.spl)
    if m:
        yield _issue("REX_REDOS_RISK", excerpt=m.group(0)[:120])


def rule_lookup_local(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for seg in ctx.commands[1:]:
        if seg.name != "lookup":
            continue
        if _LOOKUP_LOCAL.search(seg.text):
            yield _issue("EXPENSIVE_LOOKUP_LOCAL", excerpt=seg.text.strip()[:120])
            return


def rule_excessive_field_extraction(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    if ctx.field_extraction_count >= 3:
        yield _issue(
            "EXCESSIVE_FIELD_EXTRACTION",
            excerpt=f"{ctx.field_extraction_count} extraction commands",
            count=ctx.field_extraction_count,
        )


def rule_outputlookup_overwrite(ctx: AnalysisContext) -> Iterator[Issue]:
    # Governance rule — fires regardless of schedule because the data
    # hazard exists on any execution.
    for seg in ctx.commands[1:]:
        if seg.name != "outputlookup":
            continue
        if not _OUTPUTLOOKUP_NO_APPEND.search(seg.text):
            yield _issue("OUTPUTLOOKUP_OVERWRITE", excerpt=seg.text.strip()[:120])
            return


def rule_delete_command(ctx: AnalysisContext) -> Iterator[Issue]:
    for seg in ctx.commands[1:]:
        if seg.name == "delete":
            yield _issue("DELETE_COMMAND", excerpt=seg.text.strip()[:80])
            return


def rule_script_command(ctx: AnalysisContext) -> Iterator[Issue]:
    for seg in ctx.commands[1:]:
        if seg.name == "script":
            yield _issue("SCRIPT_COMMAND", excerpt=seg.text.strip()[:80])
            return


def rule_crawl_command(ctx: AnalysisContext) -> Iterator[Issue]:
    for seg in ctx.commands[1:]:
        if seg.name == "crawl":
            yield _issue("CRAWL_COMMAND", excerpt=seg.text.strip()[:80])
            return


# ---- v1.7.0 cardinality / ordering rules ----------------------------------

def _is_high_card_field(field: str) -> bool:
    f = field.strip().strip('"\'').lower()
    if not f or f in ("*",):
        return False
    if f in _HIGH_CARD_EXACT:
        return True
    if f.endswith(_HIGH_CARD_SUFFIXES):
        return True
    if any(sub in f for sub in _HIGH_CARD_SUBSTR):
        return True
    return False


def _by_fields(seg_text: str) -> List[str]:
    """Return the grouping fields from the trailing `by ...` clause, if any."""
    m = _BY_CLAUSE.search(seg_text)
    if not m:
        return []
    tail = m.group(1)
    # Stop the by-clause at a span/bins modifier or an opening bracket.
    tail = re.split(r"\b(?:span|bins|limit|usenull|useother)\s*=", tail, 1)[0]
    parts = re.split(r"[,\s]+", tail.strip())
    return [p for p in parts if p and p not in ("by",)]


def rule_stats_by_high_cardinality(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for seg in ctx.commands[1:]:
        if seg.name not in _STATS_FAMILY_COMMANDS:
            continue
        high = [f for f in _by_fields(seg.text) if _is_high_card_field(f)]
        star = bool(_STAR_AGG.search(seg.text))
        if not high and not star:
            continue
        fields = list(high)
        if star:
            fields.append("values(*)/list(*)")
        yield _issue(
            "STATS_BY_HIGH_CARDINALITY",
            excerpt=seg.text.strip()[:100],
            fields=", ".join(f"`{f}`" for f in fields),
        )
        return  # one finding per search is enough


def rule_eventstats_early(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for idx, seg in enumerate(ctx.commands[1:], start=1):
        if seg.name not in ("eventstats", "streamstats"):
            continue
        preceded_by_reduction = any(
            s.name in _REDUCTION_COMMANDS for s in ctx.commands[1:idx]
        )
        if preceded_by_reduction:
            return  # reduction already happened — fine
        yield _issue("EVENTSTATS_EARLY", excerpt=seg.text.strip()[:80])
        return


def rule_unconstrained_lookup(ctx: AnalysisContext) -> Iterator[Issue]:
    if not ctx.is_scheduled:
        return
    for idx, seg in enumerate(ctx.commands[1:], start=1):
        if seg.name != "lookup":
            continue
        preceded_by_reduction = any(
            s.name in _REDUCTION_COMMANDS for s in ctx.commands[1:idx]
        )
        if preceded_by_reduction:
            return  # enrichment after reduction is the good pattern
        # Only flag if reduction happens LATER — i.e. we enriched rows we were
        # about to discard. A lookup with no later reduction is terminal
        # enrichment and is left alone to avoid false positives.
        reduction_after = any(
            s.name in _REDUCTION_COMMANDS for s in ctx.commands[idx + 1:]
        )
        if not reduction_after:
            return
        yield _issue("UNCONSTRAINED_LOOKUP", excerpt=seg.text.strip()[:80])
        return


# ---------------------------------------------------------------------------
# Rule registry.
#
# Order matters only for output determinism; the rollup is order-independent.
# Adding a rule = append here and register metadata above. No other module
# change required.
# ---------------------------------------------------------------------------

RULES: Tuple[Tuple[str, Callable[[AnalysisContext], Iterator[Issue]]], ...] = (
    ("MISSING_INDEX",              rule_missing_index),
    ("WILDCARD_INDEX",             rule_wildcard_index),
    ("LEADING_WILDCARD",           rule_leading_wildcard),
    ("UNBOUNDED_TIME",             rule_unbounded_time),
    ("HEAVY_COMMANDS",             rule_heavy_commands),
    ("HIGH_FREQ_CRON",             rule_high_freq_cron),
    ("REALTIME_SEARCH",            rule_realtime),
    ("LONG_TIME_WINDOW",           rule_long_time_window),
    ("WINDOW_FREQUENCY_MISMATCH",  rule_window_frequency_mismatch),
    ("CRON_VS_DISPATCH_MISMATCH",  rule_cron_vs_dispatch_mismatch),
    ("NO_SUMMARY_INDEX_LARGE_WINDOW", rule_no_summary_index_large_window),
    ("NO_TSTATS_ON_ACCEL_INDEX",   rule_no_tstats_on_accel_index),
    ("HEAVY_CMD_HIGH_FREQ",        rule_heavy_cmd_high_freq),
    # v1.2.0 additions — all scheduled-only.
    ("FILTER_AFTER_TRANSFORM",     rule_filter_after_transform),
    ("SORT_ZERO",                  rule_sort_zero),
    ("MAP_USAGE",                  rule_map_usage),
    ("APPENDCOLS_USAGE",           rule_appendcols),
    ("MVEXPAND_UNBOUNDED",         rule_mvexpand_unbounded),
    ("NESTED_SUBSEARCH",           rule_nested_subsearch),
    # v1.5.0 enterprise additions.
    ("MACRO_OPAQUE",               rule_macro_opaque),
    ("SUBSEARCH_NO_BOUND",         rule_subsearch_no_bound),
    ("REX_MAX_MATCH_UNBOUNDED",    rule_rex_unbounded),
    ("REX_REDOS_RISK",             rule_rex_redos),
    ("EXPENSIVE_LOOKUP_LOCAL",     rule_lookup_local),
    ("EXCESSIVE_FIELD_EXTRACTION", rule_excessive_field_extraction),
    ("OUTPUTLOOKUP_OVERWRITE",     rule_outputlookup_overwrite),
    ("DELETE_COMMAND",             rule_delete_command),
    ("SCRIPT_COMMAND",             rule_script_command),
    ("CRAWL_COMMAND",              rule_crawl_command),
    # v1.7.0 cardinality / ordering additions — all scheduled-only.
    ("STATS_BY_HIGH_CARDINALITY",  rule_stats_by_high_cardinality),
    ("EVENTSTATS_EARLY",           rule_eventstats_early),
    ("UNCONSTRAINED_LOOKUP",       rule_unconstrained_lookup),
)


# ---------------------------------------------------------------------------
# Public entry points.
# ---------------------------------------------------------------------------

def analyze_spl(
    spl,
    *,
    dispatch_earliest=None,
    dispatch_latest=None,
    cron_schedule=None,
    is_scheduled=False,
    allow_surrounded_wildcards=True,
    long_window_threshold_secs=86400,
    window_overlap_multiplier=3,
    accelerated_indexes=None,
    workload_management_enforced=True,
):
    """Run all SPL rules against a single search string and return issues.

    Most rules only fire when ``is_scheduled=True`` - ad-hoc analyst queries
    are explicitly out of scope (see module docstring).
    """
    if not spl or not spl.strip():
        return []
    ctx = build_context(
        spl,
        dispatch_earliest=dispatch_earliest,
        dispatch_latest=dispatch_latest,
        cron_schedule=cron_schedule,
        is_scheduled=is_scheduled,
        allow_surrounded_wildcards=allow_surrounded_wildcards,
        long_window_threshold_secs=long_window_threshold_secs,
        window_overlap_multiplier=window_overlap_multiplier,
        accelerated_indexes=accelerated_indexes,
        workload_management_enforced=workload_management_enforced,
    )
    issues: List[Issue] = []
    for _code, rule in RULES:
        issues.extend(rule(ctx))
    return issues


# ---------------------------------------------------------------------------
# Cost estimation engine — separate from rule findings.
# ---------------------------------------------------------------------------

def _operational_risk_from_score(score: int) -> str:
    if score >= 25:
        return "severe"
    if score >= 12:
        return "elevated"
    if score >= 5:
        return "moderate"
    return "minimal"


def estimate_cost(ctx: AnalysisContext) -> Tuple[int, str]:
    """Estimate operational cost independent of the rule rollup.

    The rule rollup answers "what is wrong?". The cost engine answers "what is
    the operational risk?". A search with one finding can still be expensive,
    and a search with many low findings can be cheap.
    """
    score = 0

    # Heavy commands carry most of the weight.
    score += 8 * len(ctx.heavy_codes_seen)

    # Realtime is the single most expensive pattern on a search head.
    if ctx.has_realtime:
        score += 25

    # Window size pressure.
    if ctx.window_seconds is not None:
        if ctx.window_seconds >= 30 * 86400:
            score += 15
        elif ctx.window_seconds >= 7 * 86400:
            score += 10
        elif ctx.window_seconds >= 86400:
            score += 5

    # Overlap amplification (one of the worst silent costs).
    if (ctx.window_seconds and ctx.cron_interval_seconds
            and ctx.cron_interval_seconds > 0
            and ctx.window_seconds > ctx.cron_interval_seconds):
        overlap = ctx.window_seconds / ctx.cron_interval_seconds
        if overlap >= 100:
            score += 18
        elif overlap >= 10:
            score += 12
        elif overlap >= 3:
            score += 6

    # Cron frequency pressure.
    if ctx.cron_interval_seconds is not None:
        if ctx.cron_interval_seconds < 5 * 60:
            score += 10
        elif ctx.cron_interval_seconds < 15 * 60:
            score += 5

    # Transforming-command pressure (each adds search-head work).
    transforming = sum(1 for n in ctx.command_names[1:] if n in _TRANSFORMING_COMMANDS)
    score += transforming

    # Wildcard index on a schedule is its own cost amplifier.
    if ctx.is_scheduled and any(i == "*" for i in ctx.indexes_used):
        score += 12

    # Subsearch nesting.
    if ctx.subsearch_depth >= 2:
        score += 6

    # Mitigations reduce score (summary indexing / tstats / acceleration).
    if ctx.has_summary_hint:
        score -= 4
    if ctx.has_tstats:
        score -= 4
    if ctx.accelerated_indexes and any(i in ctx.accelerated_indexes for i in ctx.indexes_used):
        score -= 2

    score = max(0, score)
    return score, _operational_risk_from_score(score)


# ---------------------------------------------------------------------------
# Dashboard XML analysis.
# ---------------------------------------------------------------------------

INLINE_SEARCH_PANEL_LIMIT = 6

# Codes worth surfacing on a dashboard. Deliberately small: dashboards are
# interactive surfaces, so the patterns that fire on every scheduled run
# (wildcards, leading wildcards, timing rules) don't apply. Heavy commands
# (transaction/join/map/appendcols/sort 0) are handled by the dedicated
# HEAVY_PANEL_SEARCH rule, so they're no longer inherited here.
_DASHBOARD_INHERIT_CODES = (
    "MISSING_INDEX",
    "REALTIME_SEARCH",
)

# Commands that make a dashboard panel expensive to render on every load.
_HEAVY_PANEL_COMMANDS = ("transaction", "join", "map", "appendcols")
# Refresh below this many seconds is flagged as aggressive auto-refresh.
_DASHBOARD_REFRESH_FLOOR_SECS = 60
# A fixed window at/above this size with no time picker is "large".
_DASHBOARD_LARGE_WINDOW_SECS = 7 * 86400
# Panel-count thresholds (medium / high escalation).
_PANEL_COUNT_MEDIUM = 20
_PANEL_COUNT_HIGH = 40
# Blast-radius search-count threshold for a globally-shared, refreshing board.
_BLAST_RADIUS_SEARCH_COUNT = 10


def _iter_search_elements(root) -> Iterator:
    # `root.iter('search')` streams through the tree without materialising
    # intermediate lists; this matters on large dashboard estates.
    return root.iter("search")


def _extract_dashboard_studio_queries(root) -> List[str]:
    """Walk a Dashboard Studio `<definition>` JSON payload and yield queries.

    Dashboard Studio (Splunk 9+ / Enterprise 10.x) wraps a JSON document inside
    a `<definition>` element. The shape we care about is:

        { "dataSources": { "<id>": { "options": { "query": "<SPL>" } } } }

    We tolerate both `options.query` and `params.query` since both shapes
    appear in the wild across Studio versions.
    """
    queries: List[str] = []
    for definition in root.iter("definition"):
        text = (definition.text or "").strip()
        if not text:
            continue
        try:
            doc = json.loads(text)
        except (ValueError, TypeError):
            continue
        data_sources = (doc or {}).get("dataSources") or {}
        if not isinstance(data_sources, dict):
            continue
        for ds in data_sources.values():
            if not isinstance(ds, dict):
                continue
            options = ds.get("options") or ds.get("params") or {}
            if isinstance(options, dict):
                q = options.get("query")
                if isinstance(q, str) and q.strip():
                    queries.append(q.strip())
    return queries


_REFRESH_UNIT_SECS = {"s": 1, "m": 60, "h": 3600, "": 1, None: 1}
# Matches Simple XML `<option name="refresh...">30s</option>`,
# `<refresh>30s</refresh>`, and Studio JSON `"refresh": "30s"` shapes.
_REFRESH_PATTERNS = (
    re.compile(r'name\s*=\s*"refresh[^"]*"\s*>\s*(\d+)\s*([smh])?', re.IGNORECASE),
    re.compile(r'<refresh>\s*(\d+)\s*([smh])?\s*</refresh>', re.IGNORECASE),
    re.compile(r'"refresh"\s*:\s*"?(\d+)\s*([smh])?', re.IGNORECASE),
)
_EARLIEST_IN_QUERY = re.compile(r'\bearliest\s*=\s*([^\s|)"\']+)', re.IGNORECASE)
# Simple XML time input or Studio time-range input.
_TIME_INPUT = re.compile(
    r'type\s*=\s*"time"|input\.timerange|"type"\s*:\s*"input\.timerange"|TimeRangeInput',
    re.IGNORECASE,
)


def _dashboard_refresh_seconds(xml_text: str) -> List[int]:
    """All auto-refresh intervals (seconds) declared anywhere in the source."""
    found: List[int] = []
    for pat in _REFRESH_PATTERNS:
        for m in pat.finditer(xml_text):
            qty = int(m.group(1))
            unit = (m.group(2) or "s").lower()
            secs = qty * _REFRESH_UNIT_SECS.get(unit, 1)
            if secs > 0:
                found.append(secs)
    return found


def _dashboard_panel_count(root, query_count: int) -> int:
    """Best-effort panel count: Simple XML `<panel>` elements, else queries."""
    panels = len(list(root.iter("panel")))
    return panels if panels else query_count


def _largest_fixed_window(queries: Sequence[str]) -> Optional[int]:
    """Largest fixed (non-token) `earliest=` window across panel queries."""
    largest: Optional[int] = None
    for q in queries:
        for m in _EARLIEST_IN_QUERY.finditer(_strip_quoted(q)):
            tok = m.group(1)
            if "$" in tok:  # token-driven (`$tr.earliest$`) — user-selectable
                continue
            secs = parse_splunk_time_modifier(tok)
            if secs and (largest is None or secs > largest):
                largest = secs
    return largest


def analyze_dashboard_xml(xml_text, *, allow_surrounded_wildcards=True, sharing=None):
    """Parse Simple XML / Dashboard Studio XML wrapper and run rules.

    Supports two layouts:
      * Simple XML: `<dashboard>` with `<search>` elements per panel.
      * Dashboard Studio: `<dashboard>` (or a wrapper element) containing
        a `<definition>` block of JSON with `dataSources[...].options.query`.
    """
    issues: List[Issue] = []
    if not xml_text or not xml_text.strip():
        return issues

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as ex:
        issues.append(_issue("DASHBOARD_PARSE_ERROR", error=str(ex)))
        return issues

    inline = []
    queries: List[str] = []
    raw_indexes: List[str] = []
    for s in _iter_search_elements(root):
        if s.get("base") or s.get("ref"):
            continue
        inline.append(s)
        q = (s.findtext("query") or "").strip()
        queries.append(q)
        if q:
            for idx in _INDEX_KEYWORD.findall(_strip_quoted(q)):
                if idx != "*":
                    raw_indexes.append(idx.lower())

    # Dashboard Studio: walk the JSON definition for additional queries.
    studio_queries = _extract_dashboard_studio_queries(root)
    for q in studio_queries:
        queries.append(q)
        for idx in _INDEX_KEYWORD.findall(_strip_quoted(q)):
            if idx != "*":
                raw_indexes.append(idx.lower())

    if len(inline) > INLINE_SEARCH_PANEL_LIMIT:
        issues.append(_issue(
            "TOO_MANY_INLINE_SEARCHES",
            excerpt=f"{len(inline)} inline / {len(list(_iter_search_elements(root)))} total <search> elements",
            count=len(inline),
            limit=INLINE_SEARCH_PANEL_LIMIT,
        ))

    # Duplicate panel queries (whitespace-normalised). Counter is imported
    # at module top — no in-function imports in this hot path.
    if queries:
        norm = [re.sub(r"\s+", " ", q).strip() for q in queries if q]
        dup_counts = Counter(norm)
        for query, count in dup_counts.items():
            if count >= 2 and query:
                issues.append(_issue(
                    "DUPLICATE_PANEL_SEARCHES",
                    excerpt=query[:120],
                    count=count,
                ))

    # Repeated raw scans on the same index across panels (>= 3 panels).
    if raw_indexes:
        idx_counts = Counter(raw_indexes)
        for idx, count in idx_counts.items():
            if count >= 3:
                issues.append(_issue(
                    "REPEATED_RAW_INDEX_SCAN",
                    excerpt=f"index={idx} x{count}",
                    count=count,
                    index=idx,
                ))

    # Inherit a small set of "bad regardless of context" findings from the
    # panels, but AGGREGATE per code so a 60-panel dashboard yields one
    # finding per code (with a panel count) rather than 60 identical rows.
    # A dashboard is a single object; an admin wants "47 of 60 panels have
    # no index=", not 47 separate events. Mirrors how TOO_MANY_INLINE_SEARCHES
    # and DUPLICATE_PANEL_SEARCHES already roll up.
    panel_queries: List[str] = [
        s.findtext("query") or "" for s in inline
    ] + studio_queries
    total_panels = len(panel_queries)
    inherited: "dict[str, dict]" = {}  # code -> {count, first_issue, example}
    for q in panel_queries:
        for issue in analyze_spl(
            q, is_scheduled=False,
            allow_surrounded_wildcards=allow_surrounded_wildcards,
        ):
            if issue.code not in _DASHBOARD_INHERIT_CODES:
                continue
            agg = inherited.get(issue.code)
            if agg is None:
                inherited[issue.code] = {
                    "count": 1, "issue": issue,
                    "example": (issue.excerpt or "").strip(),
                }
            else:
                agg["count"] += 1

    for code, agg in inherited.items():
        base = agg["issue"]
        n = agg["count"]
        scope = f"{n} of {total_panels} panel{'s' if total_panels != 1 else ''}"
        example = agg["example"]
        excerpt = f"{scope} affected" + (f" - e.g. `{example}`" if example else "")
        issues.append(Issue(
            code=base.code,
            severity=base.severity,
            category=base.category,
            message=f"{scope}: {base.message}",
            recommendation=base.recommendation,
            excerpt=excerpt,
            suggested_rewrite=base.suggested_rewrite,
            advisory=base.advisory,
        ))

    # ---- v1.7.0 dashboard governance rules -------------------------------
    all_queries = [q for q in queries if q]
    search_count = len(all_queries)

    # BASE_SEARCH_NOT_USED: panels whose data-fetch (text before the first
    # pipe, time-normalised) is shared but whose full queries are NOT exact
    # duplicates (those are already caught by DUPLICATE_PANEL_SEARCHES).
    base_groups: "dict[str, set]" = {}
    for q in all_queries:
        head = _strip_quoted(q).split("|", 1)[0]
        norm_base = re.sub(r"\b(earliest|latest)\s*=\s*\S+", "", head, flags=re.IGNORECASE)
        norm_base = re.sub(r"\s+", " ", norm_base).strip().lower()
        if not norm_base:
            continue
        full_norm = re.sub(r"\s+", " ", q).strip()
        base_groups.setdefault(norm_base, set()).add(full_norm)
    for norm_base, variants in base_groups.items():
        if len(variants) >= 2:  # same base data-fetch, differing pipelines
            issues.append(_issue(
                "BASE_SEARCH_NOT_USED",
                excerpt=norm_base[:120],
                count=len(variants),
                base=norm_base[:80],
            ))

    # EXCESSIVE_PANEL_COUNT: medium > 20, high > 40.
    panel_count = _dashboard_panel_count(root, search_count)
    if panel_count > _PANEL_COUNT_HIGH:
        issues.append(_issue(
            "EXCESSIVE_PANEL_COUNT", excerpt=f"{panel_count} panels",
            severity="high", count=panel_count, threshold=_PANEL_COUNT_HIGH,
        ))
    elif panel_count > _PANEL_COUNT_MEDIUM:
        issues.append(_issue(
            "EXCESSIVE_PANEL_COUNT", excerpt=f"{panel_count} panels",
            count=panel_count, threshold=_PANEL_COUNT_MEDIUM,
        ))

    # HEAVY_PANEL_SEARCH: expensive commands anywhere in a panel query.
    heavy_cmds: set = set()
    for q in all_queries:
        s = _strip_quoted(q)
        for cmd in _HEAVY_PANEL_COMMANDS:
            if re.search(r"\|\s*" + cmd + r"\b", s, re.IGNORECASE):
                heavy_cmds.add(cmd)
        if re.search(r"\|\s*sort\s+0(\s|$|[-+])", s, re.IGNORECASE):
            heavy_cmds.add("sort 0")
    if heavy_cmds:
        issues.append(_issue(
            "HEAVY_PANEL_SEARCH",
            excerpt=", ".join(sorted(heavy_cmds)),
            commands=sorted(heavy_cmds),
        ))

    # AUTO_REFRESH_AGGRESSIVE: any declared refresh under the 60s floor.
    refreshes = _dashboard_refresh_seconds(xml_text)
    min_refresh = min(refreshes) if refreshes else None
    if min_refresh is not None and min_refresh < _DASHBOARD_REFRESH_FLOOR_SECS:
        issues.append(_issue(
            "AUTO_REFRESH_AGGRESSIVE",
            excerpt=f"refresh={min_refresh}s", interval=min_refresh,
        ))

    # NO_TIME_PICKER: large fixed window with no user-selectable time range.
    if not _TIME_INPUT.search(xml_text):
        largest = _largest_fixed_window(all_queries)
        if largest is not None and largest >= _DASHBOARD_LARGE_WINDOW_SECS:
            issues.append(_issue(
                "NO_TIME_PICKER",
                excerpt=f"fixed window {_format_secs(largest)}, no time input",
                window=_format_secs(largest),
            ))

    # SHARED_DASHBOARD_BLAST_RADIUS: globally shared + auto-refresh + many
    # searches. A risk amplifier rather than a single-search defect.
    if (str(sharing).lower() == "global"
            and refreshes
            and search_count > _BLAST_RADIUS_SEARCH_COUNT):
        issues.append(_issue(
            "SHARED_DASHBOARD_BLAST_RADIUS",
            excerpt=f"global, refresh, {search_count} searches",
            count=search_count,
        ))

    return issues


# ---------------------------------------------------------------------------
# Report builders.
# ---------------------------------------------------------------------------

def _checksum(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _rollup(issues: Sequence[Issue]) -> Tuple[int, str]:
    # Advisory findings are optimization recommendations, not governance
    # findings — exclude them from the risk score and top-severity rollup so
    # they cannot inflate a warn/disable/escalate decision.
    governance = [i for i in issues if not i.advisory]
    if not governance:
        return 0, "low"
    score = sum(SEVERITY_WEIGHT[i.severity] for i in governance)
    top = max(governance, key=lambda i: SEVERITY_ORDER.index(i.severity)).severity
    return score, top


def build_savedsearch_report(
    entry,
    *,
    allow_surrounded_wildcards=True,
    long_window_threshold_secs=86400,
    window_overlap_multiplier=3,
    accelerated_indexes=None,
    workload_management_enforced=True,
):
    """Build a Report from a /saved/searches REST entry dict."""
    content = entry.get("content", {}) or {}
    acl = entry.get("acl", {}) or {}
    spl = content.get("search", "") or ""
    is_scheduled = str(content.get("is_scheduled", "0")).lower() in ("1", "true")
    cron = content.get("cron_schedule") or ""
    earliest = content.get("dispatch.earliest_time") or ""
    latest = content.get("dispatch.latest_time") or ""

    ctx = build_context(
        spl,
        dispatch_earliest=earliest,
        dispatch_latest=latest,
        cron_schedule=cron,
        is_scheduled=is_scheduled,
        allow_surrounded_wildcards=allow_surrounded_wildcards,
        long_window_threshold_secs=long_window_threshold_secs,
        window_overlap_multiplier=window_overlap_multiplier,
        accelerated_indexes=accelerated_indexes,
        workload_management_enforced=workload_management_enforced,
    )
    issues: List[Issue] = []
    for _code, rule in RULES:
        issues.extend(rule(ctx))
    score, top = _rollup(issues)
    cost_score, risk = estimate_cost(ctx)
    return Report(
        kind="savedsearch",
        app=acl.get("app", "") or "",
        owner=acl.get("owner", "") or "",
        name=entry.get("name", "") or "",
        spl=spl,
        issues=issues,
        score=score,
        top_severity=top,
        checksum=_checksum(spl + "|" + cron),
        is_scheduled=is_scheduled,
        cron_schedule=cron,
        dispatch_earliest=earliest,
        dispatch_latest=latest,
        window_seconds=ctx.window_seconds,
        cron_interval_seconds=ctx.cron_interval_seconds,
        cost_score=cost_score,
        operational_risk=risk,
    )


def build_dashboard_report(entry, *, allow_surrounded_wildcards=True):
    """Build a Report from a /data/ui/views REST entry dict."""
    content = entry.get("content", {}) or {}
    acl = entry.get("acl", {}) or {}
    xml_text = content.get("eai:data", "") or ""

    issues = analyze_dashboard_xml(
        xml_text, allow_surrounded_wildcards=allow_surrounded_wildcards,
        sharing=acl.get("sharing"),
    )
    score, top = _rollup(issues)
    return Report(
        kind="dashboard",
        app=acl.get("app", "") or "",
        owner=acl.get("owner", "") or "",
        name=entry.get("name", "") or "",
        spl=xml_text,
        issues=issues,
        score=score,
        top_severity=top,
        checksum=_checksum(xml_text),
    )


# ---------------------------------------------------------------------------
# Batch / parallel analysis — for SHC-scale environments.
# ---------------------------------------------------------------------------

def _analyze_one(args):
    """Module-level helper so it's picklable for ProcessPoolExecutor."""
    entry, kind, kwargs = args
    if kind == "dashboard":
        return build_dashboard_report(
            entry,
            allow_surrounded_wildcards=kwargs.get("allow_surrounded_wildcards", True),
        )
    return build_savedsearch_report(entry, **kwargs)


def analyze_many(
    entries: Sequence[dict],
    *,
    kind: str = "savedsearch",
    workers: Optional[int] = None,
    chunksize: int = 32,
    **analyzer_kwargs,
) -> List[Report]:
    """Run report builders across a collection of REST entries.

    For environments with thousands of scheduled searches, fan out across
    thread workers. The analyzer is regex-heavy and largely C-bound inside
    Python's `re` module, which releases the GIL — so threads avoid the
    pickle/spawn cost of `ProcessPoolExecutor` while still parallelising
    the regex work.

    Tunable knobs:
      * `workers`: thread count. None or <=1 → in-process. Auto-engages at
        200+ entries.
      * `chunksize`: passed to `executor.map` for batched dispatch.
    """
    if not entries:
        return []
    if workers is None or workers <= 1 or len(entries) < 200:
        if kind == "dashboard":
            return [
                build_dashboard_report(
                    e,
                    allow_surrounded_wildcards=analyzer_kwargs.get("allow_surrounded_wildcards", True),
                )
                for e in entries
            ]
        return [build_savedsearch_report(e, **analyzer_kwargs) for e in entries]

    # Heavy path — opt-in via explicit `workers`. ThreadPoolExecutor avoids
    # pickle overhead; the regex engine releases the GIL on long matches.
    from concurrent.futures import ThreadPoolExecutor
    payload = [(e, kind, analyzer_kwargs) for e in entries]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(_analyze_one, payload, chunksize=chunksize))


# ---------------------------------------------------------------------------
# v1.6.0 — content-hash helpers and estate-level (aggregate) detectors.
#
# The per-search checksum is what vet_searches.py uses to short-circuit
# rule execution when an object hasn't changed since the last run. The
# hash inputs MUST match the inputs used by build_savedsearch_report /
# build_dashboard_report when they set Report.checksum, otherwise the
# cache will falsely miss or hit.
# ---------------------------------------------------------------------------

def savedsearch_checksum(entry: dict) -> str:
    """Stable content hash for a /saved/searches REST entry.

    Inputs mirror Report.checksum in build_savedsearch_report (spl + cron).
    Used by vet_searches.py to skip rule execution when content is unchanged.
    """
    content = (entry or {}).get("content") or {}
    spl = content.get("search") or ""
    cron = content.get("cron_schedule") or ""
    return _checksum(spl + "|" + cron)


def dashboard_checksum(entry: dict) -> str:
    """Stable content hash for a /data/ui/views REST entry."""
    content = (entry or {}).get("content") or {}
    xml_text = content.get("eai:data") or ""
    return _checksum(xml_text)


@dataclass(**_DC_KW)
class EstateSummary:
    """Aggregate snapshot used by analyze_estate and surfaced in run_summary."""
    scheduled_count: int = 0
    dispatches_per_minute: float = 0.0
    sub_5m_count: int = 0
    cpu_count: int = 0
    concurrency_cap: int = 0
    issues: List[Issue] = field(default_factory=list)


def analyze_estate(
    reports: Sequence["Report"],
    *,
    cpu_count: Optional[int] = None,
    concurrency_risk_threshold: int = 4,
    starvation_threshold: int = 50,
) -> EstateSummary:
    """Run cross-search aggregate rules over the per-search Report set.

    The per-search rule registry can't see estate-wide state (cron crowding,
    sub-5m starvation). This helper computes that once per run and returns
    findings plus the raw counters so vet_searches.py can attach them to
    the run_summary event.

    Tunables:
      * ``concurrency_risk_threshold`` — per-CPU multiplier for the dispatch
        cap. Default 4 reflects Splunk's ``max_searches_per_cpu`` (1) times
        a 4x headroom factor; flag when dispatches/min > cpu_count * 4.
      * ``starvation_threshold`` — absolute count of scheduled searches with
        ``cron_interval_seconds <= 300`` (per SHC member). Default 50.

    Dashboards are ignored (no ``cron_interval_seconds``).
    """
    if cpu_count is None:
        cpu_count = os.cpu_count() or 1

    scheduled = [
        r for r in reports
        if getattr(r, "is_scheduled", False)
        and getattr(r, "cron_interval_seconds", None)
    ]
    # Per-search dispatch rate (per minute). For interval N seconds the
    # search fires 60/N times per minute on average. Summed across the
    # estate this gives the steady-state load on the scheduler.
    dispatches_per_minute = sum(
        60.0 / r.cron_interval_seconds
        for r in scheduled
        if r.cron_interval_seconds > 0
    )
    concurrency_cap = max(1, cpu_count) * max(1, concurrency_risk_threshold)
    sub_5m_count = sum(
        1 for r in scheduled if r.cron_interval_seconds <= 300
    )

    issues: List[Issue] = []
    if dispatches_per_minute > concurrency_cap:
        issues.append(_issue(
            "SEARCH_CONCURRENCY_RISK",
            excerpt=f"{dispatches_per_minute:.1f} dispatches/min vs cap {concurrency_cap}/min",
            dispatch_rate=round(dispatches_per_minute, 1),
            cap=concurrency_cap,
            cpu_count=cpu_count,
            multiplier=concurrency_risk_threshold,
        ))
    if sub_5m_count > starvation_threshold:
        issues.append(_issue(
            "SCHEDULER_STARVATION",
            excerpt=f"{sub_5m_count} scheduled searches with cron interval <= 5m",
            count=sub_5m_count,
            threshold=starvation_threshold,
        ))

    return EstateSummary(
        scheduled_count=len(scheduled),
        dispatches_per_minute=round(dispatches_per_minute, 2),
        sub_5m_count=sub_5m_count,
        cpu_count=cpu_count,
        concurrency_cap=concurrency_cap,
        issues=issues,
    )


__all__ = [
    "Issue",
    "Report",
    "AnalysisContext",
    "PipelineCommand",
    "EstateSummary",
    "RULES",
    "RULE_METADATA",
    "SEVERITY_WEIGHT",
    "SEVERITY_ORDER",
    "OPERATIONAL_RISK_ORDER",
    "TIMING_CODES",
    "INLINE_SEARCH_PANEL_LIMIT",
    "analyze_spl",
    "analyze_dashboard_xml",
    "analyze_estate",
    "build_context",
    "build_savedsearch_report",
    "build_dashboard_report",
    "analyze_many",
    "estimate_cost",
    "parse_splunk_time_modifier",
    "cron_to_interval_seconds",
    "savedsearch_checksum",
    "dashboard_checksum",
]
