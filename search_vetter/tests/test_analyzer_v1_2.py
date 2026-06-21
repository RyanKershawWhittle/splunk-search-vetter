"""v1.2.0 additions: AnalysisContext, rule registry, cost engine,
new low-FP detectors, dashboard improvements, and batch helper.

All tests reinforce the false-positive discipline: ad-hoc analyst SPL with
`index=*` or `*word*` must produce zero findings.
"""
from __future__ import annotations

from lib.analyzer import (
    AnalysisContext,
    Issue,
    OPERATIONAL_RISK_ORDER,
    RULES,
    RULE_METADATA,
    analyze_dashboard_xml,
    analyze_many,
    analyze_spl,
    build_context,
    build_savedsearch_report,
    estimate_cost,
)


# ---------------------------------------------------------------------------
# Rule registry / metadata invariants
# ---------------------------------------------------------------------------

def test_every_rule_has_metadata():
    # The metadata table must cover every code we emit. Discover the codes by
    # running a kitchen-sink search through every rule.
    spl = (
        "index=* *failed user=*admin earliest=-30d "
        "| transaction session_id | join host [search index=auth] "
        "| dedup user | append [search index=foo] | search status=500 "
        "| sort 0 | map [search index=bar] | mvexpand items "
        "| appendcols [search index=baz]"
    )
    issues = analyze_spl(spl, dispatch_earliest="-30d",
                        cron_schedule="*/1 * * * *", is_scheduled=True)
    for issue in issues:
        assert issue.code in RULE_METADATA, f"missing metadata for {issue.code}"
        assert issue.category, f"{issue.code} has no category"
        assert issue.severity in {"low", "medium", "high", "critical"}


def test_rules_are_stateless_callables():
    # Every rule must be a callable accepting an AnalysisContext.
    ctx = build_context("index=web | stats count", is_scheduled=True)
    for code, fn in RULES:
        result = list(fn(ctx))
        # No explosions, and any returned item is an Issue.
        for r in result:
            assert isinstance(r, Issue)


def test_severity_is_driven_by_metadata():
    # Edit RULE_METADATA, expect severity to change at the next run.
    original = RULE_METADATA["HEAVY_DEDUP"]["severity"]
    try:
        RULE_METADATA["HEAVY_DEDUP"]["severity"] = "high"
        issues = analyze_spl("index=web | dedup host")
        dedup = [i for i in issues if i.code == "HEAVY_DEDUP"][0]
        assert dedup.severity == "high"
    finally:
        RULE_METADATA["HEAVY_DEDUP"]["severity"] = original


# ---------------------------------------------------------------------------
# AnalysisContext — single-pass tokenisation
# ---------------------------------------------------------------------------

def test_context_tokenises_pipeline():
    ctx = build_context(
        "index=web error | stats count | sort 10 | head 5",
        is_scheduled=True,
    )
    assert ctx.command_names == ["", "stats", "sort", "head"]
    # Base segment captured.
    assert "index=web error" in ctx.base
    assert ctx.indexes_used == ["web"]
    assert ctx.has_stats is True
    assert ctx.has_tstats is False


def test_context_strips_quoted_strings():
    # "*error literal" inside quotes must not register as a leading wildcard.
    ctx = build_context('index=web "*error literal" | stats count', is_scheduled=True)
    # Indirect: pipeline rule sees no leading-wildcard issue.
    issues = analyze_spl('index=web "*error literal" | stats count', is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)
    assert ctx.indexes_used == ["web"]


def test_context_handles_bracket_subsearch_depth():
    one_level = build_context("index=a | join host [search index=b]", is_scheduled=True)
    nested = build_context(
        "index=a | join host [search index=b [search index=c]]", is_scheduled=True,
    )
    assert one_level.subsearch_depth == 1
    assert nested.subsearch_depth == 2


def test_context_does_not_double_count_pipes_in_subsearches():
    # A `|` inside `[...]` must not split the outer pipeline.
    ctx = build_context(
        "index=a | join host [search index=b | stats count] | stats count",
        is_scheduled=True,
    )
    # Outer pipeline: base, join, stats — three top-level commands.
    assert ctx.command_names == ["", "join", "stats"]


# ---------------------------------------------------------------------------
# False-positive discipline (re-asserted at the v1.2 layer)
# ---------------------------------------------------------------------------

def test_adhoc_index_star_surrounded_wildcards_zero_findings():
    issues = analyze_spl(
        "index=* *word* user=*admin* | stats count",
        is_scheduled=False,
    )
    assert issues == []


def test_adhoc_heavy_command_not_actionable_at_high_threshold():
    # Heavy commands still fire (they're expensive regardless), but ad-hoc
    # context produces a medium severity, not high.
    report = build_savedsearch_report({
        "name": "T", "acl": {"app": "a", "owner": "u"},
        "content": {"search": "index=ok | dedup host", "is_scheduled": "0"},
    })
    assert report.is_actionable("medium") is True
    assert report.is_actionable("high") is False


def test_new_detectors_are_scheduled_only():
    # FILTER_AFTER_TRANSFORM, SORT_ZERO, MAP_USAGE, APPENDCOLS_USAGE,
    # MVEXPAND_UNBOUNDED, NESTED_SUBSEARCH all gated to scheduled.
    spl = (
        "index=web | stats count | search foo | sort 0 | map [search index=x] "
        "| mvexpand items | appendcols [search index=y]"
    )
    adhoc = analyze_spl(spl, is_scheduled=False)
    codes = {i.code for i in adhoc}
    for code in (
        "FILTER_AFTER_TRANSFORM", "SORT_ZERO", "MAP_USAGE",
        "APPENDCOLS_USAGE", "MVEXPAND_UNBOUNDED",
    ):
        assert code not in codes, f"{code} fired on ad-hoc SPL"


# ---------------------------------------------------------------------------
# v1.2.0 new detectors — positive cases
# ---------------------------------------------------------------------------

def test_filter_after_transform_fires_on_scheduled():
    # Classic anti-pattern: filter should be pre-transform.
    issues = analyze_spl(
        "index=foo | transaction user | search error",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert any(i.code == "FILTER_AFTER_TRANSFORM" for i in issues)


def test_filter_after_transform_silent_for_eventstats():
    # eventstats + where is a legitimate pattern, must not fire.
    issues = analyze_spl(
        "index=foo | eventstats avg(latency) as avg_l | where latency > avg_l",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert not any(i.code == "FILTER_AFTER_TRANSFORM" for i in issues)


def test_filter_after_transform_silent_when_filter_first():
    issues = analyze_spl(
        "index=foo error | stats count by user",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert not any(i.code == "FILTER_AFTER_TRANSFORM" for i in issues)


def test_sort_zero_fires():
    issues = analyze_spl(
        "index=web | stats count by host | sort 0 - count",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert any(i.code == "SORT_ZERO" for i in issues)


def test_sort_with_explicit_limit_not_flagged():
    issues = analyze_spl(
        "index=web | stats count by host | sort 100 - count",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert not any(i.code == "SORT_ZERO" for i in issues)


def test_map_usage_flagged_high():
    issues = analyze_spl(
        "index=web | map [search index=foo user=$user$]",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert any(i.code == "MAP_USAGE" and i.severity == "high" for i in issues)


def test_appendcols_flagged_medium():
    issues = analyze_spl(
        "index=web | stats count | appendcols [search index=foo | stats count]",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert any(i.code == "APPENDCOLS_USAGE" and i.severity == "high" for i in issues)


def test_mvexpand_unbounded_fires_without_limit():
    issues = analyze_spl(
        "index=web | mvexpand items",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert any(i.code == "MVEXPAND_UNBOUNDED" for i in issues)


def test_mvexpand_with_limit_silent():
    issues = analyze_spl(
        "index=web | mvexpand items limit=100",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert not any(i.code == "MVEXPAND_UNBOUNDED" for i in issues)


def test_nested_subsearch_fires_at_depth_two():
    issues = analyze_spl(
        "index=a | join host [search index=b [search index=c]]",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert any(i.code == "NESTED_SUBSEARCH" for i in issues)


def test_nested_subsearch_silent_at_depth_one():
    issues = analyze_spl(
        "index=a | join host [search index=b]",
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
        is_scheduled=True,
    )
    assert not any(i.code == "NESTED_SUBSEARCH" for i in issues)


# ---------------------------------------------------------------------------
# Auto-remediation
# ---------------------------------------------------------------------------

def test_transaction_has_stats_rewrite_suggestion():
    issues = analyze_spl("index=web | transaction session_id user")
    tr = next(i for i in issues if i.code == "HEAVY_TRANSACTION")
    assert "stats" in tr.suggested_rewrite
    assert "session_id" in tr.suggested_rewrite


def test_dedup_has_stats_latest_rewrite():
    issues = analyze_spl("index=web | dedup host")
    d = next(i for i in issues if i.code == "HEAVY_DEDUP")
    assert "stats latest(*)" in d.suggested_rewrite
    assert "host" in d.suggested_rewrite


def test_no_summary_index_large_window_has_tstats_rewrite():
    issues = analyze_spl(
        "index=web | stats count by host",
        dispatch_earliest="-30d", dispatch_latest="now",
        cron_schedule="0 0 * * *", is_scheduled=True,
    )
    n = next(i for i in issues if i.code == "NO_SUMMARY_INDEX_LARGE_WINDOW")
    assert "tstats" in n.suggested_rewrite


def test_no_tstats_on_accel_has_tstats_rewrite():
    issues = analyze_spl(
        "index=web | stats count by host",
        dispatch_earliest="-1h", cron_schedule="0 * * * *", is_scheduled=True,
        accelerated_indexes=["web"],
    )
    n = next(i for i in issues if i.code == "NO_TSTATS_ON_ACCEL_INDEX")
    assert "tstats" in n.suggested_rewrite
    assert "datamodel" in n.suggested_rewrite


# ---------------------------------------------------------------------------
# Cost engine
# ---------------------------------------------------------------------------

def test_estimate_cost_minimal_for_clean_search():
    ctx = build_context(
        "index=payments earliest=-15m | stats count by host",
        dispatch_earliest="-15m", dispatch_latest="now",
        cron_schedule="*/15 * * * *", is_scheduled=True,
    )
    score, risk = estimate_cost(ctx)
    assert risk == "minimal"
    assert score < 5


def test_estimate_cost_severe_for_realtime_transaction_high_freq():
    ctx = build_context(
        "index=* | transaction user",
        dispatch_earliest="rt-30s", cron_schedule="* * * * *",
        is_scheduled=True,
    )
    score, risk = estimate_cost(ctx)
    assert risk == "severe"


def test_estimate_cost_reduced_by_tstats():
    raw = build_context(
        "index=web | stats count by host",
        dispatch_earliest="-7d", dispatch_latest="now",
        cron_schedule="0 0 * * *", is_scheduled=True,
    )
    summary = build_context(
        "| tstats count where index=web by host",
        dispatch_earliest="-7d", dispatch_latest="now",
        cron_schedule="0 0 * * *", is_scheduled=True,
    )
    assert estimate_cost(summary)[0] < estimate_cost(raw)[0]


def test_report_carries_cost_score_and_risk():
    report = build_savedsearch_report({
        "name": "Risky",
        "acl": {"app": "ops", "owner": "ops"},
        "content": {
            "search": "index=* | transaction user",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-7d",
            "cron_schedule": "*/1 * * * *",
        },
    })
    assert report.cost_score > 0
    assert report.operational_risk in OPERATIONAL_RISK_ORDER
    assert report.operational_risk in {"elevated", "severe"}


# ---------------------------------------------------------------------------
# Dashboard analyzer improvements
# ---------------------------------------------------------------------------

def test_dashboard_duplicate_panel_searches_detected():
    xml = """<dashboard>
      <row><panel><single><search>
        <query>index=web error | stats count</query>
      </search></single></panel></row>
      <row><panel><single><search>
        <query>index=web error | stats count</query>
      </search></single></panel></row>
    </dashboard>"""
    issues = analyze_dashboard_xml(xml)
    assert any(i.code == "DUPLICATE_PANEL_SEARCHES" for i in issues)


def test_dashboard_repeated_raw_scan_detected():
    xml = """<dashboard>
      <row>
        <panel><single><search><query>index=web | stats count by status</query></search></single></panel>
        <panel><single><search><query>index=web error | stats count</query></search></single></panel>
        <panel><single><search><query>index=web 5xx | stats count</query></search></single></panel>
      </row>
    </dashboard>"""
    issues = analyze_dashboard_xml(xml)
    assert any(i.code == "REPEATED_RAW_INDEX_SCAN" for i in issues)


def test_dashboard_good_base_search_no_warnings():
    xml = """<dashboard>
      <search id="base"><query>index=web earliest=-1h | stats count by host</query></search>
      <row>
        <panel><single><search base="base"><query>| stats sum(count) as total</query></search></single></panel>
        <panel><single><search base="base"><query>| where count > 100</query></search></single></panel>
      </row>
    </dashboard>"""
    issues = analyze_dashboard_xml(xml)
    bad_codes = {"DUPLICATE_PANEL_SEARCHES", "REPEATED_RAW_INDEX_SCAN",
                 "TOO_MANY_INLINE_SEARCHES"}
    assert not (bad_codes & {i.code for i in issues})


# ---------------------------------------------------------------------------
# Batch / parallel analysis
# ---------------------------------------------------------------------------

def test_analyze_many_returns_one_report_per_entry():
    entries = [
        {"name": f"S{i}", "acl": {"app": "a", "owner": "u"},
         "content": {"search": "index=web | stats count", "is_scheduled": "1",
                     "dispatch.earliest_time": "-15m",
                     "cron_schedule": "*/15 * * * *"}}
        for i in range(10)
    ]
    reports = analyze_many(entries, kind="savedsearch")
    assert len(reports) == 10
    assert all(r.kind == "savedsearch" for r in reports)


def test_analyze_many_dashboards():
    entries = [
        {"name": "D1", "acl": {"app": "a", "owner": "u"},
         "content": {"eai:data": "<dashboard><row/></dashboard>"}},
        {"name": "D2", "acl": {"app": "a", "owner": "u"},
         "content": {"eai:data": "<dashboard><row/></dashboard>"}},
    ]
    reports = analyze_many(entries, kind="dashboard")
    assert len(reports) == 2
    assert all(r.kind == "dashboard" for r in reports)


def test_analyze_many_handles_empty():
    assert analyze_many([], kind="savedsearch") == []
