"""Unit tests for the analyzer. Pure stdlib, no Splunk required."""
import os

from lib.analyzer import (
    analyze_spl,
    analyze_dashboard_xml,
    build_savedsearch_report,
    cron_to_interval_seconds,
    parse_splunk_time_modifier,
    TIMING_CODES,
)

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def _load(name):
    with open(os.path.join(FIXTURES, name), "r", encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------------------
# SPL rules (original, refreshed for v1.1.0 scheduled-only semantics)
# ---------------------------------------------------------------------------

def test_missing_index_flagged_critical():
    # MISSING_INDEX is environment-agnostic — fires whether scheduled or not.
    issues = analyze_spl('sourcetype=access_combined status=500 | stats count')
    codes = [i.code for i in issues]
    assert "MISSING_INDEX" in codes
    assert next(i for i in issues if i.code == "MISSING_INDEX").severity == "critical"


def test_wildcard_index_flagged_critical():
    # WILDCARD_INDEX fires on scheduled saved searches when WLM is NOT
    # enforced. In this environment the default is suppressed (WLM caps
    # broad-search runtime — see test_e2e_environment_policy.py).
    issues = analyze_spl('index=* sourcetype=foo | stats count',
                        is_scheduled=True, workload_management_enforced=False)
    assert any(i.code == "WILDCARD_INDEX" and i.severity == "critical" for i in issues)


def test_leading_wildcard_flagged_medium_on_scheduled():
    # LEADING_WILDCARD downgraded to medium and scoped to scheduled.
    issues = analyze_spl('index=web *error | stats count', is_scheduled=True)
    assert any(i.code == "LEADING_WILDCARD" and i.severity == "medium" for i in issues)


def test_field_leading_wildcard_flagged():
    issues = analyze_spl('index=web host=*prod | stats count', is_scheduled=True)
    assert any(i.code == "LEADING_WILDCARD" for i in issues)


def test_trailing_wildcard_not_flagged():
    issues = analyze_spl('index=web error* | stats count', is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


def test_quoted_wildcard_not_flagged():
    issues = analyze_spl('index=web "*error literal" | stats count', is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


def test_transaction_flagged_high():
    issues = analyze_spl('index=web | transaction host')
    assert any(i.code == "HEAVY_TRANSACTION" and i.severity == "high" for i in issues)


def test_join_flagged_medium():
    issues = analyze_spl('index=web | join host [search index=auth]')
    assert any(i.code == "HEAVY_JOIN" and i.severity == "medium" for i in issues)


def test_dedup_flagged_medium():
    issues = analyze_spl('index=web | dedup host')
    assert any(i.code == "HEAVY_DEDUP" for i in issues)


def test_unbounded_time_on_scheduled_search():
    issues = analyze_spl(
        'index=web | stats count',
        dispatch_earliest=None,
        cron_schedule='0 * * * *',
        is_scheduled=True,
    )
    assert any(i.code == "UNBOUNDED_TIME" and i.severity == "high" for i in issues)


def test_bounded_time_not_flagged():
    issues = analyze_spl(
        'index=web earliest=-1h latest=now | stats count',
        dispatch_earliest='-1h',
        is_scheduled=True,
    )
    assert not any(i.code == "UNBOUNDED_TIME" for i in issues)


def test_high_frequency_cron():
    issues = analyze_spl(
        'index=web earliest=-5m | stats count',
        dispatch_earliest='-5m',
        cron_schedule='* * * * *',
        is_scheduled=True,
    )
    assert any(i.code == "HIGH_FREQ_CRON" for i in issues)


def test_realtime_flagged():
    issues = analyze_spl(
        'index=web | stats count',
        dispatch_earliest='rt-30s',
        is_scheduled=True,
    )
    assert any(i.code == "REALTIME_SEARCH" for i in issues)


def test_clean_search_no_issues():
    # Cron interval (15m) and dispatch window (15m) match exactly — no timing
    # rules fire and no syntax rules apply.
    issues = analyze_spl(
        'index=payments sourcetype=tx status=failed earliest=-15m latest=now | stats count by host',
        dispatch_earliest='-15m',
        dispatch_latest='now',
        cron_schedule='*/15 * * * *',
        is_scheduled=True,
    )
    assert issues == []


# ---------------------------------------------------------------------------
# Fixture-driven tests
# ---------------------------------------------------------------------------

def test_bad_search_fixture_no_index():
    spl = _load("bad_search_no_index.spl")
    issues = analyze_spl(spl, is_scheduled=True)
    assert "MISSING_INDEX" in {i.code for i in issues}


def test_bad_search_fixture_leading_wildcard():
    spl = _load("bad_search_leading_wildcard.spl")
    issues = analyze_spl(spl, is_scheduled=True)
    assert "LEADING_WILDCARD" in {i.code for i in issues}


def test_bad_search_fixture_kitchen_sink():
    # Run with WLM enforcement OFF so WILDCARD_INDEX still fires — this is
    # a "kitchen sink" test of all rules, not a default-environment test.
    spl = _load("bad_search_kitchen_sink.spl")
    issues = analyze_spl(
        spl, dispatch_earliest='', cron_schedule='* * * * *',
        is_scheduled=True, workload_management_enforced=False,
    )
    codes = {i.code for i in issues}
    assert {"WILDCARD_INDEX", "LEADING_WILDCARD", "HEAVY_TRANSACTION",
            "HEAVY_JOIN", "HEAVY_DEDUP", "HIGH_FREQ_CRON"} <= codes


# ---------------------------------------------------------------------------
# Dashboard XML
# ---------------------------------------------------------------------------

def test_dashboard_too_many_inline_searches():
    xml = _load("bad_dashboard_inline_searches.xml")
    issues = analyze_dashboard_xml(xml)
    assert "TOO_MANY_INLINE_SEARCHES" in {i.code for i in issues}


def test_dashboard_parse_error():
    issues = analyze_dashboard_xml("<dashboard><not-closed>")
    assert any(i.code == "DASHBOARD_PARSE_ERROR" for i in issues)


def test_dashboard_inline_search_missing_index_inherited():
    # Dashboards only surface a small set of "bad regardless of context"
    # findings. MISSING_INDEX is one of them.
    xml = """<dashboard><row><panel><chart><search>
        <query>sourcetype=access_combined status=500 | stats count</query>
    </search></chart></panel></row></dashboard>"""
    issues = analyze_dashboard_xml(xml)
    codes = {i.code for i in issues}
    assert "MISSING_INDEX" in codes


def test_dashboard_does_not_flag_wildcard_or_leading_wildcard():
    # Dashboards are interactive — wildcards are explicitly tolerated here.
    xml = """<dashboard><row><panel><chart><search>
        <query>index=* *error | stats count</query>
    </search></chart></panel></row></dashboard>"""
    issues = analyze_dashboard_xml(xml)
    codes = {i.code for i in issues}
    assert "WILDCARD_INDEX" not in codes
    assert "LEADING_WILDCARD" not in codes


def test_good_dashboard_no_inline_complaint():
    xml = _load("good_dashboard_base_search.xml")
    issues = analyze_dashboard_xml(xml)
    assert not any(i.code == "TOO_MANY_INLINE_SEARCHES" for i in issues)


# ---------------------------------------------------------------------------
# Report builders
# ---------------------------------------------------------------------------

def test_build_savedsearch_report_rollup():
    entry = {
        "name": "Daily Failures",
        "acl": {"app": "payments", "owner": "asmith"},
        "content": {
            "search": "index=* | transaction host",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-1h",
            "cron_schedule": "0 * * * *",
        },
    }
    # WLM-strict mode so the index=* keeps producing a critical for this
    # rollup assertion. The default-env behaviour is covered by the e2e suite.
    report = build_savedsearch_report(entry, workload_management_enforced=False)
    assert report.kind == "savedsearch"
    assert report.app == "payments"
    assert report.owner == "asmith"
    assert report.top_severity == "critical"
    assert report.score > 0
    assert len(report.checksum) == 64  # sha256 hex


def test_report_is_actionable_threshold():
    entry = {
        "name": "T",
        "acl": {"app": "foo", "owner": "u"},
        "content": {"search": "index=ok | dedup host", "is_scheduled": "0"},
    }
    report = build_savedsearch_report(entry)
    # Heavy commands still fire on ad-hoc reports — score is medium.
    assert report.is_actionable("medium") is True
    assert report.is_actionable("high") is False


def test_clean_report_not_actionable():
    entry = {
        "name": "Clean",
        "acl": {"app": "ok", "owner": "u"},
        "content": {
            "search": "index=ok earliest=-10m | stats count",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-10m",
            "dispatch.latest_time": "now",
            "cron_schedule": "*/10 * * * *",
        },
    }
    report = build_savedsearch_report(entry)
    assert report.issues == []
    assert report.is_actionable("low") is False


# ===========================================================================
# v1.1.0 — workplace-norm relaxations
# ===========================================================================

def test_surrounded_wildcard_not_flagged_on_scheduled():
    # *word* is an accepted pattern. Even on a scheduled search.
    issues = analyze_spl('index=web *error* | stats count', is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


def test_surrounded_field_wildcard_not_flagged():
    # host=*prod* — surrounded — must not fire.
    issues = analyze_spl('index=web host=*prod* | stats count', is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


def test_bare_leading_wildcard_still_flagged_on_scheduled():
    # *prod (bare leading) should still fire medium when scheduled.
    issues = analyze_spl('index=web host=*prod | stats count', is_scheduled=True)
    lw = [i for i in issues if i.code == "LEADING_WILDCARD"]
    assert lw and lw[0].severity == "medium"


def test_wildcard_index_skipped_on_adhoc():
    # index=* on an interactive (non-scheduled) search must not fire.
    issues = analyze_spl('index=* sourcetype=access | stats count', is_scheduled=False)
    assert not any(i.code == "WILDCARD_INDEX" for i in issues)


def test_leading_wildcard_skipped_on_adhoc():
    issues = analyze_spl('index=web *error | stats count', is_scheduled=False)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


def test_allow_surrounded_false_flips_back_on():
    # When the toggle is off, *word* gets flagged like any other leading-*.
    issues = analyze_spl(
        'index=web *error* | stats count',
        is_scheduled=True,
        allow_surrounded_wildcards=False,
    )
    assert any(i.code == "LEADING_WILDCARD" for i in issues)


# ---------------------------------------------------------------------------
# Time-modifier and cron helpers
# ---------------------------------------------------------------------------

def test_parse_time_modifier_basic_units():
    assert parse_splunk_time_modifier("-7d") == 7 * 86400
    assert parse_splunk_time_modifier("-1h") == 3600
    assert parse_splunk_time_modifier("-30m") == 30 * 60
    assert parse_splunk_time_modifier("-15s") == 15
    assert parse_splunk_time_modifier("-1w") == 7 * 86400


def test_parse_time_modifier_with_snap():
    # @-suffix is ignored — used for boundary alignment, not magnitude.
    assert parse_splunk_time_modifier("-1h@h") == 3600
    assert parse_splunk_time_modifier("-30d@d") == 30 * 86400


def test_parse_time_modifier_now_and_unbounded():
    assert parse_splunk_time_modifier("now") == 0
    assert parse_splunk_time_modifier("") is None
    assert parse_splunk_time_modifier("0") is None
    assert parse_splunk_time_modifier(None) is None
    assert parse_splunk_time_modifier("nonsense") is None


def test_parse_time_modifier_bare_snaps():
    # @y, @mon etc. are treated as approximate "year ago", "month ago".
    assert parse_splunk_time_modifier("@y") == 365 * 86400
    assert parse_splunk_time_modifier("@mon") == 30 * 86400


def test_parse_time_modifier_rejects_realtime():
    assert parse_splunk_time_modifier("rt-30s") is None
    assert parse_splunk_time_modifier("rt") is None


def test_cron_to_interval_every_minute():
    assert cron_to_interval_seconds("* * * * *") == 60


def test_cron_to_interval_step_minutes():
    assert cron_to_interval_seconds("*/5 * * * *") == 300
    assert cron_to_interval_seconds("*/15 * * * *") == 900


def test_cron_to_interval_hourly_and_step_hours():
    assert cron_to_interval_seconds("0 * * * *") == 3600
    assert cron_to_interval_seconds("0 */6 * * *") == 6 * 3600


def test_cron_to_interval_daily():
    assert cron_to_interval_seconds("0 0 * * *") == 86400


def test_cron_to_interval_invalid_returns_none():
    assert cron_to_interval_seconds("") is None
    assert cron_to_interval_seconds(None) is None
    assert cron_to_interval_seconds("not a cron") is None
    assert cron_to_interval_seconds("*/bad * * * *") is None


# ---------------------------------------------------------------------------
# New timing rules
# ---------------------------------------------------------------------------

def test_long_time_window_fires_above_threshold():
    issues = analyze_spl(
        'index=web earliest=-7d | tstats count where index=web',
        dispatch_earliest='-7d', dispatch_latest='now',
        cron_schedule='0 0 * * *', is_scheduled=True,
    )
    codes = {i.code for i in issues}
    assert "LONG_TIME_WINDOW" in codes
    assert any(i.code == "LONG_TIME_WINDOW" and i.severity == "high" for i in issues)


def test_long_time_window_respects_custom_threshold():
    # A 6-hour window should NOT fire when the threshold is set to 12h.
    issues = analyze_spl(
        'index=web | stats count',
        dispatch_earliest='-6h', dispatch_latest='now',
        cron_schedule='0 * * * *', is_scheduled=True,
        long_window_threshold_secs=12 * 3600,
    )
    assert not any(i.code == "LONG_TIME_WINDOW" for i in issues)


def test_window_frequency_mismatch_fires_on_overlap():
    # */5 cron + -7d window → ~2000x overlap.
    issues = analyze_spl(
        'index=web earliest=-7d | stats count',
        dispatch_earliest='-7d', dispatch_latest='now',
        cron_schedule='*/5 * * * *', is_scheduled=True,
    )
    assert any(i.code == "WINDOW_FREQUENCY_MISMATCH" and i.severity == "high" for i in issues)


def test_window_frequency_mismatch_silent_when_aligned():
    # cron */15 + earliest -15m: no overlap.
    issues = analyze_spl(
        'index=web earliest=-15m | stats count',
        dispatch_earliest='-15m', dispatch_latest='now',
        cron_schedule='*/15 * * * *', is_scheduled=True,
    )
    assert not any(i.code == "WINDOW_FREQUENCY_MISMATCH" for i in issues)


def test_cron_vs_dispatch_mismatch_data_gap():
    # cron hourly + window 15m → 45 minutes per hour silently dropped.
    issues = analyze_spl(
        'index=web | stats count',
        dispatch_earliest='-15m', dispatch_latest='now',
        cron_schedule='0 * * * *', is_scheduled=True,
    )
    assert any(i.code == "CRON_VS_DISPATCH_MISMATCH" and i.severity == "medium" for i in issues)


def test_no_summary_index_large_window_fires_on_raw_aggregation():
    issues = analyze_spl(
        'index=web | stats count by host',
        dispatch_earliest='-30d', dispatch_latest='now',
        cron_schedule='0 0 * * *', is_scheduled=True,
    )
    assert any(i.code == "NO_SUMMARY_INDEX_LARGE_WINDOW" for i in issues)


def test_no_summary_index_large_window_silent_when_tstats_used():
    issues = analyze_spl(
        '| tstats count where index=web by host',
        dispatch_earliest='-30d', dispatch_latest='now',
        cron_schedule='0 0 * * *', is_scheduled=True,
    )
    assert not any(i.code == "NO_SUMMARY_INDEX_LARGE_WINDOW" for i in issues)


def test_no_summary_index_large_window_silent_when_collect_used():
    issues = analyze_spl(
        'index=web | stats count by host | collect index=summary',
        dispatch_earliest='-30d', dispatch_latest='now',
        cron_schedule='0 0 * * *', is_scheduled=True,
    )
    assert not any(i.code == "NO_SUMMARY_INDEX_LARGE_WINDOW" for i in issues)


def test_no_tstats_on_accel_index_fires_on_stats():
    issues = analyze_spl(
        'index=web | stats count by host',
        dispatch_earliest='-1h', dispatch_latest='now',
        cron_schedule='0 * * * *', is_scheduled=True,
        accelerated_indexes=["web", "security"],
    )
    assert any(i.code == "NO_TSTATS_ON_ACCEL_INDEX" and i.severity == "low" for i in issues)


def test_no_tstats_on_accel_index_silent_when_tstats_used():
    issues = analyze_spl(
        '| tstats count where index=web by host',
        dispatch_earliest='-1h', dispatch_latest='now',
        cron_schedule='0 * * * *', is_scheduled=True,
        accelerated_indexes=["web"],
    )
    assert not any(i.code == "NO_TSTATS_ON_ACCEL_INDEX" for i in issues)


def test_heavy_cmd_high_freq_fires_for_transaction_each_minute():
    issues = analyze_spl(
        'index=web earliest=-15m | transaction session_id',
        dispatch_earliest='-15m', dispatch_latest='now',
        cron_schedule='*/1 * * * *', is_scheduled=True,
    )
    codes = {i.code for i in issues}
    assert "HEAVY_TRANSACTION" in codes
    assert "HEAVY_CMD_HIGH_FREQ" in codes
    assert any(i.code == "HEAVY_CMD_HIGH_FREQ" and i.severity == "high" for i in issues)


def test_heavy_cmd_high_freq_silent_when_cron_is_hourly():
    issues = analyze_spl(
        'index=web earliest=-15m | transaction session_id',
        dispatch_earliest='-15m', dispatch_latest='now',
        cron_schedule='0 * * * *', is_scheduled=True,
    )
    assert not any(i.code == "HEAVY_CMD_HIGH_FREQ" for i in issues)


def test_timing_codes_constant_lists_new_rules():
    # Helps the emailer know which rules drive the "cost story" lead line.
    expected = {
        "LONG_TIME_WINDOW", "WINDOW_FREQUENCY_MISMATCH",
        "CRON_VS_DISPATCH_MISMATCH", "NO_SUMMARY_INDEX_LARGE_WINDOW",
        "HEAVY_CMD_HIGH_FREQ",
    }
    assert expected <= TIMING_CODES


# ---------------------------------------------------------------------------
# Pipeline tests: report builder + scheduled-only semantics
# ---------------------------------------------------------------------------

def test_adhoc_index_star_and_surrounded_wildcard_produce_zero_findings():
    # The canonical "analyst running a one-off" pattern.
    entry = {
        "name": "Analyst ad-hoc",
        "acl": {"app": "search", "owner": "analyst"},
        "content": {
            "search": "index=* *word* | stats count",
            "is_scheduled": "0",
        },
    }
    report = build_savedsearch_report(entry)
    assert report.issues == []
    assert report.is_actionable("low") is False


def test_scheduled_index_star_still_critical():
    entry = {
        "name": "Bad scheduled",
        "acl": {"app": "ops", "owner": "ops"},
        "content": {
            "search": "index=* earliest=-15m | stats count",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-15m",
            "cron_schedule": "*/15 * * * *",
        },
    }
    report = build_savedsearch_report(entry, workload_management_enforced=False)
    assert report.top_severity == "critical"
    assert any(i.code == "WILDCARD_INDEX" for i in report.issues)


def test_report_carries_schedule_metadata():
    entry = {
        "name": "Hourly",
        "acl": {"app": "ops", "owner": "ops"},
        "content": {
            "search": "index=web earliest=-1h | stats count",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-1h",
            "dispatch.latest_time": "now",
            "cron_schedule": "0 * * * *",
        },
    }
    report = build_savedsearch_report(entry)
    assert report.is_scheduled is True
    assert report.cron_schedule == "0 * * * *"
    assert report.cron_interval_seconds == 3600
    assert report.window_seconds == 3600


def test_build_savedsearch_report_threads_accelerated_indexes():
    entry = {
        "name": "Accel test",
        "acl": {"app": "ops", "owner": "ops"},
        "content": {
            "search": "index=web earliest=-1h | stats count by host",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-1h",
            "dispatch.latest_time": "now",
            "cron_schedule": "0 * * * *",
        },
    }
    report = build_savedsearch_report(entry, accelerated_indexes=["web"])
    assert any(i.code == "NO_TSTATS_ON_ACCEL_INDEX" for i in report.issues)
