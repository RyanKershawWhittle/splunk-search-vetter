"""v1.5.0 enterprise detector + parser hardening tests.

Covers:
  * 10 new rules: MACRO_OPAQUE, SUBSEARCH_NO_BOUND, REX_MAX_MATCH_UNBOUNDED,
    REX_REDOS_RISK, EXPENSIVE_LOOKUP_LOCAL, EXCESSIVE_FIELD_EXTRACTION,
    OUTPUTLOOKUP_OVERWRITE, DELETE_COMMAND, SCRIPT_COMMAND, CRAWL_COMMAND,
    plus HEAVY_APPENDPIPE and HEAVY_SELFJOIN.
  * Expanded cron parser: list and range support.
  * Dashboard Studio JSON walker.
  * Macro-only-search suppression of MISSING_INDEX.
"""
from __future__ import annotations

from lib.analyzer import (
    analyze_spl,
    analyze_dashboard_xml,
    build_savedsearch_report,
    cron_to_interval_seconds,
)


# ---- Heavy command additions ----------------------------------------------

def test_appendpipe_flagged():
    issues = analyze_spl("index=web | appendpipe [stats count by host]")
    assert any(i.code == "HEAVY_APPENDPIPE" and i.severity == "medium"
               for i in issues)


def test_selfjoin_flagged():
    issues = analyze_spl("index=web | selfjoin user")
    assert any(i.code == "HEAVY_SELFJOIN" and i.severity == "medium"
               for i in issues)


# ---- REX_MAX_MATCH_UNBOUNDED ----------------------------------------------

def test_rex_max_match_zero_flagged_on_scheduled():
    issues = analyze_spl(
        'index=web | rex max_match=0 "(?<token>\\w+)"',
        is_scheduled=True,
    )
    assert any(i.code == "REX_MAX_MATCH_UNBOUNDED" and i.severity == "high"
               for i in issues)


def test_rex_max_match_explicit_cap_silent():
    issues = analyze_spl(
        'index=web | rex max_match=10 "(?<token>\\w+)"',
        is_scheduled=True,
    )
    assert not any(i.code == "REX_MAX_MATCH_UNBOUNDED" for i in issues)


def test_rex_without_max_match_silent():
    issues = analyze_spl(
        'index=web | rex "(?<status>\\d+)"',
        is_scheduled=True,
    )
    assert not any(i.code == "REX_MAX_MATCH_UNBOUNDED" for i in issues)


# ---- REX_REDOS_RISK -------------------------------------------------------

def test_rex_redos_pattern_flagged():
    issues = analyze_spl(
        'index=web | rex "(.*)+(?<x>\\w+)"',
        is_scheduled=True,
    )
    assert any(i.code == "REX_REDOS_RISK" and i.severity == "high"
               for i in issues)


def test_rex_safe_pattern_silent():
    issues = analyze_spl(
        'index=web | rex "(?<id>[a-z0-9]+)"',
        is_scheduled=True,
    )
    assert not any(i.code == "REX_REDOS_RISK" for i in issues)


# ---- EXPENSIVE_LOOKUP_LOCAL -----------------------------------------------

def test_lookup_local_true_flagged():
    issues = analyze_spl(
        "index=web | lookup local=t users.csv user OUTPUT department",
        is_scheduled=True,
    )
    assert any(i.code == "EXPENSIVE_LOOKUP_LOCAL" for i in issues)


def test_lookup_without_local_silent():
    issues = analyze_spl(
        "index=web | lookup users.csv user OUTPUT department",
        is_scheduled=True,
    )
    assert not any(i.code == "EXPENSIVE_LOOKUP_LOCAL" for i in issues)


# ---- EXCESSIVE_FIELD_EXTRACTION -------------------------------------------

def test_three_rex_commands_flagged():
    spl = ('index=web '
           '| rex "(?<a>\\w+)" '
           '| rex "(?<b>\\w+)" '
           '| rex "(?<c>\\w+)" '
           '| stats count')
    issues = analyze_spl(spl, is_scheduled=True)
    assert any(i.code == "EXCESSIVE_FIELD_EXTRACTION" for i in issues)


def test_two_extractions_silent():
    spl = ('index=web | rex "(?<a>\\w+)" | spath path=foo '
           '| stats count')
    issues = analyze_spl(spl, is_scheduled=True)
    assert not any(i.code == "EXCESSIVE_FIELD_EXTRACTION" for i in issues)


def test_mixed_extraction_commands_counted():
    spl = ('index=web | rex "(?<a>\\w+)" | extract pairdelim=";" '
           '| spath path=foo | stats count')
    issues = analyze_spl(spl, is_scheduled=True)
    assert any(i.code == "EXCESSIVE_FIELD_EXTRACTION" for i in issues)


# ---- OUTPUTLOOKUP_OVERWRITE -----------------------------------------------

def test_outputlookup_without_append_flagged():
    issues = analyze_spl(
        "index=web | stats count by host | outputlookup hosts.csv",
        is_scheduled=True,
    )
    assert any(i.code == "OUTPUTLOOKUP_OVERWRITE" and i.severity == "high"
               for i in issues)


def test_outputlookup_with_append_silent():
    issues = analyze_spl(
        "index=web | stats count by host | outputlookup append=t hosts.csv",
        is_scheduled=True,
    )
    assert not any(i.code == "OUTPUTLOOKUP_OVERWRITE" for i in issues)


# ---- Forbidden commands ---------------------------------------------------

def test_delete_command_flagged_critical():
    issues = analyze_spl("index=web error | delete", is_scheduled=True)
    assert any(i.code == "DELETE_COMMAND" and i.severity == "critical"
               for i in issues)


def test_script_command_flagged():
    issues = analyze_spl(
        "index=web | script my_custom_script foo bar",
        is_scheduled=True,
    )
    assert any(i.code == "SCRIPT_COMMAND" and i.severity == "high"
               for i in issues)


def test_crawl_command_flagged():
    issues = analyze_spl("| crawl root=/var/log", is_scheduled=True)
    assert any(i.code == "CRAWL_COMMAND" and i.severity == "high"
               for i in issues)


# ---- SUBSEARCH_NO_BOUND ---------------------------------------------------

def test_unbounded_subsearch_flagged():
    issues = analyze_spl(
        "index=web [search index=auth user=admin]",
        is_scheduled=True,
    )
    assert any(i.code == "SUBSEARCH_NO_BOUND" for i in issues)


def test_subsearch_with_head_silent():
    issues = analyze_spl(
        "index=web [search index=auth user=admin | head 1000 | fields user]",
        is_scheduled=True,
    )
    assert not any(i.code == "SUBSEARCH_NO_BOUND" for i in issues)


def test_subsearch_with_stats_silent():
    issues = analyze_spl(
        "index=web [search index=auth | stats values(user) by host]",
        is_scheduled=True,
    )
    assert not any(i.code == "SUBSEARCH_NO_BOUND" for i in issues)


# ---- MACRO_OPAQUE + macro-only MISSING_INDEX suppression ------------------

def test_macro_only_search_does_not_trip_missing_index():
    issues = analyze_spl(
        "`security_baseline_check`",
        is_scheduled=True,
        dispatch_earliest="-15m", cron_schedule="*/15 * * * *",
    )
    codes = {i.code for i in issues}
    assert "MISSING_INDEX" not in codes
    assert "MACRO_OPAQUE" in codes


def test_macro_with_args_recognised():
    issues = analyze_spl(
        "`my_macro(host, sourcetype)`",
        is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_macro_plus_explicit_index_not_macro_only():
    issues = analyze_spl(
        "index=web `enrichment_macro` | stats count",
        is_scheduled=True,
    )
    assert "MACRO_OPAQUE" not in {i.code for i in issues}


# ---- Expanded cron parser -------------------------------------------------

def test_cron_minute_list_uses_smallest_gap():
    assert cron_to_interval_seconds("0,10,20,30,40,50 * * * *") == 600


def test_cron_minute_list_irregular_uses_smallest_gap():
    assert cron_to_interval_seconds("5,15,25 * * * *") == 600


def test_cron_hour_list_recognised():
    assert cron_to_interval_seconds("30 2,14 * * *") == 12 * 3600


def test_cron_hour_range_recognised():
    assert cron_to_interval_seconds("0 9-17 * * *") == 3600


def test_cron_minute_range_recognised():
    assert cron_to_interval_seconds("5-10 * * * *") == 60


def test_cron_list_triggers_timing_rules():
    issues = analyze_spl(
        "index=web earliest=-15m | transaction session_id",
        dispatch_earliest="-15m", dispatch_latest="now",
        cron_schedule="0,1,2,3,4,5,6,7,8,9 * * * *",
        is_scheduled=True,
    )
    assert any(i.code == "HEAVY_CMD_HIGH_FREQ" for i in issues)


# ---- Dashboard Studio JSON walker -----------------------------------------

def test_dashboard_studio_definition_queries_extracted():
    xml = (
        '<dashboard version="2"><definition>'
        '{"dataSources": {'
        ' "ds1": {"options": {"query": "sourcetype=foo | stats count"}},'
        ' "ds2": {"options": {"query": "index=web | transaction host"}}'
        '}}'
        '</definition></dashboard>'
    )
    issues = analyze_dashboard_xml(xml)
    codes = {i.code for i in issues}
    assert "MISSING_INDEX" in codes
    # v1.7: heavy panel commands are reported via the dedicated
    # HEAVY_PANEL_SEARCH rule (lists `transaction`), not inherited HEAVY_*.
    heavy = next(i for i in issues if i.code == "HEAVY_PANEL_SEARCH")
    assert "transaction" in heavy.message or "transaction" in heavy.excerpt


def test_dashboard_studio_malformed_json_handled():
    xml = (
        '<dashboard version="2"><definition>'
        '{not valid json...'
        '</definition></dashboard>'
    )
    issues = analyze_dashboard_xml(xml)
    assert isinstance(issues, list)


def test_dashboard_studio_params_query_shape():
    xml = (
        '<dashboard version="2"><definition>'
        '{"dataSources": {"ds1": {"params": {"query": "| transaction x"}}}}'
        '</definition></dashboard>'
    )
    issues = analyze_dashboard_xml(xml)
    # v1.7: surfaced via HEAVY_PANEL_SEARCH (covers transaction/join/map/...).
    assert "HEAVY_PANEL_SEARCH" in {i.code for i in issues}


# ---- End-to-end realism ---------------------------------------------------

def test_realistic_bad_search_v1_5_combined():
    spl = (
        'index=web '
        '| rex max_match=0 "(?<a>\\w+)" '
        '| rex "(?<b>\\w+)" '
        '| rex "(?<c>\\w+)" '
        '| lookup local=t users.csv user '
        '| selfjoin user '
        '| outputlookup combined.csv'
    )
    issues = analyze_spl(
        spl, is_scheduled=True,
        dispatch_earliest="-1h", cron_schedule="0 * * * *",
    )
    codes = {i.code for i in issues}
    assert "REX_MAX_MATCH_UNBOUNDED" in codes
    assert "EXCESSIVE_FIELD_EXTRACTION" in codes
    assert "EXPENSIVE_LOOKUP_LOCAL" in codes
    assert "HEAVY_SELFJOIN" in codes
    assert "OUTPUTLOOKUP_OVERWRITE" in codes
    for issue in issues:
        assert issue.message
        assert issue.recommendation
        assert issue.category


def test_clean_search_unaffected_by_v1_5_additions():
    entry = {
        "name": "Clean",
        "acl": {"app": "ops", "owner": "ops"},
        "content": {
            "search": ("index=payments sourcetype=tx status=failed "
                      "earliest=-1h latest=now | stats count by host"),
            "is_scheduled": "1",
            "dispatch.earliest_time": "-1h",
            "dispatch.latest_time": "now",
            "cron_schedule": "0 * * * *",
        },
    }
    report = build_savedsearch_report(entry)
    assert report.issues == []
