"""End-to-end policy conformance tests.

Asserts the framework matches the stated environment rules:

  * `index=*` is permitted (Workload Management caps broad-search runtime).
    -> WILDCARD_INDEX must NOT fire by default.
  * Surrounded wildcards `*word*`, `*phrase here*` are permitted.
    -> LEADING_WILDCARD must NOT fire on those forms.
  * Generating commands (`| tstats`, `| inputlookup`, etc.) have no `index=`
    by design.
    -> MISSING_INDEX must NOT fire on those.
  * `| stats count by x | where count > 100` is the only correct way to
    filter on a derived stat.
    -> FILTER_AFTER_TRANSFORM must NOT fire when the post-transform
       filter is `where`.

Also exercises edge cases: escaped quotes, triple-backtick SPL comments,
`index IN (a, b, c)` syntax, dashboard analyst content.
"""
from __future__ import annotations

from lib.analyzer import (
    analyze_spl,
    analyze_dashboard_xml,
    build_savedsearch_report,
)


# ---- Environment policy: index=* allowed ---------------------------------

def test_scheduled_index_star_silent_under_workload_management():
    issues = analyze_spl(
        "index=* sourcetype=foo earliest=-15m | stats count",
        dispatch_earliest="-15m", dispatch_latest="now",
        cron_schedule="*/15 * * * *", is_scheduled=True,
    )
    assert "WILDCARD_INDEX" not in {i.code for i in issues}


def test_scheduled_index_star_still_flagged_when_wlm_disabled():
    issues = analyze_spl(
        "index=* sourcetype=foo earliest=-15m | stats count",
        dispatch_earliest="-15m", dispatch_latest="now",
        cron_schedule="*/15 * * * *", is_scheduled=True,
        workload_management_enforced=False,
    )
    assert any(i.code == "WILDCARD_INDEX" and i.severity == "critical"
               for i in issues)


def test_adhoc_analyst_search_with_index_star_zero_findings():
    issues = analyze_spl("index=* *word* sourcetype=auth | stats count",
                        is_scheduled=False)
    assert issues == []


# ---- Surrounded wildcards allowed ----------------------------------------

def test_surrounded_wildcard_scheduled_silent():
    issues = analyze_spl("index=web *login_failed* | stats count",
                        is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


def test_surrounded_field_wildcard_silent():
    issues = analyze_spl("index=web user=*admin* | stats count",
                        is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


# ---- Generating commands need no index= ----------------------------------

def test_tstats_no_missing_index():
    issues = analyze_spl(
        "| tstats count where index=web by host",
        dispatch_earliest="-1h", cron_schedule="0 * * * *", is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_tstats_from_datamodel_no_missing_index():
    issues = analyze_spl(
        "| tstats count FROM datamodel:Web by Web.status",
        dispatch_earliest="-1h", cron_schedule="0 * * * *", is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_inputlookup_no_missing_index():
    issues = analyze_spl(
        "| inputlookup users.csv | stats count by department",
        dispatch_earliest="-1h", cron_schedule="0 * * * *", is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_makeresults_no_missing_index():
    issues = analyze_spl(
        "| makeresults count=10 | eval x=random()", is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_datamodel_command_no_missing_index():
    issues = analyze_spl(
        "| datamodel Web Web search",
        dispatch_earliest="-1h", cron_schedule="0 * * * *", is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_rest_endpoint_no_missing_index():
    issues = analyze_spl(
        "| rest /services/server/info | fields version", is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_search_without_index_still_flagged_when_not_generating():
    issues = analyze_spl(
        "sourcetype=access_combined status=500 | stats count", is_scheduled=True,
    )
    assert "MISSING_INDEX" in {i.code for i in issues}


# ---- index IN (a,b,c) (Splunk 9+) ----------------------------------------

def test_index_in_clause_satisfies_missing_index():
    issues = analyze_spl(
        "index IN (web, security, auth) sourcetype=foo | stats count",
        dispatch_earliest="-1h", cron_schedule="0 * * * *", is_scheduled=True,
    )
    assert "MISSING_INDEX" not in {i.code for i in issues}


# ---- FILTER_AFTER_TRANSFORM: where on derived stats is correct -----------

def test_where_after_stats_not_flagged():
    issues = analyze_spl(
        "index=web earliest=-1h | stats count by user | where count > 100",
        dispatch_earliest="-1h", dispatch_latest="now",
        cron_schedule="0 * * * *", is_scheduled=True,
    )
    assert not any(i.code == "FILTER_AFTER_TRANSFORM" for i in issues)


def test_search_after_stats_still_flagged():
    issues = analyze_spl(
        "index=web earliest=-1h | stats count by user | search user=admin",
        dispatch_earliest="-1h", dispatch_latest="now",
        cron_schedule="0 * * * *", is_scheduled=True,
    )
    assert any(i.code == "FILTER_AFTER_TRANSFORM" for i in issues)


# ---- Parser hardening ----------------------------------------------------

def test_escaped_quotes_do_not_desync_parser():
    spl = r'index=web | eval msg="he said \"hi\"" | stats count by msg'
    issues = analyze_spl(spl, is_scheduled=True,
                        dispatch_earliest="-1h", cron_schedule="0 * * * *")
    assert "MISSING_INDEX" not in {i.code for i in issues}


def test_triple_backtick_comments_stripped():
    spl = "index=web ```TODO investigate *bad pattern*``` | stats count"
    issues = analyze_spl(spl, is_scheduled=True)
    assert not any(i.code == "LEADING_WILDCARD" for i in issues)


# ---- Realistic report-level e2e ------------------------------------------

def test_realistic_clean_scheduled_search_zero_findings():
    entry = {
        "name": "Hourly payment health",
        "acl": {"app": "payments", "owner": "ops"},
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


def test_realistic_tstats_summary_search_zero_findings():
    entry = {
        "name": "Daily summary",
        "acl": {"app": "ops", "owner": "ops"},
        "content": {
            "search": ("| tstats summariesonly=t count "
                      "FROM datamodel:Network_Traffic by All_Traffic.dest"),
            "is_scheduled": "1",
            "dispatch.earliest_time": "-24h",
            "dispatch.latest_time": "now",
            "cron_schedule": "0 6 * * *",
        },
    }
    report = build_savedsearch_report(entry)
    codes = [i.code for i in report.issues]
    assert "MISSING_INDEX" not in codes
    assert "WILDCARD_INDEX" not in codes


def test_realistic_analyst_savedsearch_with_index_star_zero_findings():
    entry = {
        "name": "Adhoc hunt",
        "acl": {"app": "search", "owner": "analyst"},
        "content": {
            "search": "index=* *word* | stats count",
            "is_scheduled": "0",
        },
    }
    report = build_savedsearch_report(entry)
    assert report.issues == []


def test_realistic_bad_scheduled_search_still_flagged():
    entry = {
        "name": "Bad scheduled",
        "acl": {"app": "ops", "owner": "ops"},
        "content": {
            "search": "index=web | transaction host | dedup user | sort 0",
            "is_scheduled": "1",
            "dispatch.earliest_time": "-7d",
            "dispatch.latest_time": "now",
            "cron_schedule": "*/5 * * * *",
        },
    }
    report = build_savedsearch_report(entry)
    codes = {i.code for i in report.issues}
    assert "HEAVY_TRANSACTION" in codes
    assert "HEAVY_DEDUP" in codes
    assert "SORT_ZERO" in codes
    assert "LONG_TIME_WINDOW" in codes
    assert report.top_severity in ("high", "critical")
    for issue in report.issues:
        assert issue.message
        assert issue.recommendation
        assert issue.category


# ---- Dashboard e2e -------------------------------------------------------

def test_dashboard_with_analyst_wildcards_silent():
    xml = """<dashboard><row><panel><chart><search>
        <query>index=* *error* | stats count</query>
    </search></chart></panel></row></dashboard>"""
    issues = analyze_dashboard_xml(xml)
    codes = {i.code for i in issues}
    assert "WILDCARD_INDEX" not in codes
    assert "LEADING_WILDCARD" not in codes
    assert "MISSING_INDEX" not in codes


# ---- Every finding includes actionable remediation -----------------------

def test_every_issue_includes_recommendation_and_category():
    spls = [
        "sourcetype=foo | stats count",
        "index=web | transaction host",
        "index=web | join host [search index=auth]",
        "index=web | dedup user",
        "index=web | append [search index=foo]",
        "index=web *bad | stats count",
        "index=web earliest=-30d | stats count by host",
        "index=web | stats count | search count > 10 | sort 0",
        "index=web | map [search index=foo]",
        "index=web | mvexpand items",
        "index=web | appendcols [search index=foo]",
        "index=web [search index=auth [search index=foo]]",
    ]
    for spl in spls:
        issues = analyze_spl(
            spl, dispatch_earliest="-30d", dispatch_latest="now",
            cron_schedule="*/5 * * * *", is_scheduled=True,
        )
        for issue in issues:
            assert issue.severity in {"low", "medium", "high", "critical"}
            assert issue.message
            assert issue.recommendation
            assert issue.category
