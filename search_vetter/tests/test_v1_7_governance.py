"""v1.7.0 governance-engine enhancements.

Covers the new scheduled-search rules (high-cardinality grouping, early
eventstats, unconstrained lookups), the severity adjustments
(HEAVY_DEDUP -> low w/ escalation, APPENDCOLS -> high, NO_TSTATS -> advisory),
and the new dashboard governance rules.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "bin", "lib"))

from analyzer import (  # noqa: E402
    analyze_spl,
    analyze_dashboard_xml,
    build_dashboard_report,
    Report,
    Issue,
)


def _codes(issues):
    return {i.code for i in issues}


def _sched(spl, **kw):
    kw.setdefault("dispatch_earliest", "-15m")
    kw.setdefault("dispatch_latest", "now")
    kw.setdefault("cron_schedule", "*/10 * * * *")
    kw.setdefault("is_scheduled", True)
    return analyze_spl(spl, **kw)


# ---------------------------------------------------------------------------
# STATS_BY_HIGH_CARDINALITY
# ---------------------------------------------------------------------------

def test_stats_by_raw_flagged():
    issues = _sched("index=web | stats count by _raw")
    assert "STATS_BY_HIGH_CARDINALITY" in _codes(issues)


def test_stats_by_session_id_flagged():
    issues = _sched("index=web | stats values(*) by session_id")
    hc = next(i for i in issues if i.code == "STATS_BY_HIGH_CARDINALITY")
    assert hc.severity == "medium"


def test_stats_star_aggregation_flagged():
    issues = _sched("index=web | stats values(*) by host")
    assert "STATS_BY_HIGH_CARDINALITY" in _codes(issues)


def test_stats_by_low_cardinality_silent():
    issues = _sched("index=web | stats count by host status")
    assert "STATS_BY_HIGH_CARDINALITY" not in _codes(issues)


def test_high_cardinality_not_flagged_when_adhoc():
    issues = analyze_spl("index=web | stats count by _raw", is_scheduled=False)
    assert "STATS_BY_HIGH_CARDINALITY" not in _codes(issues)


# ---------------------------------------------------------------------------
# EVENTSTATS_EARLY
# ---------------------------------------------------------------------------

def test_eventstats_before_reduction_flagged():
    issues = _sched("index=web | eventstats avg(bytes) as a | where bytes>a")
    assert "EVENTSTATS_EARLY" in _codes(issues)


def test_eventstats_after_reduction_silent():
    issues = _sched("index=web | stats sum(bytes) as b by host | eventstats avg(b) as a")
    assert "EVENTSTATS_EARLY" not in _codes(issues)


# ---------------------------------------------------------------------------
# UNCONSTRAINED_LOOKUP
# ---------------------------------------------------------------------------

def test_lookup_before_reduction_flagged():
    issues = _sched("index=web | lookup geo ip OUTPUT country | stats count by country")
    assert "UNCONSTRAINED_LOOKUP" in _codes(issues)


def test_lookup_after_reduction_silent():
    issues = _sched("index=web | stats count by ip | lookup geo ip OUTPUT country")
    assert "UNCONSTRAINED_LOOKUP" not in _codes(issues)


def test_terminal_lookup_silent():
    # Lookup with no later reduction is terminal enrichment — left alone.
    issues = _sched("index=web | lookup geo ip OUTPUT country")
    assert "UNCONSTRAINED_LOOKUP" not in _codes(issues)


# ---------------------------------------------------------------------------
# Severity adjustments
# ---------------------------------------------------------------------------

def test_dedup_default_low():
    # dedup after reduction, bounded window -> stays low.
    issues = _sched("index=web | stats count by host | dedup host")
    d = next(i for i in issues if i.code == "HEAVY_DEDUP")
    assert d.severity == "low"


def test_dedup_before_filtering_escalates():
    issues = _sched("index=web | dedup session_id")
    d = next(i for i in issues if i.code == "HEAVY_DEDUP")
    assert d.severity == "medium"


def test_dedup_large_window_escalates():
    issues = _sched(
        "index=web | stats count by host | dedup host",
        dispatch_earliest="-30d",
    )
    d = next(i for i in issues if i.code == "HEAVY_DEDUP")
    assert d.severity == "medium"


def test_appendcols_now_high():
    issues = _sched("index=web | appendcols [search index=other | stats count]")
    a = next(i for i in issues if i.code == "APPENDCOLS_USAGE")
    assert a.severity == "high"


def test_no_tstats_is_advisory_and_not_actionable():
    issues = analyze_spl(
        "index=web | stats count by host",
        dispatch_earliest="-1h", cron_schedule="0 * * * *", is_scheduled=True,
        accelerated_indexes=["web"],
    )
    nt = next(i for i in issues if i.code == "NO_TSTATS_ON_ACCEL_INDEX")
    assert nt.advisory is True
    # An advisory-only report is not actionable at any threshold.
    rep = Report(kind="savedsearch", app="a", owner="o", name="n", issues=[nt])
    assert rep.is_actionable("low") is False


def test_advisory_excluded_from_rollup():
    advisory = Issue(code="X", severity="high", message="m",
                     recommendation="r", advisory=True)
    rep = Report(kind="savedsearch", app="a", owner="o", name="n",
                 issues=[advisory])
    from analyzer import _rollup
    score, top = _rollup(rep.issues)
    assert score == 0 and top == "low"


# ---------------------------------------------------------------------------
# Dashboard rules
# ---------------------------------------------------------------------------

def test_excessive_panel_count_medium():
    panels = "".join(
        f'<panel><table><search><query>index=web n={n}</query></search></table></panel>'
        for n in range(25)
    )
    issues = analyze_dashboard_xml(f"<dashboard>{panels}</dashboard>")
    e = next(i for i in issues if i.code == "EXCESSIVE_PANEL_COUNT")
    assert e.severity == "medium"


def test_excessive_panel_count_high():
    panels = "".join(
        f'<panel><table><search><query>index=web n={n}</query></search></table></panel>'
        for n in range(45)
    )
    issues = analyze_dashboard_xml(f"<dashboard>{panels}</dashboard>")
    e = next(i for i in issues if i.code == "EXCESSIVE_PANEL_COUNT")
    assert e.severity == "high"


def test_heavy_panel_search_flagged():
    xml = ('<dashboard><panel><table><search>'
           '<query>index=web | join host [search index=other]</query>'
           '</search></table></panel></dashboard>')
    issues = analyze_dashboard_xml(xml)
    h = next(i for i in issues if i.code == "HEAVY_PANEL_SEARCH")
    assert "join" in h.excerpt


def test_auto_refresh_aggressive_flagged():
    xml = ('<dashboard><option name="refresh.auto.interval">30</option>'
           '<panel><table><search><query>index=web</query></search></table></panel>'
           '</dashboard>')
    issues = analyze_dashboard_xml(xml)
    assert "AUTO_REFRESH_AGGRESSIVE" in _codes(issues)


def test_auto_refresh_at_floor_silent():
    xml = ('<dashboard><option name="refresh.auto.interval">300</option>'
           '<panel><table><search><query>index=web</query></search></table></panel>'
           '</dashboard>')
    issues = analyze_dashboard_xml(xml)
    assert "AUTO_REFRESH_AGGRESSIVE" not in _codes(issues)


def test_no_time_picker_flagged():
    xml = ('<dashboard><panel><table><search>'
           '<query>index=web earliest=-30d | stats count by host</query>'
           '</search></table></panel></dashboard>')
    issues = analyze_dashboard_xml(xml)
    assert "NO_TIME_PICKER" in _codes(issues)


def test_no_time_picker_silent_with_time_input():
    xml = ('<dashboard><fieldset><input type="time" token="tr"></input></fieldset>'
           '<panel><table><search>'
           '<query>index=web earliest=-30d | stats count by host</query>'
           '</search></table></panel></dashboard>')
    issues = analyze_dashboard_xml(xml)
    assert "NO_TIME_PICKER" not in _codes(issues)


def test_base_search_not_used_flagged():
    xml = ('<dashboard>'
           '<panel><table><search><query>index=web sourcetype=access | stats count</query></search></table></panel>'
           '<panel><table><search><query>index=web sourcetype=access | timechart count</query></search></table></panel>'
           '</dashboard>')
    issues = analyze_dashboard_xml(xml)
    assert "BASE_SEARCH_NOT_USED" in _codes(issues)


def test_shared_dashboard_blast_radius_flagged():
    panels = "".join(
        f'<panel><table><search><query>index=web n={n}</query></search></table></panel>'
        for n in range(12)
    )
    xml = (f'<dashboard><option name="refresh.auto.interval">120</option>'
           f'{panels}</dashboard>')
    entry = {
        "name": "Ops Overview",
        "acl": {"app": "ops", "owner": "nobody", "sharing": "global"},
        "content": {"eai:data": xml},
    }
    report = build_dashboard_report(entry)
    assert "SHARED_DASHBOARD_BLAST_RADIUS" in {i.code for i in report.issues}


def test_blast_radius_silent_when_not_global():
    panels = "".join(
        f'<panel><table><search><query>index=web n={n}</query></search></table></panel>'
        for n in range(12)
    )
    xml = (f'<dashboard><option name="refresh.auto.interval">120</option>'
           f'{panels}</dashboard>')
    entry = {
        "name": "Ops Overview",
        "acl": {"app": "ops", "owner": "admin", "sharing": "app"},
        "content": {"eai:data": xml},
    }
    report = build_dashboard_report(entry)
    assert "SHARED_DASHBOARD_BLAST_RADIUS" not in {i.code for i in report.issues}
