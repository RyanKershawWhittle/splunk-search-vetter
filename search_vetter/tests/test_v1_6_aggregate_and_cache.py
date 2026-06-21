"""v1.6.0 — checksum cache + estate-level (aggregate) detector tests.

Covers:
  * Checksum cache: unchanged content short-circuits analysis, changed
    content re-analyses, first-run analyses everything.
  * SEARCH_CONCURRENCY_RISK fires above the cpu_count * multiplier cap and
    is silent at or below it.
  * SCHEDULER_STARVATION fires above the sub-5m count threshold and is
    silent at or below it.
  * Aggregate findings appear in the run_summary event payload.

Tests deliberately avoid instantiating SearchVetterInput (which requires
splunklib at construction time). Instead the cache flow is exercised by
combining the public analyzer helpers with a fake StateStore, and the
run_summary builder is imported via a stubbed splunklib module so it's
testable in pure Python.
"""
from __future__ import annotations

import json
import sys
import types
from typing import Dict, Optional

# -- splunklib stub so we can import bin/vet_searches without Splunk -------
# bin/vet_searches imports `splunklib.modularinput.{Script, Scheme, Argument,
# Event}` at module import time. We only need lightweight placeholders.

if "splunklib" not in sys.modules:
    splunklib = types.ModuleType("splunklib")
    modularinput = types.ModuleType("splunklib.modularinput")

    class _StubBase:
        def __init__(self, *args, **kwargs):
            self.data = None
            self.stanza = None
            self.sourcetype = None

    class _StubScript(_StubBase):
        pass

    class _StubScheme(_StubBase):
        streaming_mode_xml = "xml"

        def __init__(self, name="", *args, **kwargs):
            super().__init__()
            self.name = name
            self.description = ""
            self.use_external_validation = False
            self.use_single_instance = True
            self.streaming_mode = None

        def add_argument(self, arg):
            return None

    class _StubArgument(_StubBase):
        data_type_string = "string"

        def __init__(self, name="", *args, **kwargs):
            super().__init__()
            self.name = name
            self.description = ""
            self.required_on_create = False
            self.data_type = None

    class _StubEvent(_StubBase):
        pass

    modularinput.Script = _StubScript
    modularinput.Scheme = _StubScheme
    modularinput.Argument = _StubArgument
    modularinput.Event = _StubEvent
    splunklib.modularinput = modularinput
    sys.modules["splunklib"] = splunklib
    sys.modules["splunklib.modularinput"] = modularinput


import vet_searches  # noqa: E402
from lib.analyzer import (  # noqa: E402
    analyze_estate,
    build_savedsearch_report,
    dashboard_checksum,
    savedsearch_checksum,
)


# ---------------------------------------------------------------------------
# Fake StateStore — minimal in-memory implementation matching the public
# surface used by the cache loop in SearchVetterInput._run_one.
# ---------------------------------------------------------------------------

class FakeStateStore:
    def __init__(self, initial: Optional[Dict[str, dict]] = None):
        self._rows: Dict[str, dict] = dict(initial or {})

    def get(self, key: str) -> Optional[dict]:
        return dict(self._rows[key]) if key in self._rows else None

    def upsert(self, key: str, row: dict) -> None:
        stored = {k: v for k, v in row.items() if k != "_key"}
        self._rows[key] = stored

    def is_empty(self) -> bool:
        return not self._rows


# ---------------------------------------------------------------------------
# Saved-search entry factory.
# ---------------------------------------------------------------------------

def make_entry(name: str = "s1", *, spl: str = "index=web | stats count",
               cron: str = "*/5 * * * *", is_scheduled: bool = True,
               app: str = "ops", owner: str = "alice") -> dict:
    return {
        "name": name,
        "acl": {"app": app, "owner": owner},
        "content": {
            "search": spl,
            "cron_schedule": cron,
            "dispatch.earliest_time": "-5m",
            "dispatch.latest_time": "now",
            "is_scheduled": "1" if is_scheduled else "0",
            "updated": "2026-05-25T12:00:00Z",
        },
    }


def _key(entry: dict, kind: str = "savedsearch") -> str:
    return (f"{kind}::{entry['acl']['app']}::{entry['acl']['owner']}"
            f"::{entry['name']}")


# ---------------------------------------------------------------------------
# Checksum helpers.
# ---------------------------------------------------------------------------

def test_checksum_is_stable_for_identical_content():
    e1 = make_entry(spl="index=web | stats count", cron="*/5 * * * *")
    e2 = make_entry(spl="index=web | stats count", cron="*/5 * * * *")
    assert savedsearch_checksum(e1) == savedsearch_checksum(e2)


def test_checksum_changes_when_spl_changes():
    e1 = make_entry(spl="index=web | stats count", cron="*/5 * * * *")
    e2 = make_entry(spl="index=web | stats count by host", cron="*/5 * * * *")
    assert savedsearch_checksum(e1) != savedsearch_checksum(e2)


def test_checksum_changes_when_cron_changes():
    e1 = make_entry(spl="index=web | stats count", cron="*/5 * * * *")
    e2 = make_entry(spl="index=web | stats count", cron="*/15 * * * *")
    assert savedsearch_checksum(e1) != savedsearch_checksum(e2)


def test_savedsearch_checksum_matches_report_checksum():
    """Standalone helper MUST agree with build_savedsearch_report,
    otherwise the cache will falsely miss every run."""
    entry = make_entry(spl="index=web | stats count", cron="*/5 * * * *")
    report = build_savedsearch_report(entry)
    assert report.checksum == savedsearch_checksum(entry)


def test_dashboard_checksum_uses_eai_data():
    e1 = {"name": "d1", "acl": {"app": "ops"},
          "content": {"eai:data": "<dashboard/>"}}
    e2 = {"name": "d1", "acl": {"app": "ops"},
          "content": {"eai:data": "<dashboard/>"}}
    e3 = {"name": "d1", "acl": {"app": "ops"},
          "content": {"eai:data": "<dashboard version='2'/>"}}
    assert dashboard_checksum(e1) == dashboard_checksum(e2)
    assert dashboard_checksum(e1) != dashboard_checksum(e3)


# Simulate the cache decision the way vet_searches._run_one does it.
def cache_decision(entry: dict, state: FakeStateStore) -> str:
    """Return 'hit' or 'miss' the same way _run_one decides."""
    prior = state.get(_key(entry))
    current_hash = savedsearch_checksum(entry)
    if prior is None:
        return "miss"
    if prior.get("checksum") == current_hash:
        return "hit"
    return "miss"


def test_cache_first_run_analyzes_everything():
    state = FakeStateStore()  # empty store -> every entry is unseen
    entries = [make_entry(name=f"s{i}", spl=f"index=web | head {i}")
               for i in range(5)]
    decisions = [cache_decision(e, state) for e in entries]
    assert decisions == ["miss"] * 5


def test_cache_unchanged_content_skips_analysis():
    entry = make_entry(spl="index=web | stats count", cron="*/5 * * * *")
    state = FakeStateStore({_key(entry): {
        "checksum": savedsearch_checksum(entry)}})
    assert cache_decision(entry, state) == "hit"


def test_cache_changed_content_reanalyses():
    original = make_entry(spl="index=web | stats count", cron="*/5 * * * *")
    state = FakeStateStore({_key(original): {
        "checksum": savedsearch_checksum(original)}})
    # Same name, different SPL -> checksum changes, cache misses.
    modified = make_entry(spl="index=web error | stats count",
                          cron="*/5 * * * *")
    assert cache_decision(modified, state) == "miss"


def test_touch_state_updates_last_vetted_without_changing_checksum():
    """Cache-hit path must refresh last_vetted but NOT touch checksum."""
    key = _key(make_entry())
    state = FakeStateStore({key: {
        "checksum": "abc123",
        "kind": "savedsearch",
        "app": "ops",
        "owner": "alice",
        "name": "s1",
        "updated": "2026-05-25T11:00:00Z",
        "last_vetted": "2026-05-25T11:00:00Z",
        "last_severity": "low",
        "last_issue_count": 0,
    }})
    prior = state.get(key)
    vet_searches.SearchVetterInput._touch_state(state, key, prior)
    after = state.get(key)
    assert after["checksum"] == "abc123"
    assert after["last_severity"] == "low"
    # last_vetted got refreshed; we don't pin an exact value (time-based).
    assert after["last_vetted"] != "2026-05-25T11:00:00Z"


# ---------------------------------------------------------------------------
# SEARCH_CONCURRENCY_RISK
# ---------------------------------------------------------------------------

def _reports_from(specs):
    """Build Report objects from (cron, spl) tuples."""
    return [
        build_savedsearch_report(make_entry(
            name=f"s{i}", cron=cron, spl=spl))
        for i, (cron, spl) in enumerate(specs)
    ]


def test_concurrency_risk_fires_above_threshold():
    # 100 every-minute searches = 100 dispatches/min. cpu_count=2,
    # multiplier=4 -> cap=8. 100 > 8 -> fires.
    reports = _reports_from([("* * * * *", "index=web | stats count")] * 100)
    estate = analyze_estate(
        reports, cpu_count=2, concurrency_risk_threshold=4,
        starvation_threshold=10_000,  # silence starvation for this test
    )
    codes = {i.code for i in estate.issues}
    assert "SEARCH_CONCURRENCY_RISK" in codes
    assert estate.dispatches_per_minute == 100.0
    assert estate.concurrency_cap == 8


def test_concurrency_risk_silent_below_threshold():
    # 4 searches every 5 minutes = 4 * (60/300) = 0.8 dispatches/min,
    # well under the cap.
    reports = _reports_from([("*/5 * * * *", "index=web | stats count")] * 4)
    estate = analyze_estate(
        reports, cpu_count=4, concurrency_risk_threshold=4,
        starvation_threshold=10_000,
    )
    codes = {i.code for i in estate.issues}
    assert "SEARCH_CONCURRENCY_RISK" not in codes


def test_concurrency_risk_silent_at_exact_cap():
    # Exactly at cap should NOT fire (strict greater-than).
    reports = _reports_from([("* * * * *", "index=web | stats count")] * 4)
    estate = analyze_estate(
        reports, cpu_count=1, concurrency_risk_threshold=4,
        starvation_threshold=10_000,
    )
    codes = {i.code for i in estate.issues}
    assert "SEARCH_CONCURRENCY_RISK" not in codes


def test_concurrency_risk_ignores_unscheduled():
    # An unscheduled entry must not contribute to the dispatch rate.
    reports = _reports_from(
        [("* * * * *", "index=web | stats count")] * 3
    ) + [build_savedsearch_report(make_entry(
        name="adhoc", cron="* * * * *",
        spl="index=web | stats count", is_scheduled=False))]
    estate = analyze_estate(
        reports, cpu_count=1, concurrency_risk_threshold=4,
        starvation_threshold=10_000,
    )
    assert estate.scheduled_count == 3


# ---------------------------------------------------------------------------
# SCHEDULER_STARVATION
# ---------------------------------------------------------------------------

def test_starvation_fires_above_threshold():
    # 60 sub-5m searches with default threshold 50 -> fires.
    reports = _reports_from(
        [("*/5 * * * *", "index=web | stats count")] * 60
    )
    estate = analyze_estate(
        reports, cpu_count=1024, concurrency_risk_threshold=1024,
        starvation_threshold=50,
    )
    codes = {i.code for i in estate.issues}
    assert "SCHEDULER_STARVATION" in codes
    assert estate.sub_5m_count == 60


def test_starvation_silent_below_threshold():
    reports = _reports_from(
        [("*/5 * * * *", "index=web | stats count")] * 10
    )
    estate = analyze_estate(
        reports, cpu_count=1024, concurrency_risk_threshold=1024,
        starvation_threshold=50,
    )
    codes = {i.code for i in estate.issues}
    assert "SCHEDULER_STARVATION" not in codes


def test_starvation_silent_at_threshold():
    # Exactly 50 sub-5m searches should NOT fire (threshold is strict >).
    reports = _reports_from(
        [("*/5 * * * *", "index=web | stats count")] * 50
    )
    estate = analyze_estate(
        reports, cpu_count=1024, concurrency_risk_threshold=1024,
        starvation_threshold=50,
    )
    codes = {i.code for i in estate.issues}
    assert "SCHEDULER_STARVATION" not in codes


def test_starvation_ignores_searches_over_5m():
    # Hourly searches don't count toward the sub-5m bucket.
    reports = _reports_from(
        [("0 * * * *", "index=web | stats count")] * 200
    )
    estate = analyze_estate(
        reports, cpu_count=64, concurrency_risk_threshold=4,
        starvation_threshold=50,
    )
    codes = {i.code for i in estate.issues}
    assert "SCHEDULER_STARVATION" not in codes
    assert estate.sub_5m_count == 0


# ---------------------------------------------------------------------------
# run_summary surfacing.
# ---------------------------------------------------------------------------

def test_run_summary_includes_estate_and_aggregate_findings():
    # Generate an estate that trips both aggregate rules.
    reports = _reports_from(
        [("* * * * *", "index=web | stats count")] * 80
    )
    estate = analyze_estate(
        reports, cpu_count=2, concurrency_risk_threshold=4,
        starvation_threshold=50,
    )
    payload = vet_searches.build_run_summary(
        scanned=80, issues_total=0, actionable_total=0,
        skipped_adhoc=0, scheduled_only=True, duration_secs=1.23,
        first_run_suppressed=False, cache_hits=0, cache_misses=80,
        estate=estate,
    )
    assert payload["event_type"] == "run_summary"
    assert payload["cache_hits"] == 0
    assert payload["cache_misses"] == 80
    assert payload["estate"]["scheduled_count"] == 80
    assert payload["estate"]["sub_5m_count"] == 80
    assert payload["estate"]["dispatches_per_minute"] == 80.0
    assert payload["estate"]["concurrency_cap"] == 8

    codes = {f["code"] for f in payload["aggregate_findings"]}
    assert "SEARCH_CONCURRENCY_RISK" in codes
    assert "SCHEDULER_STARVATION" in codes

    # Confirm payload is JSON-serialisable (vet_searches calls json.dumps).
    blob = json.dumps(payload)
    assert "SEARCH_CONCURRENCY_RISK" in blob
    assert "SCHEDULER_STARVATION" in blob


def test_run_summary_no_aggregate_findings_when_estate_clean():
    reports = _reports_from(
        [("0 * * * *", "index=web | stats count")] * 3
    )
    estate = analyze_estate(
        reports, cpu_count=8, concurrency_risk_threshold=4,
        starvation_threshold=50,
    )
    payload = vet_searches.build_run_summary(
        scanned=3, issues_total=0, actionable_total=0,
        skipped_adhoc=0, scheduled_only=True, duration_secs=0.05,
        first_run_suppressed=False, cache_hits=2, cache_misses=1,
        estate=estate,
    )
    assert payload["aggregate_findings"] == []
    assert payload["cache_hits"] == 2
    assert payload["cache_misses"] == 1


# ---------------------------------------------------------------------------
# Estate-stub built from a cached entry preserves scheduling metadata so the
# concurrency math is accurate even when the rule engine is skipped.
# ---------------------------------------------------------------------------

def test_estate_stub_from_scheduled_entry_carries_interval():
    entry = make_entry(cron="*/5 * * * *", is_scheduled=True)
    stub = vet_searches._estate_stub_from_entry(entry)
    assert stub.is_scheduled is True
    assert stub.cron_interval_seconds == 300


def test_estate_stub_from_unscheduled_entry_marked_unscheduled():
    entry = make_entry(cron="*/5 * * * *", is_scheduled=False)
    stub = vet_searches._estate_stub_from_entry(entry)
    assert stub.is_scheduled is False
    assert stub.cron_interval_seconds == 300


def test_estate_stub_in_aggregate_math():
    # 20 cache-hit stubs at */1 = 20/min. cap=4 -> fires.
    stubs = [vet_searches._estate_stub_from_entry(
        make_entry(name=f"s{i}", cron="* * * * *"))
        for i in range(20)]
    estate = analyze_estate(
        stubs, cpu_count=1, concurrency_risk_threshold=4,
        starvation_threshold=10_000,
    )
    assert estate.dispatches_per_minute == 20.0
    assert any(i.code == "SEARCH_CONCURRENCY_RISK" for i in estate.issues)
