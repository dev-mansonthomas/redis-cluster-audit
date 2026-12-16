"""Persistence & Snapshots: derived summary, recommendation rules, report section, collectors.

Field names are the real INFO / CONFIG names (verified on Redis 8.8). Every field is optional —
older servers lack some — so a missing or non-numeric value must never raise nor produce a finding.
"""

import pytest
import redis

import audit
from tests.conftest import FakeNode

GB = 1024 ** 3


def _nd(info=None, config=None, label="n1:6379", **extra):
    """A healthy persistence-enabled primary; each test perturbs one field."""
    base_info = {
        "uptime_in_seconds": 86400,
        "used_memory": 1 * GB, "used_memory_rss": 1 * GB, "total_system_memory": 16 * GB,
        "latest_fork_usec": 5_000, "total_forks": 3,
        "rdb_last_bgsave_status": "ok", "rdb_last_bgsave_time_sec": 2,
        "rdb_saves": 4, "rdb_last_save_time": 1_700_000_000,
        "rdb_last_cow_size": 0, "aof_last_cow_size": 0, "current_cow_peak": 0,
        "aof_enabled": 0, "aof_last_write_status": "ok",
        "aof_last_bgrewrite_status": "ok", "aof_delayed_fsync": 0,
        "sync_full": 0, "connected_slaves": 0,
    }
    base_cfg = {
        "save": "3600 1 300 100", "appendonly": "no", "maxmemory": "0",
        "stop-writes-on-bgsave-error": "yes", "appendfsync": "everysec",
        "no-appendfsync-on-rewrite": "no", "repl-backlog-size": "1048576",
        "disable-thp": "yes",
    }
    nd = {
        "label": label, "info": {**base_info, **(info or {})},
        "config": {**base_cfg, **(config or {})},
        "slowlog": [], "latency": [], "client_list": [], "memory_doctor": "",
        "acl_data": {"users": [], "log": []},
    }
    nd.update(extra)
    return nd


def _recs(*nodes):
    return audit.analyse_persistence(list(nodes))


def _find(recs, needle):
    return [r for r in recs if needle.lower() in r["title"].lower()]


# ── parsing / derived summary ─────────────────────────────────────────────────

@pytest.mark.parametrize("raw,expected", [
    ("3600 1 300 100 60 10000", [(3600, 1), (300, 100), (60, 10000)]),
    ("", []), ('""', []), ("N/A", []), (None, []), ("900", []), ("a b", []),
])
def test_parse_save_rules(raw, expected):
    assert audit.parse_save_rules(raw) == expected


def test_summary_derives_fork_per_gb():
    s = audit.persistence_summary(_nd(info={"latest_fork_usec": 150_000, "used_memory_rss": 2 * GB}))
    assert s["fork_ms"] == pytest.approx(150)
    assert s["fork_ms_per_gb"] == pytest.approx(75)


def test_fork_per_gb_hidden_for_tiny_instances():
    s = audit.persistence_summary(_nd(info={"latest_fork_usec": 400, "used_memory_rss": 5 * 1024 ** 2}))
    assert s["fork_ms"] == pytest.approx(0.4) and s["fork_ms_per_gb"] is None


def test_summary_is_none_when_fields_missing():
    s = audit.persistence_summary({"label": "x", "info": {}, "config": {}})
    assert s["fork_ms"] is None and s["mem_pct_of_ram"] is None and s["cow_ratio"] is None
    assert s["save_rules"] == []


def test_clean_node_has_no_findings():
    assert _recs(_nd()) == []


# ── P3 fork latency ───────────────────────────────────────────────────────────

def test_fork_below_warn_is_ignored():
    assert not _find(_recs(_nd(info={"latest_fork_usec": (audit.FORK_WARN_MS - 1) * 1000})), "fork")


def test_fork_over_warn_is_medium():
    [r] = _find(_recs(_nd(info={"latest_fork_usec": (audit.FORK_WARN_MS + 50) * 1000})), "slow fork")
    assert r["severity"] == "MEDIUM"


def test_fork_over_high_is_high():
    [r] = _find(_recs(_nd(info={"latest_fork_usec": (audit.FORK_HIGH_MS + 100) * 1000})), "slow fork")
    assert r["severity"] == "HIGH"


def test_no_fork_yet_is_ignored():
    assert not _find(_recs(_nd(info={"latest_fork_usec": 0, "total_forks": 0})), "fork")


def test_fork_finding_names_the_worst_node_and_reports_ms_per_gb():
    slow = _nd(label="n2:6379", info={"latest_fork_usec": 700_000})
    meh = _nd(label="n1:6379", info={"latest_fork_usec": (audit.FORK_WARN_MS + 10) * 1000})
    [r] = _find(_recs(meh, slow), "slow fork")
    assert r["severity"] == "HIGH" and "700" in r["title"] and "n2:6379" in r["title"]
    assert "n1:6379" in r["detail"] and "ms/GB" in r["detail"]


# ── P1 / P2 snapshot and AOF failures ─────────────────────────────────────────

def test_failed_bgsave_with_stop_writes_is_critical():
    [r] = _find(_recs(_nd(info={"rdb_last_bgsave_status": "err"})), "RDB snapshot failing")
    assert r["severity"] == "CRITICAL" and "rejected" in r["title"]


def test_failed_bgsave_without_stop_writes_is_high():
    recs = _recs(_nd(info={"rdb_last_bgsave_status": "err"},
                     config={"stop-writes-on-bgsave-error": "no"}))
    [r] = _find(recs, "Last RDB snapshot failed")
    assert r["severity"] == "HIGH" and not _find(recs, "RDB snapshot failing")


def test_failed_bgsave_without_save_rules_is_high():
    recs = _recs(_nd(info={"rdb_last_bgsave_status": "err"}, config={"save": ""}))
    [r] = _find(recs, "Last RDB snapshot failed")
    assert r["severity"] == "HIGH"


def test_aof_write_failure_is_critical():
    [r] = _find(_recs(_nd(info={"aof_enabled": 1, "aof_last_write_status": "err"})), "AOF write failing")
    assert r["severity"] == "CRITICAL" and "rejected" in r["title"]


def test_aof_rewrite_failure_is_high():
    recs = _recs(_nd(info={"aof_enabled": 1, "aof_last_bgrewrite_status": "err"}))
    [r] = _find(recs, "Last AOF rewrite failed")
    assert r["severity"] == "HIGH"


def test_aof_status_ignored_when_aof_is_off():
    recs = _recs(_nd(info={"aof_enabled": 0, "aof_last_write_status": "err",
                           "aof_last_bgrewrite_status": "err"}))
    assert not _find(recs, "AOF")


# ── P4 headroom / P5 observed COW ─────────────────────────────────────────────

def test_headroom_medium_when_maxmemory_is_75pct_of_ram():
    recs = _recs(_nd(info={"total_system_memory": 8 * GB}, config={"maxmemory": str(6 * GB)}))
    [r] = _find(recs, "RAM headroom")
    assert r["severity"] == "MEDIUM" and "75" in r["title"]


def test_headroom_high_at_88pct():
    recs = _recs(_nd(info={"total_system_memory": 8 * GB}, config={"maxmemory": str(7 * GB)}))
    assert _find(recs, "RAM headroom")[0]["severity"] == "HIGH"


def test_headroom_uses_used_memory_when_uncapped():
    recs = _recs(_nd(info={"total_system_memory": 8 * GB, "used_memory": 5 * GB},
                     config={"maxmemory": "0"}))
    assert _find(recs, "RAM headroom")


def test_headroom_ignored_when_persistence_is_off():
    recs = _recs(_nd(info={"total_system_memory": 8 * GB, "aof_enabled": 0},
                     config={"maxmemory": str(7 * GB), "save": "", "appendonly": "no"}))
    assert not _find(recs, "RAM headroom")


def test_headroom_ok_when_well_below_threshold():
    recs = _recs(_nd(info={"total_system_memory": 8 * GB}, config={"maxmemory": str(2 * GB)}))
    assert not _find(recs, "RAM headroom")


def test_high_cow_ratio_flagged():
    [r] = _find(_recs(_nd(info={"rdb_last_cow_size": int(0.3 * GB)})), "copy-on-write during")
    assert r["severity"] == "MEDIUM"


def test_low_cow_ratio_ignored():
    assert not _find(_recs(_nd(info={"rdb_last_cow_size": int(0.1 * GB)})), "copy-on-write during")


def test_cow_takes_the_largest_source():
    assert _find(_recs(_nd(info={"current_cow_peak": int(0.5 * GB)})), "copy-on-write during")


# ── P6 / P7 snapshot frequency and duration ───────────────────────────────────

def test_frequent_snapshots_flagged():
    [r] = _find(_recs(_nd(info={"rdb_saves": 2000})), "Frequent RDB snapshots")
    assert r["severity"] == "MEDIUM"


def test_few_saves_not_flagged():
    assert not _find(_recs(_nd(info={"rdb_saves": 2})), "Frequent RDB snapshots")


def test_short_uptime_not_flagged():
    recs = _recs(_nd(info={"rdb_saves": 10, "uptime_in_seconds": 600}))
    assert not _find(recs, "Frequent RDB snapshots")


def test_snapshot_longer_than_shortest_save_interval_flagged():
    recs = _recs(_nd(info={"rdb_last_bgsave_time_sec": 90}, config={"save": "60 10000"}))
    [r] = _find(recs, "longer than the shortest save interval")
    assert r["severity"] == "MEDIUM"


def test_unknown_snapshot_duration_ignored():
    recs = _recs(_nd(info={"rdb_last_bgsave_time_sec": -1}, config={"save": "60 10000"}))
    assert not _find(recs, "longer than the shortest save interval")


# ── P8 AOF fsync / P9 resyncs / P10 THP ───────────────────────────────────────

def test_delayed_fsync_flagged_with_aof():
    [r] = _find(_recs(_nd(info={"aof_enabled": 1, "aof_delayed_fsync": 4})), "AOF fsync delayed")
    assert r["severity"] == "MEDIUM"
    assert "everysec" in r["detail"] and "no-appendfsync-on-rewrite" in r["detail"]


def test_delayed_fsync_ignored_when_aof_is_off():
    assert not _find(_recs(_nd(info={"aof_enabled": 0, "aof_delayed_fsync": 4})), "AOF fsync")


def test_repeated_full_resyncs_flagged():
    [r] = _find(_recs(_nd(info={"sync_full": 6, "connected_slaves": 1})), "full resyncs")
    assert r["severity"] == "MEDIUM" and "1048576" in r["detail"]


@pytest.mark.parametrize("sync_full,slaves", [(3, 3), (1, 1), (0, 0), (2, 0)])
def test_initial_full_syncs_not_flagged(sync_full, slaves):
    recs = _recs(_nd(info={"sync_full": sync_full, "connected_slaves": slaves}))
    assert not _find(recs, "full resyncs")


def test_disable_thp_off_flagged():
    [r] = _find(_recs(_nd(config={"disable-thp": "no"})), "disable-thp")
    assert r["severity"] == "LOW"


def test_disable_thp_missing_ignored():
    nd = _nd()
    del nd["config"]["disable-thp"]
    assert not _find(_recs(nd), "disable-thp")


# ── robustness / aggregation ──────────────────────────────────────────────────

def test_missing_fields_never_raise_or_flag():
    assert _recs({"label": "x", "info": {}, "config": {}}) == []


def test_non_numeric_values_are_ignored():
    nd = _nd(info={"latest_fork_usec": "n/a", "used_memory": "?", "aof_delayed_fsync": None},
             config={"maxmemory": "N/A"})
    assert _recs(nd) == []


def test_empty_node_list():
    assert audit.analyse_persistence([]) == []


def test_same_finding_on_two_nodes_is_one_recommendation_naming_both():
    a = _nd(label="a:6379", config={"disable-thp": "no"})
    b = _nd(label="b:6379", config={"disable-thp": "no"})
    [r] = _find(_recs(a, b), "disable-thp")
    assert "a:6379" in r["detail"] and "b:6379" in r["detail"]


# ── report section ────────────────────────────────────────────────────────────

def test_section_lists_every_node_with_values():
    html = audit.section_persistence([
        _nd(label="a:6379", info={"latest_fork_usec": 12_000}), _nd(label="b:6379")])
    assert "Persistence &amp; Snapshots" in html
    assert "a:6379" in html and "b:6379" in html and "12.0 ms" in html


def test_section_escapes_node_label():
    html = audit.section_persistence([_nd(label="<script>x</script>")])
    assert "<script>" not in html


def test_section_flags_failed_snapshot_in_red():
    html = audit.section_persistence([_nd(info={"rdb_last_bgsave_status": "err"})])
    assert 'class="crit"' in html and "err" in html


def test_section_shows_latency_history_in_utc():
    nd = _nd(latency_history={"fork": [(0, 120)]})
    html = audit.section_persistence([nd])
    assert "1970-01-01 00:00:00 UTC" in html and "120" in html and "fork" in html


def test_section_includes_host_checklist():
    assert "overcommit_memory" in audit.section_persistence([_nd()])


def test_section_tolerates_missing_fields():
    html = audit.section_persistence([{"label": "x", "info": {}, "config": {}}])
    assert "—" in html


def test_section_html_is_balanced():
    html = audit.section_persistence([
        _nd(info={"aof_enabled": 1, "aof_delayed_fsync": 2}, latency_history={"fork": [(0, 120)]}),
        _nd(label="b:6379")])
    for tag in ("table", "tr", "td", "th", "ul", "li", "h3", "p", "small", "span"):
        assert html.count(f"<{tag}") == html.count(f"</{tag}>"), tag


def test_section_is_empty_without_nodes():
    assert audit.section_persistence([]) == ""


def _report(nodes):
    return audit.build_html_report(
        nodes, audit.analyse_connections({}), audit.scan_keyspace([FakeNode()]),
        audit.compute_stats_summary(nodes), audit.analyse_security(nodes),
        audit.analyse_persistence(nodes), 1.0)


def test_report_contains_the_section_and_its_findings():
    html = _report([_nd(info={"rdb_last_bgsave_status": "err"})])
    assert "Persistence &amp; Snapshots" in html
    assert "RDB snapshot failing" in html


# ── collectors ────────────────────────────────────────────────────────────────

def test_collect_config_requests_the_persistence_keys():
    asked = []

    class _R:
        def config_get(self, key):
            asked.append(key)
            return {key: "x"}

    audit.collect_config(_R())
    for key in ("stop-writes-on-bgsave-error", "appendfsync", "no-appendfsync-on-rewrite",
                "repl-backlog-size", "repl-diskless-sync", "disable-thp"):
        assert key in asked


@pytest.mark.parametrize("event,expected", [
    ("fork", True), ("aof-fsync-always", True), ("aof-write-pending-fsync", True),
    ("rdb-unlink-temp-file", True), ("command", False), ("expire-cycle", False),
])
def test_is_snapshot_event(event, expected):
    assert audit.is_snapshot_event(event) is expected


def test_collect_latency_history_only_for_snapshot_events():
    calls = []

    class _R:
        def execute_command(self, *args):
            calls.append(args)
            return [[1_700_000_000, 120], [1_700_000_100, 90]]

    latest = [{"event": "fork", "latest_ms": 120, "max_ms": 300},
              {"event": "command", "latest_ms": 5, "max_ms": 9}]
    hist = audit.collect_latency_history(_R(), latest)
    assert hist == {"fork": [(1_700_000_000, 120), (1_700_000_100, 90)]}
    assert calls == [("LATENCY HISTORY", "fork")]


def test_collect_latency_history_keeps_the_latest_entries():
    class _R:
        def execute_command(self, *args):
            return [[1_700_000_000 + i, i] for i in range(25)]

    hist = audit.collect_latency_history(_R(), [{"event": "fork"}])
    assert len(hist["fork"]) == 10 and hist["fork"][-1] == (1_700_000_024, 24)


@pytest.mark.parametrize("exc", [redis.exceptions.ResponseError("nope"),
                                 redis.exceptions.NoPermissionError("denied")])
def test_collect_latency_history_survives_redis_errors(exc):
    class _R:
        def execute_command(self, *args):
            raise exc

    assert audit.collect_latency_history(_R(), [{"event": "fork"}]) == {}


def test_collect_latency_history_without_events_makes_no_call():
    class _R:
        def execute_command(self, *args):
            raise AssertionError("must not be called")

    assert audit.collect_latency_history(_R(), []) == {}
