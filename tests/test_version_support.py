"""Redis version lifecycle: flag releases past, or close to, end of life.

Data: Redis Open Source "Supported versions" table (REDIS_EOL, checked 2026-12-16). Lines absent from the
table and older than the newest listed one count as already unsupported; lines newer than the table
are unknown (no finding). `today` is injected so the tests never depend on the clock.
"""

from datetime import date

import pytest

import audit

TODAY = date(2026, 12, 16)


def _node(version, label="n1:6379"):
    return {"label": label, "info": {"redis_version": version}}


def _recs(*nodes, today=TODAY):
    return audit.analyse_versions(list(nodes), today=today)


@pytest.mark.parametrize("raw,expected", [
    ("6.2.20", (6, 2)), ("8.10.1", (8, 10)), ("7.4", (7, 4)),
    ("", None), (None, None), ("garbage", None), ("8", None), ("a.b.c", None),
])
def test_parse_redis_version(raw, expected):
    assert audit.parse_redis_version(raw) == expected


def test_table_is_sane():
    assert (6, 2) in audit.REDIS_EOL and all(isinstance(k, tuple) and len(k) == 2 for k in audit.REDIS_EOL)
    assert all(v is None or isinstance(v, date) for v in audit.REDIS_EOL.values())
    assert audit.REDIS_EOL_CHECKED


def test_62_is_flagged_medium_a_few_months_before_eol():
    [r] = _recs(_node("6.2.20"))
    assert r["severity"] == "MEDIUM"
    assert "6.2" in r["title"] and "2027-04-01" in r["title"] and "106 days" in r["title"]


def test_62_far_from_eol_is_quiet():
    assert _recs(_node("6.2.20"), today=date(2026, 1, 1)) == []


@pytest.mark.parametrize("version", ["8.0.5", "8.4.2", "8.6.1"])
def test_lines_past_their_eol_are_high(version):
    [r] = _recs(_node(version))
    assert r["severity"] == "HIGH" and "past end of life" in r["title"]


def test_eol_today_counts_as_past():
    [r] = _recs(_node("6.2.20"), today=date(2027, 4, 1))
    assert r["severity"] == "HIGH"


def test_warning_window_boundary(monkeypatch):
    monkeypatch.setattr(audit, "EOL_WARN_DAYS", 106)
    assert _recs(_node("6.2.20"))                                   # exactly 106 days left -> flagged
    monkeypatch.setattr(audit, "EOL_WARN_DAYS", 105)
    assert _recs(_node("6.2.20")) == []                             # 106 days left, window 105 -> quiet


@pytest.mark.parametrize("version", ["6.0.20", "5.0.14", "4.0.9", "7.0.15"])
def test_unlisted_older_lines_are_unsupported(version):
    [r] = _recs(_node(version))
    assert r["severity"] == "HIGH" and "no longer supported" in r["title"]


@pytest.mark.parametrize("version", ["7.2.5", "7.4.1", "8.2.0", "8.10.1", "8.12.0", "9.0.0", "10.1.0"])
def test_supported_or_unknown_lines_are_quiet(version):
    assert _recs(_node(version)) == []


def test_same_line_on_several_nodes_is_one_recommendation_naming_all():
    [r] = _recs(_node("6.2.20", "a:1"), _node("6.2.18", "b:2"), _node("8.2.0", "c:3"))
    assert "a:1" in r["detail"] and "b:2" in r["detail"] and "c:3" not in r["detail"]


def test_mixed_lines_give_one_recommendation_each():
    recs = _recs(_node("6.2.20"), _node("5.0.14", "b:2"))
    assert sorted(r["severity"] for r in recs) == ["HIGH", "MEDIUM"]


def test_detail_names_its_source_and_freshness():
    [r] = _recs(_node("6.2.20"))
    assert "redis.io" in r["detail"] and audit.REDIS_EOL_CHECKED in r["detail"]


def test_missing_or_unparsable_version_is_ignored():
    assert _recs({"label": "x", "info": {}}, _node("garbage", "y")) == []
    assert audit.analyse_versions([]) == []


def test_default_today_is_the_real_clock():
    # no `today` argument: must not raise and must return a list
    assert isinstance(audit.analyse_versions([_node("8.2.0")]), list)
