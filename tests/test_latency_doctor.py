"""LATENCY DOCTOR: ACL grant, collector, and report rendering.

Reply formats are the real ones captured on Redis 8.8 (monitor off / on without events / with a
fork event). The doctor is only asked when LATENCY LATEST has events (nothing to analyse otherwise),
and a user without the grant must degrade to a note — never crash the audit.
"""

import re

import pytest
import redis

import audit

DOCTOR_TEXT = (
    "Dave, I have observed latency spikes in this Redis instance. You don't mind talking about it, do you Dave?\n\n"
    "1. fork: 1 latency spikes (average 12ms, mean deviation 0ms, period 3.00 sec). "
    "Worst all time event 12ms. Fork rate is 29.37 GB/sec (good).\n\n"
    "I have a few advices for you:\n\n"
    "- Check your Slow Log to understand what are the commands you are running which are too slow."
)
DISABLED_TEXT = ("I'm sorry, Dave, I can't do that. Latency monitoring is disabled in this Redis instance. "
                 'You may use "CONFIG SET latency-monitor-threshold <milliseconds>." in order to enable it.')
LATEST = [{"event": "fork", "latest_ms": 12, "max_ms": 12}]


class _R:
    def __init__(self, reply=None, exc=None):
        self.reply, self.exc, self.calls = reply, exc, []

    def execute_command(self, *args):
        self.calls.append(args)
        if self.exc:
            raise self.exc
        return self.reply


# ── ACL grant (single source of truth) ────────────────────────────────────────

def test_readonly_grants_include_latency_doctor():
    assert "+LATENCY|DOCTOR" in audit.READONLY_ACL_COMMANDS
    assert "+LATENCY|DOCTOR" in audit.build_acl_grants().split()


# ── collector ─────────────────────────────────────────────────────────────────

def test_doctor_text_is_returned_verbatim():
    r = _R(reply=DOCTOR_TEXT)
    assert audit.collect_latency_doctor(r, LATEST) == {"text": DOCTOR_TEXT}
    assert r.calls == [("LATENCY DOCTOR",)]


def test_no_events_means_no_call():
    r = _R(reply=DOCTOR_TEXT)
    assert audit.collect_latency_doctor(r, []) is None
    assert r.calls == []


def test_missing_grant_is_reported_not_raised():
    r = _R(exc=redis.exceptions.NoPermissionError("NOPERM this user has no permissions"))
    assert audit.collect_latency_doctor(r, LATEST) == {"error": "no-permission"}


def test_unknown_subcommand_is_unavailable():
    r = _R(exc=redis.exceptions.ResponseError("ERR unknown subcommand 'DOCTOR'"))
    assert audit.collect_latency_doctor(r, LATEST) == {"error": "unavailable"}


def test_monitor_disabled_reply_is_not_shown_as_a_diagnosis():
    assert audit.collect_latency_doctor(_R(reply=DISABLED_TEXT), LATEST) == {"error": "monitor-disabled"}


@pytest.mark.parametrize("reply", [None, "", "   \n"])
def test_empty_reply_is_none(reply):
    assert audit.collect_latency_doctor(_R(reply=reply), LATEST) is None


# ── Latency section rendering ─────────────────────────────────────────────────

def _node(label="n1:6379", doctor=None, latest=LATEST):
    return {"label": label, "latency": latest, "latency_doctor": doctor}


def test_section_shows_doctor_text_verbatim_and_escaped():
    html = audit.section_latency([_node(doctor={"text": DOCTOR_TEXT + "\n<b>x</b>"})])
    assert "<details>" in html and "LATENCY DOCTOR" in html
    assert "Fork rate is 29.37 GB/sec (good)" in html
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html


def test_section_without_events_is_unchanged():
    html = audit.section_latency([_node(latest=[], doctor=None)])
    assert "No latency events recorded" in html and "<details>" not in html


def test_section_explains_the_missing_grant(monkeypatch):
    monkeypatch.setattr(audit, "USERNAME", "audit_ro")
    html = audit.section_latency([_node(doctor={"error": "no-permission"})])
    assert "ACL SETUSER audit_ro +LATENCY|DOCTOR" in html and "n1:6379" in html
    assert "<details>" not in html


def test_section_grant_note_uses_a_placeholder_without_a_configured_user(monkeypatch):
    monkeypatch.setattr(audit, "USERNAME", None)
    assert "ACL SETUSER AUDIT_USER +LATENCY|DOCTOR" in audit.section_latency(
        [_node(doctor={"error": "no-permission"})])


def test_section_says_when_the_doctor_is_unavailable():
    html = audit.section_latency([_node(doctor={"error": "unavailable"})])
    assert "unavailable" in html.lower() and "<details>" not in html


def test_section_stays_quiet_when_the_monitor_is_disabled():
    html = audit.section_latency([_node(doctor={"error": "monitor-disabled"})])
    assert "<details>" not in html and "ACL SETUSER" not in html and "unavailable" not in html.lower()


def test_section_lists_the_missing_grant_once_for_all_nodes(monkeypatch):
    monkeypatch.setattr(audit, "USERNAME", "audit_ro")
    html = audit.section_latency([_node("a:1", {"error": "no-permission"}),
                                  _node("b:2", {"error": "no-permission"})])
    assert html.count("ACL SETUSER audit_ro +LATENCY|DOCTOR") == 1
    assert "a:1" in html and "b:2" in html


def test_section_html_is_balanced():
    html = audit.section_latency([_node("a:1", {"text": DOCTOR_TEXT}), _node("b:2", {"error": "no-permission"})])
    for tag in ("table", "tr", "td", "th", "details", "summary", "pre", "p", "code"):
        opened = len(re.findall(rf"<{tag}[\s>]", html))     # exact tag name: '<p' must not match '<pre'
        assert opened == html.count(f"</{tag}>"), tag


# ── pointer from the Persistence section ──────────────────────────────────────

def _persist_node(doctor):
    return {"label": "n1:6379", "info": {}, "config": {"latency-monitor-threshold": "1"},
            "latency_history": {"fork": [(0, 120)]}, "latency_doctor": doctor}


def test_persistence_section_points_to_the_doctor_when_it_has_a_diagnosis():
    assert "LATENCY DOCTOR" in audit.section_persistence([_persist_node({"text": DOCTOR_TEXT})])


def test_persistence_section_has_no_pointer_without_a_diagnosis():
    assert "LATENCY DOCTOR" not in audit.section_persistence([_persist_node(None)])
