"""Paranoia console link: signing, level floors, events, policy and the fleet blocklist."""

from __future__ import annotations

from ipaddress import ip_address as A
import json
import logging
import time

import pytest
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMockResponse

from custom_components.login_analyser.analyser import LoginAnalyser
from custom_components.login_analyser.config_flow import _clean, _validate
from custom_components.login_analyser.const import EVENT_ATTEMPT, EVENT_UNBAN
from custom_components.login_analyser.paranoia import (
    LEVEL_FLOORS,
    sign,
    stricter,
    validate_console_url,
    verify,
)
from custom_components.login_analyser.security import _paranoia

from .conftest import make_entry

URL = "https://console.example.com/paranoia"
SITE = "ha-site-1"
SECRET = "ab" * 32
ATTACKER = "45.155.205.7"


# ---------------------------------------------------------------- unit level
def test_signature_matches_the_agreed_scheme():
    import hashlib
    import hmac

    want = hmac.new(
        SECRET.encode(), b"1766239200\nPOST\n/api/v1/ha/heartbeat\n{\"a\":1}", hashlib.sha256
    ).hexdigest()
    assert sign(SECRET, "1766239200", "post", "/api/v1/ha/heartbeat", '{"a":1}') == want


def test_verify_rejects_bad_replies():
    now = 1766239200
    ts = str(now)
    good = {"X-Paranoia-Site": SITE, "X-Paranoia-Timestamp": ts,
            "X-Paranoia-Signature": sign(SECRET, ts, "GET", "/p", "{}")}
    assert verify(SECRET, SITE, good, "GET", "/p", "{}", now=now) is None
    assert verify(SECRET, SITE, good, "GET", "/p", '{"level":1}', now=now) == "bad signature"
    assert verify(SECRET, "other", good, "GET", "/p", "{}", now=now) == "wrong site id"
    # the real console signs without echoing the site id: the signature alone is enough
    console_style = {"X-Paranoia-Console": "console", "X-Paranoia-Timestamp": ts,
                     "X-Paranoia-Signature": good["X-Paranoia-Signature"]}
    assert verify(SECRET, SITE, console_style, "GET", "/p", "{}", now=now) is None
    assert verify(SECRET, SITE, good, "GET", "/p", "{}", now=now + 301) == "stale timestamp"
    assert verify("cd" * 32, SITE, good, "GET", "/p", "{}", now=now) == "bad signature"
    assert verify(SECRET, SITE, {"X-Paranoia-Site": SITE}, "GET", "/p", "{}", now=now) == "missing timestamp"


def test_stricter_only_ever_tightens():
    assert stricter("max_attempts", 5, 3) == 3
    assert stricter("max_attempts", 2, 3) == 2
    assert stricter("find_time_minutes", 30, 120) == 120
    assert stricter("ban_time_minutes", 60, 10080) == 10080
    assert stricter("ban_time_minutes", 0, 10080) == 0  # already permanent
    assert stricter("permanent_after_bans", 0, 2) == 2  # 0 means never
    assert stricter("permanent_after_bans", 1, 2) == 1
    assert stricter("ban_enabled", False, True) is True
    assert stricter("blocklists", ["tor_exits"], ["firehol_level1"]) == ["tor_exits", "firehol_level1"]
    assert stricter("max_attempts", 5, None) == 5


def test_levels_get_stricter_as_they_go_up():
    for lower, higher in ((2, 3), (3, 4), (4, 5)):
        lo, hi = LEVEL_FLOORS[lower], LEVEL_FLOORS[higher]
        assert hi["max_attempts"] <= lo["max_attempts"]
        assert hi["ban_time_minutes"] >= lo["ban_time_minutes"]
        assert set(lo["blocklists"]) <= set(hi["blocklists"])


def test_console_url_rules():
    assert validate_console_url("https://console.example.com") is None
    assert validate_console_url("http://192.168.1.20:8443") is None
    assert validate_console_url("http://paranoia.local") is None
    assert validate_console_url("http://console.example.com") == "console_needs_https"
    assert validate_console_url("ftp://x") == "invalid_console_url"
    assert validate_console_url("console.example.com") == "invalid_console_url"


def test_options_form_validation():
    base = {"max_attempts": 3, "find_time_minutes": 60, "ban_time_minutes": 1440, "permanent_after_bans": 3,
            "retention_days": 90}
    ok = _clean({**base, "paranoia_console": {"paranoia_console_url": URL + "/", "paranoia_site_id": SITE,
                                              "paranoia_secret": SECRET}})
    assert ok["paranoia_console_url"] == URL
    assert _validate(ok) == {}
    assert _validate(_clean({**base, "paranoia_console": {"paranoia_console_url": URL}})) == {
        "base": "paranoia_incomplete"
    }
    bad = _clean({**base, "paranoia_console": {"paranoia_console_url": URL, "paranoia_site_id": SITE,
                                               "paranoia_secret": "short"}})
    assert _validate(bad) == {"base": "paranoia_bad_secret"}
    assert _validate(_clean(base)) == {}  # not enrolled is fine


# --------------------------------------------------------------- fake console
class FakeConsole:
    """Answers like the Paranoia console, signing every reply."""

    def __init__(self, aioclient_mock) -> None:
        self.level = 3
        self.policy_version = 1
        self.overrides: dict = {}
        self.intel_version = 1
        self.intel = [{"cidr": "185.220.101.0/24", "reason": "Banned by a WordPress site", "source": "wp",
                       "first_seen": "2026-12-19T10:00:00Z", "expires": None},
                      {"cidr": "91.92.1.1/32", "reason": "old", "source": "endpoint",
                       "expires": "2020-01-01T00:00:00Z"}]
        self.events: list = []
        self.heartbeats: list = []
        self.tamper = False
        self.secret = SECRET
        for method, path in (("post", "/api/v1/ha/heartbeat"), ("post", "/api/v1/ha/events"),
                             ("get", "/api/v1/ha/policy"), ("get", "/api/v1/intel/blocklist")):
            aioclient_mock.request(method, URL + path, side_effect=self._answer)
        self.mock = aioclient_mock

    async def _answer(self, method, url, data):
        path = url.raw_path_qs
        body = json.loads(data) if data else None
        if path.endswith("/heartbeat"):
            self.heartbeats.append(body)
            reply = {"ok": True, "policy_version": self.policy_version, "intel_version": self.intel_version}
        elif path.endswith("/events"):
            self.events += body["events"]
            reply = {"ok": True, "accepted": len(body["events"])}
        elif "/policy" in path:
            reply = {"level": self.level, "version": self.policy_version, "issued_at": "2026-12-20T14:00:00Z",
                     "overrides": self.overrides, "ring": "broad"}
        else:
            since = int(url.query.get("since", 0))
            reply = ({"version": self.intel_version, "unchanged": True} if since == self.intel_version
                     else {"version": self.intel_version, "entries": self.intel})
        text = json.dumps(reply)
        ts = str(int(time.time()))
        sig = sign(self.secret, ts, method, path, text)
        if self.tamper:
            text = text.replace('"level": 3', '"level": 1')
        return AiohttpClientMockResponse(
            method, url, text=text,
            headers={"X-Paranoia-Site": SITE, "X-Paranoia-Timestamp": ts, "X-Paranoia-Signature": sig},
        )

    def check_requests_signed(self) -> None:
        for method, url, data, headers in self.mock.mock_calls:
            body = data.decode() if isinstance(data, bytes) else ""
            assert headers["X-Paranoia-Site"] == SITE
            assert verify(SECRET, SITE, headers, method, url.raw_path_qs, body) is None, url


@pytest.fixture
async def enrolled(hass, aioclient_mock):
    console = FakeConsole(aioclient_mock)
    entry = make_entry(paranoia_console_url=URL, paranoia_site_id=SITE, paranoia_secret=SECRET)
    entry.add_to_hass(hass)
    a = LoginAnalyser(hass, entry)
    await a.async_load()
    yield a, console
    await a.async_unload()


# ------------------------------------------------------------------- flows
async def test_sync_applies_level_and_fleet_list(hass, enrolled):
    a, console = enrolled
    assert a.opt("max_attempts") == 3 and a.opt("ban_time_minutes") == 1440  # before any policy
    st = await a.paranoia.async_sync(full=True)
    assert st["level"] == 3 and st["error"] is None
    console.check_requests_signed()

    # level 3 floors
    assert a.opt("ban_time_minutes") == 10080
    assert a.opt("find_time_minutes") == 120
    assert a.opt("permanent_after_bans") == 2
    assert set(a.opt("blocklists")) >= {"firehol_level1", "spamhaus_drop", "blocklist_de"}
    # the whitelist is never touched
    assert a.opt("whitelist_private") is True

    # fleet blocklist: live entry blocks, expired entry does not
    assert a.prefilter.active
    assert a.prefilter._decide(A("185.220.101.44")) == "On Paranoia fleet blocklist"
    assert a.prefilter._decide(A("91.92.1.1")) is None
    assert "Paranoia fleet blocklist" in a.prefilter.lookup("185.220.101.44")["lists"]
    # LAN is never blocked, whatever the list says
    assert a.prefilter._decide(A("192.168.1.10")) is None

    hb = console.heartbeats[0]
    assert hb["site_id"] == SITE and "failed_24h" in hb["status"]
    assert any(e["code"] == "policy_applied" for e in a.paranoia._queue) or any(
        e["code"] == "policy_applied" for e in console.events
    )
    check = _paranoia(a)
    assert check["status"] == "ok" and "level 3" in check["detail"]


async def test_console_overrides_and_higher_level(hass, enrolled):
    a, console = enrolled
    console.level = 4
    console.overrides = {"max_attempts": 10, "ban_time_minutes": 5, "whitelist": "0.0.0.0/0", "blocklists": ["tor_exits"]}
    await a.paranoia.async_sync(full=True)
    # an override can't go below the level's floor, and unknown keys are ignored
    assert a.opt("max_attempts") == 2
    assert a.opt("ban_time_minutes") == 43200
    assert a.opt("whitelist") == ""
    assert "tor_exits" in a.opt("blocklists") and "cins_army" in a.opt("blocklists")
    assert a.paranoia.status()["managed"]["ban_time_minutes"] == {"yours": 1440, "now": 43200}


async def test_tampered_reply_is_rejected(hass, enrolled):
    a, console = enrolled
    console.tamper = True
    st = await a.paranoia.async_sync(full=True)
    assert st["error_kind"] == "signature"
    assert a.paranoia.policy is None
    assert a.opt("ban_time_minutes") == 1440  # nothing applied
    assert _paranoia(a)["status"] == "bad"


async def test_unreachable_console_keeps_events(hass, enrolled, aioclient_mock):
    a, console = enrolled
    aioclient_mock.clear_requests()
    aioclient_mock.post(URL + "/api/v1/ha/heartbeat", status=503, text="down")
    a.paranoia.queue("login", "failed_login", "x", {"ip": ATTACKER})
    st = await a.paranoia.async_sync(full=True)
    assert st["error_kind"] == "http" and st["queued_events"] >= 1
    assert _paranoia(a)["status"] == "bad"


async def test_attacks_bans_and_errors_reach_the_console(hass, enrolled):
    a, console = enrolled
    await a.paranoia.async_sync(full=True)
    console.events.clear()

    hass.bus.async_fire(EVENT_ATTEMPT, {
        "ip": ATTACKER, "path": "/auth/login_flow/abc?x=secret", "method": "POST", "source": "login_form",
        "category": "ha_login", "label": "HA login brute force", "severity": 4, "username": "admin",
        "password": "hunter2",
        "known_user": False, "user_agent": "python-requests/2", "attempts_total": 1, "action": None,
    })
    hass.bus.async_fire(EVENT_ATTEMPT, {
        "ip": ATTACKER, "path": "/auth/login_flow/abc", "method": "POST", "source": "login_form",
        "category": "ha_login", "label": "HA login brute force", "severity": 4, "username": "richard",
        "known_user": True, "user_agent": "x", "attempts_total": 2, "action": None,
    })
    hass.bus.async_fire(EVENT_ATTEMPT, {
        "ip": "1.2.3.4", "path": "/auth/login_flow/abc", "method": "POST", "source": "login_form",
        "category": "mfa_failed", "label": "Wrong 2FA code - password was correct", "severity": 5,
        "username": None, "known_user": False, "user_agent": "x", "attempts_total": 1, "action": None,
    })
    await hass.async_block_till_done()
    a.ban(ATTACKER, reason="3 failed logins in 60 min", report=False)
    hass.bus.async_fire(EVENT_UNBAN, {"ip": ATTACKER, "expired": True})
    logging.getLogger("custom_components.login_analyser.netdb").error("network db broken: %s", "boom")
    await hass.async_block_till_done()

    await a.paranoia.async_sync(full=True)
    console.check_requests_signed()
    by_code = {e["code"]: e for e in console.events}

    failed = by_code["failed_login"]
    assert failed["context"]["path"] == "/auth/login_flow/abc"  # query string stripped
    assert failed["context"]["username"] == "admin"
    assert failed["severity"] == "warning"

    real = by_code["real_username_tried"]
    assert real["severity"] == "critical" and "username" not in real["context"]

    assert by_code["mfa_wrong_code_new_ip"]["severity"] == "critical"

    ban = by_code["ip_banned"]
    assert ban["context"]["ip"] == ATTACKER and ban["context"]["permanent"] is False
    assert ban["context"]["expires"].endswith("Z") and ban["context"]["auto"] is True
    assert "ban_expired" in by_code

    err = by_code["internal_error"]
    assert err["category"] == "integration" and "boom" in err["message"]

    # passwords never leave Home Assistant
    for e in console.events:
        assert not {k for k in e["context"] if "password" in k.lower()}
        assert "hunter2" not in json.dumps(e)
    assert not any(e["code"] == "internal_warning" for e in console.events)  # routine ban log not forwarded


async def test_unenrolling_warns_the_old_console(hass, enrolled):
    a, console = enrolled
    await a.paranoia.async_sync(full=True)
    console.events.clear()
    hass.config_entries.async_update_entry(
        a.entry, options={**a.entry.options, "paranoia_console_url": "", "paranoia_site_id": "",
                          "paranoia_secret": ""}
    )
    await a.paranoia.async_options_changed()
    assert [e["code"] for e in console.events] == ["unenrolled"]
    assert console.events[0]["severity"] == "critical"
    assert not a.paranoia.enabled
    assert a.opt("ban_time_minutes") == 1440  # back to your own settings
    assert a.prefilter._decide(A("185.220.101.44")) is None


async def test_not_enrolled_changes_nothing(analyser):
    assert not analyser.paranoia.enabled
    analyser.paranoia.queue("login", "failed_login", "x", {})
    assert analyser.paranoia.status() == {"enabled": False}
    assert len(analyser.paranoia._queue) == 0
    assert _paranoia(analyser)["status"] == "info"


async def test_console_cannot_loosen_your_settings(hass, enrolled):
    a, console = enrolled
    console.level = 1
    console.overrides = {"ban_enabled": False, "max_attempts": 50, "ban_time_minutes": 1, "max_attempts_x": 1,
                         "permanent_after_bans": 1}
    await a.paranoia.async_sync(full=True)
    assert a.opt("ban_enabled") is True
    assert a.opt("max_attempts") == 3
    assert a.opt("ban_time_minutes") == 1440
    assert a.opt("permanent_after_bans") == 1  # tightening overrides do apply
