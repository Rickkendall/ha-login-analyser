"""Ban logic, password policy, whitelists and summaries."""

import time

from custom_components.login_analyser.summary import build_summary, format_summary


def add_failures(a, ip, n, ts=None, category="ha_login", known_user=False, username=None):
    for _ in range(n):
        a.events.append(
            {
                "id": "x",
                "ts": ts or time.time(),
                "ip": ip,
                "method": "POST",
                "path": "/auth/login_flow/x",
                "source": "login_form",
                "user_agent": "python-requests/2",
                "classification": {"category": category, "label": "HA login brute force", "severity": 4},
                "username": username,
                "known_user": known_user,
            }
        )
        a.ips.setdefault(ip, {"count": 0, "categories": {}})["count"] += 1


async def test_bans_after_threshold(analyser):
    ip = "45.138.12.24"
    add_failures(analyser, ip, 2)
    assert analyser._evaluate_ban(ip, False, False, "x") is None
    add_failures(analyser, ip, 1)
    assert analyser._evaluate_ban(ip, False, False, "x") == "banned"
    assert ip in analyser.bans
    assert analyser.bans[ip]["expires"] > time.time()


async def test_probe_is_banned_instantly(analyser):
    ip = "45.138.12.25"
    add_failures(analyser, ip, 1, category="wordpress")
    assert analyser._evaluate_ban(ip, True, False, "WordPress probe") == "banned"


async def test_own_device_gets_more_slack(analyser):
    ip = "82.102.115.158"
    add_failures(analyser, ip, 5)
    assert analyser._evaluate_ban(ip, False, True, "x") is None


async def test_unban_resets_counter(analyser):
    ip = "45.138.12.26"
    add_failures(analyser, ip, 3)
    assert analyser._evaluate_ban(ip, False, False, "x") == "banned"
    await analyser.async_unban(ip)
    # the old failures must not trigger an immediate re-ban
    add_failures(analyser, ip, 1)
    assert analyser._evaluate_ban(ip, False, False, "x") is None


async def test_private_and_whitelisted_never_banned(analyser, hass):
    add_failures(analyser, "192.168.1.20", 10)
    assert analyser._evaluate_ban("192.168.1.20", True, False, "x").startswith("whitelisted")
    hass.config_entries.async_update_entry(
        analyser.entry, options={**analyser.entry.options, "whitelist": "203.0.113.0/24, 8.8.8.8"}
    )
    assert analyser.whitelist_reason("8.8.8.8") == "whitelist 8.8.8.8/32"
    analyser.successes["9.9.9.9"] = {"count": 1, "first": time.time(), "last": time.time()}
    assert analyser.whitelist_reason("9.9.9.9") == "successful login from this IP"


async def test_password_hidden_for_real_usernames(analyser, monkeypatch):
    monkeypatch.setattr(analyser, "_known_usernames", lambda: {"rick"})
    assert analyser._password_policy("Rick ", "secret") == (None, "hidden_real_username")
    assert analyser._password_policy("admin", "123456") == ("123456", "captured")
    assert analyser._password_policy("admin", None) == (None, "none_submitted")


async def test_manual_ban_is_not_reported(analyser, hass):
    hass.config_entries.async_update_entry(
        analyser.entry,
        options={**analyser.entry.options, "abuseipdb_report": True, "abuseipdb_api_key": "test"},
    )
    sent = []
    analyser._schedule_report = lambda ip, reason: sent.append(ip)  # type: ignore[method-assign]
    analyser.ban("45.138.12.27", reason="Manual ban")
    assert sent == []
    add_failures(analyser, "45.138.12.28", 3)
    analyser._evaluate_ban("45.138.12.28", False, False, "x")
    assert sent == ["45.138.12.28"]


async def test_report_rate_limit(analyser):
    r = analyser.reporter
    assert r.should_report("1.2.3.4") is None
    r.log.append({"ts": time.time(), "ip": "1.2.3.4", "ok": True})
    assert r.should_report("1.2.3.4") == "reported in the last 24 h"
    r.log.append({"ts": time.time() - 2 * 86400, "ip": "5.6.7.8", "ok": True})
    assert r.should_report("5.6.7.8") is None


async def test_weekly_summary(analyser):
    now = time.time()
    add_failures(analyser, "45.138.12.30", 4, ts=now - 3600)
    add_failures(analyser, "45.138.12.31", 2, ts=now - 3600, known_user=True, username="rick")
    add_failures(analyser, "45.138.12.32", 1, ts=now - 9 * 86400)
    s = build_summary(analyser, now)
    assert s["attempts"] == 6 and s["attempts_prev"] == 1 and s["ips"] == 2
    assert s["real_usernames"] == ["rick"]
    text = format_summary(s)
    assert "5 more than" in text and "real usernames: rick" in text


async def test_quiet_week(analyser):
    assert "quiet week" in format_summary(build_summary(analyser))
