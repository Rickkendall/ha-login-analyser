"""1.2: labels from real data, offline network database, network blocks, sign-in networks."""

import gzip
import time
from ipaddress import ip_address

import pytest

from custom_components.login_analyser.classify import apply_login_context, classify
from custom_components.login_analyser.netdb import NetDB, org_name, parse_ip2asn
from custom_components.login_analyser.summary import build_summary, format_summary

TSV = "\n".join(
    [
        "1.0.1.0\t1.0.3.255\t0\tNone\tNot routed",
        "45.138.12.0\t45.138.12.255\t218785\tHK\tTC-DATACENTER TC DATACENTER LIMITED",
        "82.102.64.0\t82.102.127.255\t8544\tCY\tNSP-INTL Primetel PLC",
        "94.197.0.0\t94.197.127.255\t206067\tGB\tH3GUK Hutchison 3G UK Limited",
        "94.197.128.0\t94.197.255.255\t206067\tGB\tH3GUK Hutchison 3G UK Limited",
        "185.218.86.0\t185.218.86.255\t218785\tHK\tTC-DATACENTER TC DATACENTER LIMITED",
        "187.13.0.0\t187.15.255.255\t207137\tPA\tPACKETHUBSA PacketHub S.A.",
    ]
).encode()
TSV6 = b"2a00:1450::\t2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE - Google LLC\n"


def loaded_db(hass) -> NetDB:
    db = NetDB(hass)
    names: dict = {}
    db.tables = {4: parse_ip2asn(gzip.compress(TSV), 4, names), 6: parse_ip2asn(gzip.compress(TSV6), 6, names)}
    db.names = names
    return db


# ------------------------------------------------------------------ labels
@pytest.mark.parametrize(
    ("path", "ua", "category", "probe"),
    [
        ("/api/mcp", "python-httpx/0.28.1", "mcp_handshake", False),
        ("/api/states", "curl/8", "ha_api", False),
        ("/.env.anthropic", "Mozilla/5.0", "ai_keys", True),
        ("/api/config/ai", "Mozilla/5.0", "ai_keys", True),
        ("/@id/__vite-browser-external:NxTest?import", "Mozilla/5.0", "dev_server", True),
        ("/_ignition/execute-solution", "Mozilla/5.0", "laravel", True),
        ("/livewire/update", "Mozilla/5.0", "laravel", True),
        ("/login", "Mozilla/5.0", "login_hunt", False),
        ("/.hg/requires", "Mozilla/5.0", "env_secrets", True),
        ("/", "nemesiis-cve-2026-142748-poc", "attack_tool", True),
        ("/", "Mozilla/5.0", "homepage", False),
    ],
)
def test_signatures_seen_in_real_traffic(path, ua, category, probe):
    c = classify(path, ua)
    assert (c.category, c.probe) == (category, probe)


def test_mcp_handshake_is_low_severity():
    assert classify("/api/mcp", "python-httpx/0.28.1", "POST").severity == 1


def test_wrong_2fa_code_from_stranger_means_password_known():
    c = apply_login_context(
        classify("/auth/login_flow/abc", "Mozilla/5.0"), source="login_form", had_credentials=False, known_device=False
    )
    assert c.category == "mfa_failed"
    assert c.severity == 5
    assert "password was correct" in c.label


def test_wrong_2fa_code_from_own_device_is_mild():
    c = apply_login_context(
        classify("/auth/login_flow/abc", "Mozilla/5.0"), source="login_form", had_credentials=False, known_device=True
    )
    assert c.severity == 2
    assert c.likely_own_device


def test_wrong_password_from_known_device():
    c = apply_login_context(
        classify("/auth/login_flow/abc", "Mozilla/5.0"), source="login_form", had_credentials=True, known_device=True
    )
    assert c.category == "ha_login_known"
    assert not c.probe


def test_stranger_password_guess_unchanged():
    c = apply_login_context(
        classify("/auth/login_flow/abc", "python-requests/2"), source="login_form", had_credentials=True, known_device=False
    )
    assert c.category == "ha_login"
    assert c.severity == 4


async def test_stored_events_are_relabelled(analyser):
    analyser.successes["82.102.115.158"] = {"count": 417, "first": 1, "last": time.time()}
    old = {"category": "ha_login", "label": "HA login brute force", "severity": 4}
    analyser.events = [
        {"ts": time.time(), "ip": "82.102.115.158", "source": "login_form", "method": "POST",
         "path": "/auth/login_flow/x", "user_agent": "Chrome", "username": None, "classification": dict(old)},
        {"ts": time.time(), "ip": "160.79.106.231", "source": "http", "method": "POST",
         "path": "/api/mcp", "user_agent": "python-httpx/0.28.1", "username": None,
         "classification": {"category": "ha_api", "label": "HA REST API probe", "severity": 3}},
    ]
    analyser.ips = {
        "82.102.115.158": {"count": 1, "categories": {"HA login brute force": 1}, "max_severity": 4},
        "160.79.106.231": {"count": 1, "categories": {"HA REST API probe": 1}, "max_severity": 3},
    }
    analyser._relabel_events()
    assert analyser.events[0]["classification"]["label"] == "Wrong 2FA code (your device)"
    assert analyser.ips["82.102.115.158"]["categories"] == {"Wrong 2FA code (your device)": 1}
    assert analyser.ips["82.102.115.158"]["max_severity"] == 2
    assert analyser.ips["160.79.106.231"]["categories"] == {"MCP client connecting": 1}


# ------------------------------------------------------------------ netdb
def test_org_name():
    assert org_name("TC-DATACENTER TC DATACENTER LIMITED") == "TC DATACENTER LIMITED"
    assert org_name("GOOGLE-CLOUD-PLATFORM - Google LLC") == "Google LLC"
    assert org_name("Cloudflare") == "Cloudflare"


async def test_netdb_lookup(hass):
    db = loaded_db(hass)
    assert db.lookup("45.138.12.40") == {"asn": 218785, "cc": "HK", "name": "TC DATACENTER LIMITED"}
    assert db.lookup("187.13.133.21")["name"] == "PacketHub S.A."
    assert db.lookup("::ffff:45.138.12.9")["asn"] == 218785
    assert db.lookup("2a00:1450:4001:80b::200e")["asn"] == 15169
    assert db.lookup("1.0.2.1") is None  # not routed
    assert db.lookup("192.168.1.10") is None
    assert db.lookup("nonsense") is None
    # adjacent ranges of one ASN are merged
    assert len(db.tables[4]) == 5


async def test_netdb_cidrs(hass):
    db = loaded_db(hass)
    assert db.cidrs(218785) == ["45.138.12.0/24", "185.218.86.0/24"]
    assert db.cidrs(15169) == ["2a00:1450::/32"]


async def test_netdb_cache_round_trip(hass, tmp_path, monkeypatch):
    db = loaded_db(hass)
    db._dir = tmp_path
    db.meta = {"fetched": time.time(), "version": 1, "byteorder": __import__("sys").byteorder}
    db._write_cache()
    db2 = NetDB(hass)
    db2._dir = tmp_path
    assert db2._read_cache()
    assert db2.lookup("94.197.221.165")["name"] == "Hutchison 3G UK Limited"


# ------------------------------------------------------- network blocking
async def test_block_network_blocks_whole_asn(analyser, hass):
    analyser.netdb = loaded_db(hass)
    r = analyser.block_network(asn=218785)
    assert r["blocked"] and r["ranges"] == 2
    pf = analyser.prefilter
    assert pf.active
    assert pf._decide(ip_address("185.218.86.7")) == "Blocked network TC DATACENTER LIMITED"
    assert pf._decide(ip_address("8.8.8.8")) is None
    assert analyser.unblock_network("AS218785")
    assert pf._decide(ip_address("185.218.86.7")) is None


async def test_block_network_warns_about_own_sign_ins(analyser, hass):
    analyser.netdb = loaded_db(hass)
    analyser.successes["94.197.220.9"] = {"count": 2, "first": time.time(), "last": time.time()}
    r = analyser.block_network(asn=206067)
    assert not r["blocked"]
    assert r["lockout_risk"] == ["94.197.220.9"]
    r = analyser.block_network(asn=206067, current_ip=None, force=True)
    assert r["blocked"]


async def test_block_network_includes_current_session_ip(analyser, hass):
    r = analyser.block_network(cidr="45.138.12.0/24", current_ip="45.138.12.99")
    assert r["lockout_risk"] == ["45.138.12.99"]


async def test_block_range_rejects_private_and_huge(analyser):
    with pytest.raises(ValueError):
        analyser.block_network(cidr="192.168.0.0/16")
    with pytest.raises(ValueError):
        analyser.block_network(cidr="45.0.0.0/6")


async def test_netblocks_survive_save_and_load(analyser, hass):
    analyser.block_network(cidr="45.138.12.0/24")
    data = analyser.prefilter.data()
    pf = analyser.prefilter
    pf.netblocks = {}
    await pf.async_load(data)
    assert pf._decide(ip_address("45.138.12.40")) is not None


# ---------------------------------------------------- pre-blocked categories
async def test_preblocked_hits_get_categories(analyser):
    analyser.prefilter.hits = {
        "45.138.12.40": {"count": 3, "first": 1, "last": 2, "user_agents": {"Mozilla/5.0": 3},
                         "paths": {"GET /.env": 2, "GET /livewire/update": 1, "(other)": 4}},
    }
    analyser.prefilter._backfill_categories()
    assert analyser.prefilter.hits["45.138.12.40"]["categories"] == {
        "Secrets / config file hunt": 2,
        "Laravel exploit probe": 1,
        "Other (not itemised)": 4,
    }


# ------------------------------------------------------- sign-in networks
async def test_new_network_alert(analyser, hass):
    analyser.netdb = loaded_db(hass)
    analyser.successes["82.102.115.158"] = {"count": 10, "first": 1, "last": time.time()}
    analyser._on_netdb_loaded()
    assert set(analyser.networks_seen) == {"AS8544"}
    assert analyser.networks_seeded

    alerts = []

    async def fake_alert(ip, net, rec):
        alerts.append((ip, net["name"]))

    analyser._async_alert_new_network = fake_alert
    # same network, new IP: no alert
    analyser.successes["82.102.65.82"] = {"count": 1, "first": time.time(), "last": time.time()}
    await analyser._note_network_async("82.102.65.82", analyser.successes["82.102.65.82"])
    # a network never used before: alert
    analyser.successes["187.13.133.21"] = {"count": 1, "first": time.time(), "last": time.time()}
    await analyser._note_network_async("187.13.133.21", analyser.successes["187.13.133.21"])
    assert alerts == [("187.13.133.21", "PacketHub S.A.")]
    assert analyser.successes["187.13.133.21"]["net"]["asn"] == 207137

    s = build_summary(analyser)
    assert s["new_login_networks"] == ["PacketHub S.A. (PA)"]
    assert "PacketHub" in format_summary(s)


async def test_no_alert_before_database_seeded(analyser, hass):
    analyser.netdb = loaded_db(hass)
    alerts = []

    async def fake_alert(ip, net, rec):
        alerts.append(ip)

    analyser._async_alert_new_network = fake_alert
    analyser.successes["187.13.133.21"] = {"count": 1, "first": time.time(), "last": time.time()}
    await analyser._note_network_async("187.13.133.21", analyser.successes["187.13.133.21"])
    assert alerts == []


async def test_snapshot_has_networks(analyser, hass):
    analyser.netdb = loaded_db(hass)
    analyser.prefilter.hits["45.138.12.40"] = {"count": 1, "first": 1, "last": 2, "paths": {}, "user_agents": {}}
    snap = analyser.snapshot()
    assert snap["nets"]["45.138.12.40"]["asn"] == 218785
    assert snap["netdb"]["loaded"]
