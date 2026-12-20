"""Security check: look for weak spots in how Home Assistant is exposed.

Every check returns a dict:
    {"id", "title", "status": "ok" | "warn" | "bad" | "info", "detail", "fix"}

Only the "exposure" check talks to the internet (your public IP from ipify,
then Shodan InternetDB for that IP), and only when you press the button.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any

import aiohttp

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import CONF_BLOCKLISTS, CONF_COUNTRY_MODE, COUNTRY_MODE_OFF
from .enrich import shodan_internetdb

if TYPE_CHECKING:
    from .analyser import LoginAnalyser

_LOGGER = logging.getLogger(__name__)

TOKEN_STALE_DAYS = 90
WIDE_V4_PREFIX = 16  # a "trusted network" wider than /16 is suspicious
LONG_LIVED = "long_lived_access_token"


def _check(cid: str, title: str, status: str, detail: str, fix: str = "") -> dict[str, Any]:
    return {"id": cid, "title": title, "status": status, "detail": detail, "fix": fix}


async def async_run_checks(hass: HomeAssistant, analyser: LoginAnalyser) -> list[dict[str, Any]]:
    """Checks that need no network access."""
    checks: list[dict[str, Any]] = []
    checks += await _users_and_mfa(hass)
    checks.append(_blocking(analyser))
    checks.append(_prefilter(analyser))
    checks += _auth_providers(hass)
    checks += _http(hass)
    checks.append(_remote(hass))
    checks.append(_real_usernames(analyser))
    if (pw := _password_known(analyser)) is not None:
        checks.append(pw)
    checks.append(await _tokens(hass))
    checks.append(_new_success_ips(analyser))
    checks.append(_paranoia(analyser))
    order = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
    checks.sort(key=lambda c: order.get(c["status"], 9))
    return checks


# --------------------------------------------------------------------- users
async def _users_and_mfa(hass: HomeAssistant) -> list[dict[str, Any]]:
    users = [u for u in await hass.auth.async_get_users() if not u.system_generated and u.is_active]
    no_mfa_admin: list[str] = []
    no_mfa_other: list[str] = []
    remote_admins: list[str] = []
    for user in users:
        enabled = await hass.auth.async_get_enabled_mfa(user)
        name = user.name or "(unnamed)"
        if not enabled:
            (no_mfa_admin if user.is_admin else no_mfa_other).append(name)
        if user.is_admin and not user.local_only:
            remote_admins.append(name)
    out = []
    if no_mfa_admin:
        out.append(
            _check(
                "mfa_admin",
                "Administrators without two-step verification",
                "bad",
                f"{', '.join(no_mfa_admin)} can log in with just a password. An administrator account can "
                "change everything, including installing code.",
                "Each of these users: Profile → Security → Multi-factor authentication modules → "
                "Authenticator app → Enable.",
            )
        )
    else:
        out.append(_check("mfa_admin", "Administrators use two-step verification", "ok", "Every active administrator has MFA turned on."))
    if no_mfa_other:
        out.append(
            _check(
                "mfa_users",
                "Users without two-step verification",
                "warn",
                f"{', '.join(no_mfa_other)} can log in with just a password.",
                "Turn on an authenticator app for them, or set them to 'Can only log in from the local network' "
                "(Settings → People → user).",
            )
        )
    out.append(
        _check(
            "users",
            "Accounts that can log in",
            "info",
            f"{len(users)} active user(s): " + ", ".join(
                f"{u.name}{' (owner)' if u.is_owner else ' (admin)' if u.is_admin else ''}"
                f"{' · local only' if u.local_only else ''}"
                for u in users
            )
            + (f". {len(remote_admins)} administrator(s) can log in from the internet." if remote_admins else "."),
            "Remove accounts nobody uses. For accounts that never need remote access, tick "
            "'Can only log in from the local network'.",
        )
    )
    return out


# ------------------------------------------------------------------ blocking
def _blocking(analyser: LoginAnalyser) -> dict[str, Any]:
    if analyser.ban_backend_available:
        return _check("blocking", "Automatic blocking is active", "ok", "Attackers are banned according to your Login Analyser settings.")
    return _check(
        "blocking",
        "Automatic blocking is NOT active",
        "bad",
        "Failed logins are recorded but attackers are never blocked, so they can keep guessing.",
        "Press 'Enable blocking' at the top of this page.",
    )


def _prefilter(analyser: LoginAnalyser) -> dict[str, Any]:
    pf = analyser.prefilter
    if pf.active:
        bits = []
        if analyser.opt(CONF_BLOCKLISTS):
            bits.append(f"{len(analyser.opt(CONF_BLOCKLISTS))} blocklist(s)")
        if analyser.opt(CONF_COUNTRY_MODE) != COUNTRY_MODE_OFF:
            bits.append("a country rule")
        failing = [s["label"] for s in pf.status()["sources"] if not s["loaded"]]
        if failing:
            return _check(
                "prefilter",
                "Some blocklists are not loaded",
                "warn",
                f"Not loaded yet: {', '.join(failing)}. Those are not being enforced.",
                "Open the Pre-blocked tab and press 'Update lists now'. Check the log if it keeps failing.",
            )
        return _check("prefilter", "Pre-emptive blocking is on", "ok", f"Using {' and '.join(bits)}.")
    return _check(
        "prefilter",
        "Pre-emptive blocking is off",
        "info",
        "Known-bad IPs can try to log in before they are banned.",
        "Integration options → Pre-emptive blocking: choose FireHOL level 1, and consider a country allow-list.",
    )


# --------------------------------------------------------------------- auth
def _auth_providers(hass: HomeAssistant) -> list[dict[str, Any]]:
    out = []
    for prov in hass.auth.auth_providers:
        if prov.type == "trusted_networks":
            nets = [ip_network(str(n), strict=False) for n in prov.config.get("trusted_networks", [])]
            wide = [
                str(n)
                for n in nets
                if (n.version == 4 and n.prefixlen < WIDE_V4_PREFIX) or (n.version == 6 and n.prefixlen < 48)
            ]
            public = [str(n) for n in nets if n.is_global]
            bypass = prov.config.get("allow_bypass_login")
            if public or wide:
                out.append(
                    _check(
                        "trusted_networks",
                        "Trusted networks include public or very wide ranges",
                        "bad",
                        "Anyone from these ranges logs in without a password: "
                        + ", ".join(sorted(set(public + wide))) + ".",
                        "Edit auth_providers → trusted_networks in configuration.yaml and keep only your own LAN "
                        "(for example 192.168.1.0/24).",
                    )
                )
            else:
                out.append(
                    _check(
                        "trusted_networks",
                        "Trusted networks are limited to private ranges",
                        "warn" if bypass else "ok",
                        "Devices on " + ", ".join(str(n) for n in nets) + " log in without a password"
                        + (" (and skip the login screen)." if bypass else "."),
                        "Fine for a home network you control. Anyone who joins your Wi-Fi gets in, so keep the "
                        "guest network separate." if bypass else "",
                    )
                )
        elif prov.type in ("legacy_api_password", "insecure_example", "command_line"):
            out.append(
                _check(
                    f"provider_{prov.type}",
                    f"Extra login method: {prov.type}",
                    "bad" if prov.type != "command_line" else "warn",
                    f"The '{prov.type}' auth provider is enabled. It does not support two-step verification "
                    "and is a common weak spot.",
                    "Remove it from auth_providers in configuration.yaml unless you really need it.",
                )
            )
    return out


def _http(hass: HomeAssistant) -> list[dict[str, Any]]:
    http = getattr(hass, "http", None)
    if http is None:
        return []
    out = []
    proxies = [ip_network(str(p), strict=False) for p in (getattr(http, "trusted_proxies", None) or [])]
    bad = [str(p) for p in proxies if p.is_global or p.prefixlen == 0]
    if bad:
        out.append(
            _check(
                "trusted_proxies",
                "Trusted proxies include public addresses",
                "bad",
                "Requests from " + ", ".join(bad) + " can fake any client IP with X-Forwarded-For, which "
                "defeats IP bans and logging.",
                "Settings → System → Network → HTTP server: list only your reverse proxy's own IP.",
            )
        )
    return out


def _remote(hass: HomeAssistant) -> dict[str, Any]:
    try:
        from homeassistant.components.cloud import (  # noqa: PLC0415
            CloudNotAvailable,
            async_remote_ui_url,
        )
    except ImportError:
        return _check("remote", "Home Assistant Cloud", "info", "Home Assistant Cloud is not loaded.")
    try:
        url = async_remote_ui_url(hass)
    except CloudNotAvailable:
        return _check("remote", "Nabu Casa remote access is off", "ok", "Home Assistant is not reachable through Nabu Casa.")
    except Exception:  # noqa: BLE001
        return _check("remote", "Home Assistant Cloud", "info", "Could not read the Nabu Casa remote status.")
    return _check(
        "remote",
        "Nabu Casa remote access is on",
        "info",
        f"Home Assistant is reachable at {url}. These addresses appear in public certificate logs, so scanners "
        "find them. Their real IPs reach Home Assistant, so blocking works.",
        "Keep two-step verification on for everyone. If you only need the app away from home, a private VPN such "
        "as Tailscale or WireGuard keeps scanners out completely.",
    )


def _password_known(analyser: LoginAnalyser) -> dict[str, Any] | None:
    """Wrong 2FA code from an IP that never signed in: the password was right."""
    month = time.time() - 30 * 86400
    hits = [
        e for e in analyser.events
        if e["ts"] >= month and (e.get("classification") or {}).get("category") == "mfa_failed"
        and not (e.get("classification") or {}).get("likely_own_device")
    ]
    if not hits:
        return None
    ips = sorted({e["ip"] for e in hits})
    return _check(
        "password_known",
        "Someone got past a password",
        "bad",
        f"{len(hits)} sign-in(s) in the last 30 days had the right username and password but a wrong "
        f"two-step code, from {', '.join(ips[:10])}. None of these IPs has ever signed in successfully.",
        "If that was not you on a new network, change the password of every account now. Two-step "
        "verification is what stopped them.",
    )


def _real_usernames(analyser: LoginAnalyser) -> dict[str, Any]:
    week = time.time() - 7 * 86400
    hits = [e for e in analyser.events if e.get("known_user") and e["ts"] >= week]
    if not hits:
        return _check("real_usernames", "No attacks used your real usernames this week", "ok", "Attackers are guessing names that don't exist here.")
    names = sorted({e.get("username") or "?" for e in hits})
    ips = sorted({e["ip"] for e in hits})
    return _check(
        "real_usernames",
        "Attackers used a real username",
        "bad",
        f"{len(hits)} attempt(s) in the last 7 days used {', '.join(names)} from {', '.join(ips[:10])}"
        f"{'…' if len(ips) > 10 else ''}. Half of the login is already known to them.",
        "Make sure that account has a long, unique password and two-step verification.",
    )


async def _tokens(hass: HomeAssistant) -> dict[str, Any]:
    now = datetime.now(UTC)
    stale, total = [], 0
    for user in await hass.auth.async_get_users():
        for tok in user.refresh_tokens.values():
            if tok.token_type != LONG_LIVED:
                continue
            total += 1
            last = tok.last_used_at or tok.created_at
            if last and (now - last).days > TOKEN_STALE_DAYS:
                stale.append(f"{tok.client_name or '?'} ({user.name}, last used {(now - last).days} days ago)")
    if stale:
        return _check(
            "tokens",
            "Unused long-lived access tokens",
            "warn",
            f"{len(stale)} of {total} long-lived token(s) haven't been used for over {TOKEN_STALE_DAYS} days: "
            + "; ".join(stale[:8]) + ". Each one is a password that never expires.",
            "Profile → Security → Long-lived access tokens → delete the ones you no longer use.",
        )
    return _check("tokens", "Long-lived access tokens", "ok", f"{total} token(s), all used in the last {TOKEN_STALE_DAYS} days.")


def _new_success_ips(analyser: LoginAnalyser) -> dict[str, Any]:
    week = time.time() - 7 * 86400
    new = sorted(
        ((ip, r) for ip, r in analyser.successes.items() if r.get("first", 0) >= week and analyser.is_public(ip)),
        key=lambda kv: -kv[1].get("first", 0),
    )
    if not new:
        return _check("new_logins", "No logins from new internet addresses this week", "ok", "")
    lines = [
        f"{ip}"
        + (f" on {r['net']['name']}" + (f" ({r['net']['cc']})" if r["net"].get("cc") else "") if r.get("net") else "")
        + (f", user {', '.join(r['users'])}" if r.get("users") else "")
        + f" ({(r.get('user_agent') or '')[:60]})"
        for ip, r in new[:10]
    ]
    return _check(
        "new_logins",
        "Logins from new internet addresses",
        "info",
        f"{len(new)} address(es) logged in for the first time this week: " + "; ".join(lines) + ".",
        "Check you recognise each one (your phone on mobile data, work, travel). If not, change passwords and "
        "check Profile → Security → Refresh tokens.",
    )


# ------------------------------------------------------------------ exposure
async def async_exposure_check(hass: HomeAssistant) -> dict[str, Any]:
    """What the internet can see on your public IP, according to Shodan."""
    session = async_get_clientsession(hass)
    try:
        async with session.get("https://api.ipify.org?format=json", timeout=aiohttp.ClientTimeout(total=8)) as resp:
            public_ip = (await resp.json(content_type=None)).get("ip")
    except (aiohttp.ClientError, TimeoutError, ValueError) as err:
        return _check("exposure", "Open ports on your internet connection", "info", f"Could not find your public IP: {err}")
    if not public_ip:
        return _check("exposure", "Open ports on your internet connection", "info", "Could not find your public IP.")
    data = await shodan_internetdb(hass, public_ip)
    if data is None:
        return _check("exposure", "Open ports on your internet connection", "info", "Shodan InternetDB did not answer. Try again later.")
    port = getattr(getattr(hass, "http", None), "server_port", 8123) or 8123
    ports = sorted(data.get("ports") or [])
    vulns = data.get("vulns") or []
    detail = (
        f"Shodan's last scan of your public IP {public_ip} found "
        + (f"open ports {', '.join(map(str, ports))}" if ports else "no open ports")
        + (f" and {len(vulns)} known vulnerabilities ({', '.join(vulns[:5])})" if vulns else "")
        + ". Shodan scans every few days to weeks, so a port you just closed may still show."
    )
    if port in ports:
        return _check(
            "exposure",
            f"Home Assistant's port {port} is open to the internet",
            "bad",
            detail,
            f"Remove the port forward for {port} on your router (and turn UPnP off), unless you really serve "
            "Home Assistant directly. Nabu Casa or a VPN don't need any open port.",
        )
    risky = [p for p in ports if p in (22, 23, 80, 443, 445, 1883, 3389, 5900, 8080, 8443)]
    if risky or vulns:
        return _check(
            "exposure",
            "Other services are open on your internet connection",
            "warn",
            detail,
            "Check each forwarded port on your router and close what you don't need.",
        )
    return _check("exposure", "No open ports found on your internet connection", "ok", detail)


# ------------------------------------------------------------------ paranoia
def _paranoia(analyser: LoginAnalyser) -> dict[str, Any]:
    st = analyser.paranoia.status()
    title = "Paranoia console"
    if not st["enabled"]:
        return _check(
            "paranoia", title, "info",
            "Not connected. If you run Paranoia on your computers, connecting Home Assistant shares bans both "
            "ways: attackers banned here are blocked on your other machines and sites, and theirs are blocked here.",
            "Create a Home Assistant site in the Paranoia console, then add its URL, site ID and secret under "
            "Configure → Paranoia console.",
        )
    now = time.time()
    if st.get("error"):
        since = st.get("last_ok")
        ago = f"Last good contact {int((now - since) // 60)} min ago." if since else "It has never answered."
        if st.get("error_kind") == "signature":
            return _check(
                "paranoia", title, "bad",
                f"The console's replies failed the signature check ({st['error']}). {ago} Something between "
                "Home Assistant and the console may be tampering with them, or the secret is wrong.",
                "Check the site secret in Configure → Paranoia console against the console, and that the "
                "clocks of both machines are right (5-minute window).",
            )
        status = "bad" if not since or now - since > 3600 else "warn"
        return _check(
            "paranoia", title, status,
            f"Can't reach {st['console']}: {st['error']}. {ago} {st['queued_events']} events are waiting "
            "and will be sent when it is back.",
            "Check the console is running and reachable from Home Assistant.",
        )
    if st.get("level") is None:
        return _check("paranoia", title, "warn", f"Connected to {st['console']}, but no policy has arrived yet.",
                      "Run the action login_analyser.paranoia_sync, or wait a few minutes.")
    managed = st.get("managed") or {}
    extra = f" It is making {len(managed)} of your settings stricter." if managed else ""
    return _check(
        "paranoia", title, "ok",
        f"Connected to {st['console']} at protection level {st['level']} ({st['level_name']}).{extra} "
        f"The fleet blocklist has {st['fleet_entries']} addresses.",
    )
