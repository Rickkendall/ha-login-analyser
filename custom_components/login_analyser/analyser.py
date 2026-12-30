"""Core of Login Analyser: capture, storage, enrichment and banning."""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import time
import uuid
from collections import Counter
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Any
from urllib.parse import urlparse

from aiohttp.web import Request

from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_track_time_change, async_track_time_interval
from homeassistant.helpers.storage import Store

from .classify import apply_login_context, classify
from .const import (
    BUILTIN_LOGIN_NOTIFICATION,
    CONF_ABUSEIPDB_KEY,
    CONF_ABUSEIPDB_REPORT,
    CONF_BAN_ENABLED,
    CONF_BAN_TIME,
    CONF_CAPTURE_PASSWORDS,
    CONF_ESCALATE,
    CONF_FIND_TIME,
    CONF_GEOIP,
    CONF_INSTANT_BAN_PROBES,
    CONF_MAX_ATTEMPTS,
    CONF_NETWORK_LOOKUP,
    CONF_NEW_NETWORK_ALERT,
    CONF_NOTIFY_SERVICE,
    CONF_PARANOIA_SECRET,
    CONF_PERMANENT_AFTER,
    CONF_REPLACE_NOTIFICATION,
    CONF_RETENTION_DAYS,
    CONF_SHODAN,
    CONF_WEEKLY_SUMMARY,
    CONF_WHITELIST,
    CONF_WHITELIST_PRIVATE,
    CONF_WHITELIST_SUCCESS,
    DEFAULTS,
    EVENT_ATTEMPT,
    EVENT_BAN,
    EVENT_UNBAN,
    MAX_EVENTS,
    MAX_EVENTS_PER_IP,
    NOTIFICATION_ID,
    SIGNAL_UPDATE,
    STORAGE_KEY,
    STORAGE_VERSION,
)
from .enrich import enrich_ip, is_public
from .netdb import NetDB
from .paranoia import ParanoiaLink
from .prefilter import Prefilter
from .report import Reporter
from .summary import build_summary, format_summary

_LOGGER = logging.getLogger(__name__)

PENDING_CRED_TTL = 15  # seconds between the login form step and the wrong-login hook
ENRICH_TTL = 7 * 86400  # re-enrich an IP after a week
NOTIFY_COOLDOWN = 3600  # push notification at most once per IP per hour
SUCCESS_TRUST_DAYS = 30
LABELS_VERSION = 2
SENSITIVE_HEADERS = {"authorization", "cookie", "x-ha-access", "proxy-authorization"}
MAX_HEADERS = 40


def _now() -> float:
    return time.time()


def _addr(ip: str) -> IPv4Address | IPv6Address | None:
    try:
        return ip_address(ip)
    except ValueError:
        return None


def _alert_data(domain: str, name: str, tag: str) -> dict[str, Any]:
    """Extra data for a security alert sent to the site's own push service."""
    data: dict[str, Any] = {"url": "/login-analyser", "clickAction": "/login-analyser", "tag": tag}
    if domain == "notify" and name.startswith("mobile_app_"):
        # Android holds normal-priority messages back while the phone is idle.
        # Only for the companion app: other services give "priority" other meanings.
        data.update(priority="high", ttl=0)
    return data


class LoginAnalyser:
    """Holds state and logic. One instance per config entry."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.hass = hass
        self.entry = entry
        self._store: Store[dict[str, Any]] = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self.events: list[dict[str, Any]] = []
        self.ips: dict[str, dict[str, Any]] = {}
        self.bans: dict[str, dict[str, Any]] = {}
        self.successes: dict[str, dict[str, Any]] = {}
        self.networks_seen: dict[str, dict[str, Any]] = {}
        self._pending_creds: dict[str, dict[str, Any]] = {}
        self._enriching: set[str] = set()
        self._last_notify: dict[str, float] = {}
        self._unsubs: list[Any] = []
        self.ban_backend_available = False
        self.paranoia: ParanoiaLink | None = None
        self.prefilter = Prefilter(self)
        self.reporter = Reporter(hass)
        self.netdb = NetDB(hass, on_loaded=self._on_netdb_loaded)
        self.networks_seeded = False
        self.paranoia = ParanoiaLink(self)

    # ------------------------------------------------------------------ options
    def opt(self, key: str) -> Any:
        value = self.entry.options.get(key, DEFAULTS[key])
        if self.paranoia is not None:
            # A Paranoia console can only make settings stricter (see paranoia.py).
            value = self.paranoia.effective(key, value)
        return value

    def policy_changed(self) -> None:
        """The Paranoia console's level or overrides changed: re-read the options."""
        self.prefilter.options_changed()
        self.reapply_bans()
        self._changed()

    # ---------------------------------------------------------------- lifecycle
    async def async_load(self) -> None:
        data = await self._store.async_load() or {}
        self.events = data.get("events", [])
        self.ips = data.get("ips", {})
        self.bans = data.get("bans", {})
        self.successes = data.get("successes", {})
        self.networks_seen = data.get("networks_seen", {})
        self.networks_seeded = data.get("networks_seeded", False)
        if data.get("labels_version", 1) < LABELS_VERSION:
            self._relabel_events()
        await self.paranoia.async_load()
        await self.prefilter.async_load(data.get("prefilter"))
        self.reporter.load(data.get("abuse_reports"))
        await self.netdb.async_load(self.opt(CONF_NETWORK_LOOKUP))
        self._purge()
        await self._async_import_ha_file_bans()
        self.reapply_bans()
        self._unsubs.append(
            async_track_time_interval(self.hass, self._async_tick, timedelta(seconds=60))
        )
        # weekly summary: Mondays at 09:00 local time
        self._unsubs.append(
            async_track_time_change(self.hass, self._async_weekly, hour=9, minute=0, second=0)
        )

    async def async_unload(self) -> None:
        for unsub in self._unsubs:
            unsub()
        self._unsubs.clear()
        await self.paranoia.async_unload()
        await self.prefilter.async_unload()
        await self.netdb.async_unload()
        Prefilter.uninstall(self._ban_manager())
        await self._store.async_save(self._data())

    def _data(self) -> dict[str, Any]:
        return {
            "events": self.events,
            "ips": self.ips,
            "bans": self.bans,
            "successes": self.successes,
            "prefilter": self.prefilter.data(),
            "abuse_reports": self.reporter.log,
            "networks_seen": self.networks_seen,
            "networks_seeded": self.networks_seeded,
            "labels_version": LABELS_VERSION,
        }

    def _relabel_events(self) -> None:
        """Re-classify stored events after the classifier learned new labels."""
        touched: set[str] = set()
        for event in self.events:
            old = event.get("classification") or {}
            path = event.get("path") or ""
            if not (path.startswith("/api/mcp") or event.get("source") == "login_form"):
                continue
            cls = classify(path, event.get("user_agent"), event.get("method") or "GET")
            cls = apply_login_context(
                cls,
                source=event.get("source") or "http",
                had_credentials=event.get("username") is not None,
                known_device=event["ip"] in self.successes,
            )
            new = cls.as_dict()
            if new["label"] == old.get("label"):
                continue
            event["classification"] = new
            rec = self.ips.get(event["ip"])
            if rec is not None:
                cats = rec.setdefault("categories", {})
                if cats.get(old.get("label"), 0) > 1:
                    cats[old["label"]] -= 1
                else:
                    cats.pop(old.get("label"), None)
                cats[new["label"]] = cats.get(new["label"], 0) + 1
                if new["likely_own_device"]:
                    rec["likely_own_device"] = True
                touched.add(event["ip"])
        for ip in touched:
            sev = [e["classification"]["severity"] for e in self.events if e["ip"] == ip]
            if sev:
                self.ips[ip]["max_severity"] = max(sev)

    def _save(self) -> None:
        self._store.async_delay_save(self._data, 10)

    def _changed(self) -> None:
        self._save()
        async_dispatcher_send(self.hass, SIGNAL_UPDATE)

    def changed(self) -> None:
        self._changed()

    # ----------------------------------------------------------- known users
    def _known_usernames(self) -> set[str]:
        names: set[str] = set()
        for provider in self.hass.auth.auth_providers:
            if provider.type != "homeassistant":
                continue
            data = getattr(provider, "data", None)
            if data is None:
                continue
            for user in getattr(data, "users", []):
                names.add(str(user.get("username", "")).strip().casefold())
        return names

    def _password_policy(self, username: str | None, password: str | None) -> tuple[str | None, str]:
        """Return (password_to_store, reason).

        Passwords are ONLY stored when the username does not exist in Home
        Assistant. That way a typo of your own password is never written to
        disk, but an attacker trying admin/123456 is captured.
        """
        if password is None:
            return None, "none_submitted"
        if not self.opt(CONF_CAPTURE_PASSWORDS):
            return None, "capture_disabled"
        if username is not None and username.strip().casefold() in self._known_usernames():
            return None, "hidden_real_username"
        return password[:128], "captured"

    # ----------------------------------------------------- login-form capture
    @callback
    def note_credentials(self, ip: str, username: str | None, password: str | None) -> None:
        """Called from the patched login flow on a wrong username/password."""
        stored_pw, reason = self._password_policy(username, password)
        self._pending_creds[ip] = {
            "ts": _now(),
            "username": (username or "")[:128],
            "password": stored_pw,
            "password_reason": reason,
            "known_user": reason == "hidden_real_username",
        }

    def _pop_creds(self, ip: str) -> dict[str, Any] | None:
        creds = self._pending_creds.pop(ip, None)
        if creds and _now() - creds["ts"] <= PENDING_CRED_TTL:
            return creds
        return None

    # --------------------------------------------------------- success login
    @callback
    def record_success(self, request: Request) -> None:
        ip = str(request.remote)
        rec = self.successes.setdefault(ip, {"count": 0, "first": _now()})
        rec["count"] += 1
        rec["last"] = _now()
        ua = (request.headers.get("user-agent") or "")[:300]
        rec["user_agent"] = ua
        uas = rec.setdefault("user_agents", {})
        if ua in uas or len(uas) < 10:
            uas[ua] = uas.get(ua, 0) + 1
        if ip in self.ips:
            self.ips[ip]["successful_logins"] = rec["count"]
        self._changed()
        if rec["count"] == 1 or "net" not in rec or not rec.get("users") or rec["count"] % 50 == 0:
            self.hass.async_create_background_task(
                self._async_after_success(ip), f"login_analyser_success_{ip}"
            )
        else:
            self._note_network(ip, rec, alert=False)

    async def _async_after_success(self, ip: str) -> None:
        # The refresh token for a brand-new sign-in is created just after this
        # hook runs; give it a moment so we can tell which user it was.
        await asyncio.sleep(5)
        rec = self.successes.get(ip)
        if rec is None:
            return
        users, clients = await self._users_for_ip(ip)
        if users:
            rec["users"] = sorted(set(rec.get("users", [])) | users)[:10]
        if clients:
            rec["clients"] = sorted(set(rec.get("clients", [])) | clients)[:10]
        await self._note_network_async(ip, rec)
        self._changed()

    async def _users_for_ip(self, ip: str) -> tuple[set[str], set[str]]:
        """Users (and apps) whose refresh token was last used from this IP."""
        users: set[str] = set()
        clients: set[str] = set()
        try:
            for user in await self.hass.auth.async_get_users():
                if user.system_generated:
                    continue
                for token in user.refresh_tokens.values():
                    if str(getattr(token, "last_used_ip", "") or "") != ip:
                        continue
                    users.add(user.name or "(no name)")
                    clients.add(_client_label(token.client_name, token.client_id))
        except Exception:  # noqa: BLE001 - best effort only
            _LOGGER.debug("Could not match %s to a user", ip, exc_info=True)
        return users, clients

    def _note_network(self, ip: str, rec: dict[str, Any], *, alert: bool) -> dict[str, Any] | None:
        """Record which network a sign-in came from. Returns the network if it is new."""
        net = self.netdb.lookup(ip)
        if net is None:
            return None
        rec["net"] = net
        key = f"AS{net['asn']}"
        seen = self.networks_seen.get(key)
        now = _now()
        if seen is not None:
            seen["last"] = now
            if ip not in seen["ips"] and len(seen["ips"]) < 200:
                seen["ips"].append(ip)
            return None
        self.networks_seen[key] = {
            "asn": net["asn"],
            "name": net["name"],
            "cc": net["cc"],
            "first": rec.get("first", now) if not alert else now,
            "last": now,
            "ips": [ip],
        }
        return net if alert and self.networks_seeded else None

    async def _note_network_async(self, ip: str, rec: dict[str, Any]) -> None:
        net = self._note_network(ip, rec, alert=True)
        if net is not None and self.opt(CONF_NEW_NETWORK_ALERT):
            await self._async_alert_new_network(ip, net, rec)

    @callback
    def _on_netdb_loaded(self) -> None:
        """Network database (re)loaded: label stored sign-ins, refresh blocked networks."""
        for ip, rec in self.successes.items():
            if is_public(ip):
                self._note_network(ip, rec, alert=False)
        self.networks_seeded = True
        self.prefilter.update_asn_blocks(self.netdb.cidrs)
        self._changed()

    async def _async_alert_new_network(self, ip: str, net: dict[str, Any], rec: dict[str, Any]) -> None:
        self.paranoia.note_new_network(ip, net, rec)
        users = ", ".join(rec.get("users") or []) or "unknown"
        clients = ", ".join(rec.get("clients") or [])
        lines = [
            "Someone signed in to Home Assistant from a network that has never been used to sign in before.",
            f"🌐 **{net['name']}** (AS{net['asn']}{', registered in ' + net['cc'] if net['cc'] else ''})",
            f"📍 IP `{ip}`",
            f"👤 User: {users}" + (f" · app: {clients}" if clients else ""),
            f"💻 `{(rec.get('user_agent') or 'no user agent')[:160]}`",
            "If this was you (a new phone network, a VPN, travelling), there is nothing to do. If not, change "
            "that user's password and remove unknown sessions under Profile → Security → Refresh tokens.",
        ]
        message = "\n\n".join(lines) + "\n\n[Open Login Analyser](/login-analyser)"
        persistent_notification.async_create(
            self.hass, message, "Login Analyser: sign-in from a new network", f"{NOTIFICATION_ID}_newnet_{net['asn']}"
        )
        service = (self.opt(CONF_NOTIFY_SERVICE) or "").strip()
        if not service:
            return
        domain, _, name = service.partition(".")
        if not name:
            domain, name = "notify", domain
        try:
            await self.hass.services.async_call(
                domain,
                name,
                {
                    "title": f"🔑 New sign-in network: {net['name']}",
                    "message": "\n\n".join(lines).replace("**", "").replace("`", ""),
                    "data": _alert_data(domain, name, f"la_newnet_{net['asn']}"),
                },
                blocking=False,
            )
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Login Analyser could not call %s", service)

    # ----------------------------------------------------- network blocking
    def network_lockout_risk(self, key: str, cidrs: list[str], asn: int | None, extra_ips: list[str]) -> list[str]:
        """Sign-in IPs (last 90 days) that a network block would cover."""
        nets = []
        for c in cidrs:
            try:
                nets.append(ip_network(c, strict=False))
            except ValueError:
                pass
        cutoff = _now() - 90 * 86400
        candidates = [ip for ip, r in self.successes.items() if r.get("last", 0) >= cutoff] + extra_ips
        hits = []
        for ip in dict.fromkeys(candidates):
            addr = _addr(ip)
            if addr is None or not addr.is_global:
                continue
            if any(addr in n for n in nets if n.version == addr.version):
                hits.append(ip)
        return hits

    def block_network(
        self, *, asn: int | None = None, cidr: str | None = None, force: bool = False, current_ip: str | None = None
    ) -> dict[str, Any]:
        if asn is not None:
            info = self.netdb.asn_info(asn)
            cidrs = self.netdb.cidrs(asn)
            if not cidrs:
                raise ValueError(f"No ranges known for AS{asn} (is the network database loaded?)")
            key = f"AS{asn}"
            name = (info or {}).get("name") or key
        elif cidr:
            net = ip_network(cidr.strip(), strict=False)
            if not net.is_global:
                raise ValueError("Only public ranges can be blocked")
            if net.prefixlen < (8 if net.version == 4 else 19):
                raise ValueError("That range is too big to block")
            cidrs = [str(net)]
            key = str(net)
            name = key
        else:
            raise ValueError("Give an ASN or a range")
        risky = self.network_lockout_risk(key, cidrs, asn, [current_ip] if current_ip else [])
        if risky and not force:
            return {"blocked": False, "lockout_risk": risky, "key": key, "name": name, "ranges": len(cidrs)}
        nb = self.prefilter.block_network(key, name, cidrs, asn)
        self.prefilter.install(self._ban_manager())
        self._changed()
        return {"blocked": True, "key": key, "name": name, "ranges": len(nb["cidrs"]), "lockout_risk": risky}

    def unblock_network(self, key: str) -> bool:
        ok = self.prefilter.unblock_network(key)
        self._changed()
        return ok

    # ----------------------------------------------------------- failed hit
    def _headers(self, request: Request) -> tuple[dict[str, str], dict[str, Any]]:
        headers: dict[str, str] = {}
        extra: dict[str, Any] = {}
        for i, (key, value) in enumerate(request.headers.items()):
            if i >= MAX_HEADERS:
                break
            lk = key.lower()
            if lk in SENSITIVE_HEADERS:
                if lk == "authorization" and value.lower().startswith("basic "):
                    try:
                        decoded = base64.b64decode(value[6:].strip()).decode("utf-8", "replace")
                        user, _, pw = decoded.partition(":")
                        extra["basic_user"] = user[:128]
                        extra["basic_password"] = pw
                    except (binascii.Error, ValueError):
                        pass
                    headers[key] = "Basic <decoded below>"
                else:
                    scheme = value.split(" ", 1)[0] if " " in value else ""
                    headers[key] = f"{scheme} <redacted, {len(value)} chars>".strip()
                continue
            headers[key] = value[:300]
        return headers, extra

    async def async_record_failure(self, request: Request) -> None:
        """Called (patched in) every time HA counts a wrong login / bad auth."""
        ip = str(request.remote)
        now = _now()
        path = str(request.rel_url)[:1000]
        ua = request.headers.get("user-agent")
        headers, extra = self._headers(request)
        cls = classify(path, ua, request.method)

        source = "http"
        if path.startswith("/auth/login_flow"):
            source = "login_form"
        elif path.startswith("/api/websocket"):
            source = "websocket"
        elif path.startswith("/auth/token"):
            source = "token"

        creds = self._pop_creds(ip)
        cls = apply_login_context(
            cls, source=source, had_credentials=creds is not None, known_device=ip in self.successes
        )
        username = creds["username"] if creds else None
        password = creds["password"] if creds else None
        pw_reason = creds["password_reason"] if creds else None
        known_user = creds["known_user"] if creds else False
        if not creds and "basic_user" in extra:
            username = extra["basic_user"]
            password, pw_reason = self._password_policy(username, extra["basic_password"])
            known_user = pw_reason == "hidden_real_username"
            source = "basic_auth"

        event: dict[str, Any] = {
            "id": uuid.uuid4().hex[:12],
            "ts": now,
            "ip": ip,
            "source": source,
            "method": request.method,
            "path": path,
            "host": request.host,
            "scheme": request.scheme,
            "http_version": f"{request.version.major}.{request.version.minor}",
            "user_agent": (ua or "")[:500],
            "referer": request.headers.get("referer"),
            "forwarded_for": request.headers.get("x-forwarded-for"),
            "headers": headers,
            "username": username,
            "password": password,
            "password_reason": pw_reason,
            "known_user": known_user,
            "classification": cls.as_dict(),
            "action": None,
        }
        self.events.append(event)
        if len(self.events) > MAX_EVENTS:
            del self.events[: len(self.events) - MAX_EVENTS]

        rec = self.ips.setdefault(
            ip,
            {
                "first_seen": now,
                "count": 0,
                "usernames": {},
                "passwords": {},
                "categories": {},
                "user_agents": {},
                "paths": {},
                "methods": {},
                "ban_count": 0,
                "max_severity": 0,
                "enrichment": None,
            },
        )
        rec["last_seen"] = now
        rec["count"] += 1
        rec["max_severity"] = max(rec.get("max_severity", 0), cls.severity)
        _bump(rec["categories"], cls.label)
        _bump(rec["methods"], request.method)
        if ua is not None:
            _bump(rec["user_agents"], ua[:300], cap=20)
        _bump(rec["paths"], path[:300], cap=100)
        if username:
            _bump(rec["usernames"], username, cap=200)
        if password:
            _bump(rec["passwords"], password, cap=200)
        if cls.likely_own_device:
            rec["likely_own_device"] = True
        if ip in self.successes:
            rec["successful_logins"] = self.successes[ip]["count"]

        # ---- fail2ban-style decision
        lenient = cls.likely_own_device or cls.category == "mcp_handshake"
        action = self._evaluate_ban(ip, cls.probe, lenient, cls.label)
        event["action"] = action

        # ---- bus event for automations
        self.hass.bus.async_fire(
            EVENT_ATTEMPT,
            {
                "ip": ip,
                "path": path,
                "method": request.method,
                "source": source,
                "category": cls.category,
                "label": cls.label,
                "severity": cls.severity,
                "username": username,
                "known_user": known_user,
                "user_agent": ua,
                "attempts_total": rec["count"],
                "action": action,
            },
        )

        self._changed()

        # ---- enrichment + notifications happen in the background
        self.hass.async_create_background_task(
            self._async_after_event(ip, event), f"login_analyser enrich {ip}"
        )

    async def _async_after_event(self, ip: str, event: dict[str, Any]) -> None:
        await self.async_enrich(ip)
        await self._async_notify(ip, event)

    @callback
    def after_builtin(self) -> None:
        """Run after HA's own wrong-login handler (which creates its notification)."""
        if self.opt(CONF_REPLACE_NOTIFICATION) and self.events:
            persistent_notification.async_dismiss(self.hass, BUILTIN_LOGIN_NOTIFICATION)

    # ------------------------------------------------------------- enrichment
    async def async_enrich(self, ip: str, force: bool = False) -> dict[str, Any] | None:
        rec = self.ips.get(ip)
        if rec is None:
            return None
        current = rec.get("enrichment")
        if not force and current and _now() - current.get("looked_up", 0) < ENRICH_TTL:
            return current
        if ip in self._enriching:
            return current
        self._enriching.add(ip)
        try:
            info = await enrich_ip(
                self.hass,
                ip,
                use_geoip=self.opt(CONF_GEOIP),
                use_shodan=self.opt(CONF_SHODAN),
                abuse_key=(self.opt(CONF_ABUSEIPDB_KEY) or "").strip(),
            )
        except Exception:  # noqa: BLE001 - enrichment must never break HA
            _LOGGER.exception("Enrichment failed for %s", ip)
            return current
        finally:
            self._enriching.discard(ip)
        rec["enrichment"] = info
        self._changed()
        return info

    # --------------------------------------------------------------- whitelist
    def _whitelist_networks(self) -> list:
        nets = []
        for part in (self.opt(CONF_WHITELIST) or "").replace("\n", ",").split(","):
            part = part.strip()
            if not part:
                continue
            try:
                nets.append(ip_network(part, strict=False))
            except ValueError:
                _LOGGER.warning("Ignoring invalid whitelist entry %s", part)
        return nets

    def whitelist_reason(self, ip: str) -> str | None:
        addr = _addr(ip)
        if addr is None:
            return "invalid"
        if self.opt(CONF_WHITELIST_PRIVATE) and (
            addr.is_private or addr.is_loopback or addr.is_link_local
        ):
            return "private network"
        for net in self._whitelist_networks():
            if addr in net:
                return f"whitelist {net}"
        if self.opt(CONF_WHITELIST_SUCCESS):
            succ = self.successes.get(ip)
            if succ and _now() - succ.get("last", 0) < SUCCESS_TRUST_DAYS * 86400:
                return "successful login from this IP"
        try:
            from homeassistant.helpers.hassio import get_supervisor_ip, is_hassio  # noqa: PLC0415

            if is_hassio(self.hass) and ip == get_supervisor_ip():
                return "supervisor"
        except ImportError:
            pass
        return None

    # -------------------------------------------------------------- ban logic
    def _evaluate_ban(self, ip: str, probe: bool, own_device: bool, label: str) -> str | None:
        if not self.opt(CONF_BAN_ENABLED):
            return None
        if ip in self.bans:
            return "already_banned"
        if (reason := self.whitelist_reason(ip)) is not None:
            return f"whitelisted ({reason})"

        if probe and self.opt(CONF_INSTANT_BAN_PROBES) and not own_device:
            self.ban(ip, reason=f"Exploit probe: {label}", report=True)
            return "banned"

        window = self.opt(CONF_FIND_TIME) * 60
        threshold = self.opt(CONF_MAX_ATTEMPTS)
        if own_device:
            threshold *= 5  # be lenient with HA apps holding stale tokens
        since = _now() - window
        # failures before a manual unban / expired ban don't count again
        since = max(since, (self.ips.get(ip) or {}).get("counter_reset", 0))
        recent = sum(1 for e in reversed(self.events) if e["ts"] >= since and e["ip"] == ip)
        if recent >= threshold:
            self.ban(ip, reason=f"{recent} failed attempts in {self.opt(CONF_FIND_TIME)} min", report=True)
            return "banned"
        return None

    def _ban_manager(self):
        try:
            from homeassistant.components.http.ban import KEY_BAN_MANAGER  # noqa: PLC0415
        except ImportError:
            return None
        app = getattr(getattr(self.hass, "http", None), "app", None)
        if app is None:
            return None
        return app.get(KEY_BAN_MANAGER)

    def _apply_ban(self, ip: str) -> bool:
        from homeassistant.components.http.ban import IpBan  # noqa: PLC0415

        mgr = self._ban_manager()
        addr = _addr(ip)
        if mgr is None or addr is None:
            self.ban_backend_available = False
            return False
        self.ban_backend_available = True
        self.prefilter.install(mgr)
        if addr not in mgr.ip_bans_lookup.keys():  # noqa: SIM118 - real bans only, not blocklists
            mgr.ip_bans_lookup[addr] = IpBan(addr)
        return True

    def _lift_ban(self, ip: str) -> None:
        mgr = self._ban_manager()
        addr = _addr(ip)
        if mgr is not None and addr is not None:
            mgr.ip_bans_lookup.pop(addr, None)

    @callback
    def reapply_bans(self) -> None:
        now = _now()
        for ip, ban in list(self.bans.items()):
            if ban.get("expires") and ban["expires"] <= now:
                continue
            self._apply_ban(ip)
        if self._ban_manager() is None:
            self.ban_backend_available = False
            persistent_notification.async_create(
                self.hass,
                "Login Analyser is recording attacks, but **cannot block IPs yet** because "
                "Home Assistant's IP-ban layer is off.\n\n"
                "[Open Login Analyser](/login-analyser) and press **Enable blocking**. It sets "
                "`ip_ban_enabled: true` and `login_attempts_threshold: -1` in the HTTP server settings "
                "(Settings → System → Network) and restarts Home Assistant. After the restart, confirm "
                "the new settings within 5 minutes.\n\n"
                "(`-1` hands the ban decisions to Login Analyser, which supports time-limited bans, "
                "whitelists and escalation.)",
                "Login Analyser: blocking disabled",
                f"{NOTIFICATION_ID}_setup",
            )
        else:
            self.ban_backend_available = True
            self.prefilter.install(self._ban_manager())
            persistent_notification.async_dismiss(self.hass, f"{NOTIFICATION_ID}_setup")

    def ban(
        self,
        ip: str,
        *,
        reason: str,
        minutes: int | None = None,
        permanent: bool = False,
        report: bool = False,
    ) -> dict[str, Any]:
        rec = self.ips.get(ip)
        prior = rec.get("ban_count", 0) if rec else 0
        if minutes is None and not permanent:
            minutes = self.opt(CONF_BAN_TIME)
            if self.opt(CONF_ESCALATE) and prior:
                minutes = minutes * (2**prior)
            perm_after = self.opt(CONF_PERMANENT_AFTER)
            if perm_after and prior + 1 >= perm_after:
                permanent = True
        if minutes is not None and minutes <= 0:
            permanent = True
        now = _now()
        ban = {
            "banned_at": now,
            "expires": None if permanent else now + minutes * 60,
            "reason": reason,
            "ban_number": prior + 1,
            "source": "analyser",
        }
        self.bans[ip] = ban
        if rec is not None:
            rec["ban_count"] = prior + 1
        applied = self._apply_ban(ip)
        ban["enforced"] = applied
        _LOGGER.warning(
            "Login Analyser banned %s (%s) %s",
            ip,
            reason,
            "permanently" if permanent else f"for {minutes} min",
        )
        self.hass.bus.async_fire(
            EVENT_BAN,
            {"ip": ip, "reason": reason, "permanent": permanent, "minutes": minutes, "enforced": applied},
        )
        if report:
            self._schedule_report(ip, reason)
        self._changed()
        return ban

    # ----------------------------------------------------------- AbuseIPDB
    def _schedule_report(self, ip: str, reason: str) -> None:
        key = (self.opt(CONF_ABUSEIPDB_KEY) or "").strip()
        if not (self.opt(CONF_ABUSEIPDB_REPORT) and key and is_public(ip)):
            return
        if self.whitelist_reason(ip) is not None:
            return
        if (why := self.reporter.should_report(ip)) is not None:
            _LOGGER.debug("Not reporting %s to AbuseIPDB: %s", ip, why)
            return
        events = self.ip_events(ip)[-20:]
        if not events:
            return

        async def _send() -> None:
            await self.reporter.async_report(key, ip, events, reason)
            self._changed()

        self.hass.async_create_background_task(_send(), f"login_analyser_report_{ip}")

    # -------------------------------------------------------- weekly summary
    async def _async_weekly(self, now_dt=None) -> None:
        if now_dt is not None and now_dt.weekday() != 0:
            return
        if not self.opt(CONF_WEEKLY_SUMMARY):
            return
        await self.async_send_summary()

    async def async_send_summary(self) -> dict[str, Any]:
        data = build_summary(self)
        message = format_summary(data) + "\n\n[Open Login Analyser](/login-analyser)"
        persistent_notification.async_create(
            self.hass, message, "Login Analyser: weekly summary", f"{NOTIFICATION_ID}_weekly"
        )
        service = (self.opt(CONF_NOTIFY_SERVICE) or "").strip()
        if service:
            domain, _, name = service.partition(".")
            if not name:
                domain, name = "notify", domain
            try:
                await self.hass.services.async_call(
                    domain,
                    name,
                    {
                        "title": "🛡️ Login Analyser: weekly summary",
                        "message": format_summary(data).replace("**", ""),
                    },
                    blocking=False,
                )
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Login Analyser could not send the weekly summary to %s", service)
        return data

    async def async_unban(self, ip: str) -> bool:
        existed = self.bans.pop(ip, None) is not None
        self._lift_ban(ip)
        if ip in self.ips:
            self.ips[ip]["counter_reset"] = _now()
        removed_file = await self.hass.async_add_executor_job(self._remove_from_ip_bans_file, ip)
        if existed or removed_file:
            self.hass.bus.async_fire(EVENT_UNBAN, {"ip": ip})
            self._changed()
        return existed or removed_file

    def _remove_from_ip_bans_file(self, ip: str) -> bool:
        """Remove an IP from HA's own ip_bans.yaml (permanent built-in bans)."""
        from homeassistant.util import yaml as yaml_util  # noqa: PLC0415

        path = self.hass.config.path("ip_bans.yaml")
        try:
            data = yaml_util.load_yaml(path) or {}
        except FileNotFoundError:
            return False
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Could not read %s", path)
            return False
        if ip not in data:
            return False
        data.pop(ip)
        with open(path, "w", encoding="utf8") as out:
            out.write(yaml_util.dump(data) if data else "")
        return True

    async def _async_import_ha_file_bans(self) -> None:
        """Show bans HA itself made (ip_bans.yaml) in the panel."""
        mgr = self._ban_manager()
        if mgr is None:
            return
        for addr, ipban in list(mgr.ip_bans_lookup.items()):
            ip = str(addr)
            if ip not in self.bans:
                self.bans[ip] = {
                    "banned_at": ipban.banned_at.timestamp(),
                    "expires": None,
                    "reason": "Home Assistant built-in ban (ip_bans.yaml)",
                    "ban_number": 1,
                    "source": "ha_file",
                    "enforced": True,
                }

    async def _async_tick(self, _now_dt=None) -> None:
        now = _now()
        expired = [ip for ip, b in self.bans.items() if b.get("expires") and b["expires"] <= now]
        for ip in expired:
            _LOGGER.info("Login Analyser ban expired for %s", ip)
            self.bans.pop(ip, None)
            self._lift_ban(ip)
            if ip in self.ips:
                self.ips[ip]["counter_reset"] = now
            self.hass.bus.async_fire(EVENT_UNBAN, {"ip": ip, "expired": True})
        # make sure bans survive HA reloading ip_bans.yaml at http startup
        for ip, ban in self.bans.items():
            if not ban.get("expires") or ban["expires"] > now:
                ban["enforced"] = self._apply_ban(ip)
        self.prefilter.install(self._ban_manager())
        self.prefilter.tick()
        self.netdb.tick()
        self.paranoia.tick()
        if expired or self.prefilter.dirty:
            self.prefilter.dirty = False
            self._changed()
        if int(now) % 3600 < 60:
            self._purge()

    def _purge(self) -> None:
        cutoff = _now() - self.opt(CONF_RETENTION_DAYS) * 86400
        self.events = [e for e in self.events if e["ts"] >= cutoff]
        stale = [
            ip
            for ip, rec in self.ips.items()
            if rec.get("last_seen", 0) < cutoff and ip not in self.bans
        ]
        for ip in stale:
            self.ips.pop(ip, None)
        self.prefilter.purge(self.opt(CONF_RETENTION_DAYS))

    # ----------------------------------------------------------- notifications
    async def _async_notify(self, ip: str, event: dict[str, Any]) -> None:
        rec = self.ips.get(ip, {})
        enr = rec.get("enrichment") or {}
        geo = enr.get("geo") or {}
        where = ", ".join(x for x in (geo.get("city"), geo.get("country")) if x) or "unknown location"
        who = geo.get("isp") or geo.get("org") or enr.get("rdns") or "unknown network"
        flags = []
        if geo.get("hosting"):
            flags.append("datacenter/VPS")
        if geo.get("proxy"):
            flags.append("proxy/VPN/Tor")
        if (enr.get("abuse") or {}).get("score") is not None:
            flags.append(f"AbuseIPDB {enr['abuse']['score']}%")
        if (enr.get("shodan") or {}).get("tags"):
            flags.append("shodan: " + ", ".join(enr["shodan"]["tags"]))
        cls = event["classification"]
        action = event.get("action") or "logged"
        ban = self.bans.get(ip)

        lines = [
            f"**{cls['label']}** from `{ip}` ({enr.get('rdns') or 'no rDNS'})",
            f"📍 {where} — {who}" + (f" — AS: {geo.get('as')}" if geo.get("as") else ""),
            f"➡️ `{event['method']} {event['path'][:120]}`",
        ]
        if event.get("username"):
            lines.append(f"👤 username tried: `{event['username']}`")
        if flags:
            lines.append("⚠️ " + " · ".join(flags))
        lines.append(f"🔁 {rec.get('count', 1)} attempt(s) total from this IP · action: **{action}**")
        if ban:
            exp = "permanent" if not ban.get("expires") else time.strftime(
                "%Y-%m-%d %H:%M", time.localtime(ban["expires"])
            )
            lines.append(f"⛔ banned until {exp}" + ("" if ban.get("enforced") else " (NOT enforced - see setup)"))
        lines.append("\n[Open Login Analyser](/login-analyser)")
        message = "\n\n".join(lines)

        if self.opt(CONF_REPLACE_NOTIFICATION):
            persistent_notification.async_dismiss(self.hass, BUILTIN_LOGIN_NOTIFICATION)
            persistent_notification.async_create(
                self.hass, message, "Failed login / attack detected", NOTIFICATION_ID
            )

        service = (self.opt(CONF_NOTIFY_SERVICE) or "").strip()
        if not service:
            return
        if _now() - self._last_notify.get(ip, 0) < NOTIFY_COOLDOWN and action != "banned":
            return
        self._last_notify[ip] = _now()
        domain, _, name = service.partition(".")
        if not name:
            domain, name = "notify", domain
        try:
            await self.hass.services.async_call(
                domain,
                name,
                {
                    "title": f"⚠️ {cls['label']} from {ip}",
                    "message": message.replace("**", "").replace("`", "").replace(
                        "\n\n[Open Login Analyser](/login-analyser)", ""
                    ),
                    "data": _alert_data(domain, name, f"la_{ip}"),
                },
                blocking=False,
            )
        except Exception:  # noqa: BLE001
            _LOGGER.exception("Login Analyser could not call %s", service)

    # -------------------------------------------------------------- snapshot
    def summary(self) -> dict[str, Any]:
        now = _now()
        day = [e for e in self.events if e["ts"] >= now - 86400]
        week = [e for e in self.events if e["ts"] >= now - 7 * 86400]
        countries: Counter[str] = Counter()
        for ip, rec in self.ips.items():
            geo = (rec.get("enrichment") or {}).get("geo") or {}
            if geo.get("countryCode"):
                countries[geo["countryCode"]] += rec["count"]
        usernames: Counter[str] = Counter()
        passwords: Counter[str] = Counter()
        categories: Counter[str] = Counter()
        for rec in self.ips.values():
            usernames.update(rec.get("usernames", {}))
            passwords.update(rec.get("passwords", {}))
            categories.update(rec.get("categories", {}))
        active_bans = {ip: b for ip, b in self.bans.items() if not b.get("expires") or b["expires"] > now}
        last = self.events[-1] if self.events else None
        return {
            "total_events": len(self.events),
            "events_24h": len(day),
            "events_7d": len(week),
            "unique_ips": len(self.ips),
            "unique_ips_24h": len({e["ip"] for e in day}),
            "active_bans": len(active_bans),
            "ban_backend_available": self.ban_backend_available,
            "top_countries": countries.most_common(15),
            "top_usernames": usernames.most_common(25),
            "top_passwords": passwords.most_common(25),
            "top_categories": categories.most_common(15),
            "last_event": last,
            "preblocked": self.prefilter.summary(),
        }

    def snapshot(self, event_limit: int = 1000) -> dict[str, Any]:
        options = {k: self.opt(k) for k in DEFAULTS}
        options[CONF_ABUSEIPDB_KEY] = bool(options[CONF_ABUSEIPDB_KEY])
        options[CONF_PARANOIA_SECRET] = bool(options[CONF_PARANOIA_SECRET])
        return {
            "summary": self.summary(),
            "paranoia": self.paranoia.status(),
            "ips": self.ips,
            "bans": self.bans,
            "successes": self.successes,
            "events": self.events[-event_limit:],
            "options": options,
            "preblock_hits": self.prefilter.hits,
            "nets": self._nets(),
            "netdb": self.netdb.status(),
            "netblocks": {
                k: {kk: vv for kk, vv in nb.items() if kk != "cidrs"} | {"ranges": len(nb.get("cidrs") or [])}
                for k, nb in self.prefilter.netblocks.items()
            },
            "networks_seen": self.networks_seen,
            "prefilter": self.prefilter.status(),
            "abuse_reports": self.reporter.log[-100:],
            "abuse_reporting": bool(self.opt(CONF_ABUSEIPDB_REPORT) and (self.opt(CONF_ABUSEIPDB_KEY) or "").strip()),
            "now": _now(),
        }

    def _nets(self) -> dict[str, dict[str, Any]]:
        """Network (ASN) of every IP the panel shows, looked up locally."""
        if not self.netdb.loaded:
            return {}
        out: dict[str, dict[str, Any]] = {}
        for ip in (*self.ips, *self.prefilter.hits, *self.successes):
            if ip not in out and (net := self.netdb.lookup(ip)) is not None:
                out[ip] = net
        return out

    def ip_events(self, ip: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["ip"] == ip][-MAX_EVENTS_PER_IP:]

    async def async_clear(self) -> None:
        self.events.clear()
        self.ips = {ip: rec for ip, rec in self.ips.items() if ip in self.bans}
        self._changed()

    @staticmethod
    def is_public(ip: str) -> bool:
        return is_public(ip)


def _client_label(name: str | None, client_id: str | None) -> str:
    if name:
        return f"token: {name}"
    cid = (client_id or "").lower()
    if "home-assistant.io/android" in cid:
        return "Android app"
    if "home-assistant.io/ios" in cid:
        return "iOS app"
    return f"browser ({urlparse(client_id or '').netloc or client_id or '?'})"


def _bump(counter: dict[str, int], key: str, cap: int = 50) -> None:
    if key in counter:
        counter[key] += 1
    elif len(counter) < cap:
        counter[key] = 1
    else:
        counter["(other)"] = counter.get("(other)", 0) + 1
