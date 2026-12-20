"""Link to a Paranoia console (the Mac/Windows endpoint defender's central console).

When you enrol Home Assistant in a Paranoia console (Configure → Paranoia
console: console URL, site ID and secret), Login Analyser:

* sends a signed heartbeat every 5 minutes with its health and counts,
* sends every failed login, ban, unban, new sign-in network, policy change
  and its own warnings and errors (with tracebacks) as structured events,
* follows the console's protection level (1 Safe to 5 Paranoid). The level is
  a floor: Login Analyser uses whichever is stricter, your own setting or the
  level, so only the console (where every change needs an authenticator
  code) can loosen anything,
* loads the console's fleet blocklist: every IP any enrolled Mac, Windows PC,
  WordPress site or Home Assistant banned. Those IPs are refused on their
  first request here, before they can try a password.

Every request and response is signed with HMAC-SHA256 over
``timestamp \\n METHOD \\n path \\n body`` with the shared secret, and replies
older than 5 minutes or with a bad signature are thrown away. Passwords that
attackers tried are never sent.

The contract is the same one the Paranoia WordPress plugin uses, under
``/api/v1/ha/`` instead of ``/api/v1/wp/``.
"""

from __future__ import annotations

from collections import deque
from datetime import UTC, datetime
import hashlib
import hmac
from ipaddress import IPv4Address, IPv6Address, ip_address
import json
import logging
import re
import time
import traceback
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import aiohttp

from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import CoreState, Event, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.storage import Store

from .const import (
    CONF_BAN_ENABLED,
    CONF_BAN_TIME,
    CONF_BLOCKLISTS,
    CONF_ESCALATE,
    CONF_FIND_TIME,
    CONF_INSTANT_BAN_PROBES,
    CONF_MAX_ATTEMPTS,
    CONF_NEW_NETWORK_ALERT,
    CONF_PARANOIA_SECRET,
    CONF_PARANOIA_SITE_ID,
    CONF_PARANOIA_URL,
    CONF_PERMANENT_AFTER,
    EVENT_ATTEMPT,
    EVENT_BAN,
    EVENT_UNBAN,
    VERSION,
)

if TYPE_CHECKING:
    from .analyser import LoginAnalyser
    from .prefilter import RangeSet

_LOGGER = logging.getLogger(__name__)

STORE_KEY = "login_analyser.paranoia"
PACKAGE_LOGGER = __name__.rsplit(".", 1)[0]

SIGNATURE_WINDOW = 300
HEARTBEAT_EVERY = 300
FLUSH_EVERY = 60
POLICY_EVERY = 3600  # re-read policy hourly even if the heartbeat says nothing changed
INTEL_EVERY = 3600
MAX_QUEUE = 2000
BATCH = 500
MAX_BODY = 1_000_000
MAX_BACKOFF = 1800
TIMEOUT = aiohttp.ClientTimeout(total=20)
MAX_INTEL_ENTRIES = 200_000

SECRET_RE = re.compile(r"^[0-9a-fA-F]{64}$")

LEVEL_NAMES = {1: "Safe", 2: "Careful", 3: "Strict", 4: "Hardened", 5: "Paranoid"}

# Floors per level. Higher levels include everything below them.
# max_attempts / permanent_after: lower is stricter (0 permanent_after = never).
# find_time / ban_time: higher is stricter (0 ban_time = permanent).
LEVEL_FLOORS: dict[int, dict[str, Any]] = {
    1: {},
    2: {
        CONF_BAN_ENABLED: True,
        CONF_INSTANT_BAN_PROBES: True,
        CONF_ESCALATE: True,
        CONF_MAX_ATTEMPTS: 3,
        CONF_FIND_TIME: 60,
        CONF_BAN_TIME: 1440,
        CONF_PERMANENT_AFTER: 3,
        CONF_BLOCKLISTS: ["firehol_level1"],
    },
    3: {
        CONF_BAN_ENABLED: True,
        CONF_INSTANT_BAN_PROBES: True,
        CONF_ESCALATE: True,
        CONF_NEW_NETWORK_ALERT: True,
        CONF_MAX_ATTEMPTS: 3,
        CONF_FIND_TIME: 120,
        CONF_BAN_TIME: 10080,
        CONF_PERMANENT_AFTER: 2,
        CONF_BLOCKLISTS: ["firehol_level1", "spamhaus_drop", "blocklist_de"],
    },
    4: {
        CONF_BAN_ENABLED: True,
        CONF_INSTANT_BAN_PROBES: True,
        CONF_ESCALATE: True,
        CONF_NEW_NETWORK_ALERT: True,
        CONF_MAX_ATTEMPTS: 2,
        CONF_FIND_TIME: 360,
        CONF_BAN_TIME: 43200,
        CONF_PERMANENT_AFTER: 2,
        CONF_BLOCKLISTS: ["firehol_level1", "spamhaus_drop", "blocklist_de", "cins_army"],
    },
    5: {
        CONF_BAN_ENABLED: True,
        CONF_INSTANT_BAN_PROBES: True,
        CONF_ESCALATE: True,
        CONF_NEW_NETWORK_ALERT: True,
        CONF_MAX_ATTEMPTS: 1,
        CONF_FIND_TIME: 1440,
        CONF_BAN_TIME: 129600,
        CONF_PERMANENT_AFTER: 1,
        CONF_BLOCKLISTS: ["firehol_level1", "spamhaus_drop", "blocklist_de", "cins_army", "tor_exits"],
    },
}

# Options the console may set through policy "overrides".
OVERRIDABLE = {
    CONF_BAN_ENABLED: bool,
    CONF_INSTANT_BAN_PROBES: bool,
    CONF_ESCALATE: bool,
    CONF_NEW_NETWORK_ALERT: bool,
    CONF_MAX_ATTEMPTS: int,
    CONF_FIND_TIME: int,
    CONF_BAN_TIME: int,
    CONF_PERMANENT_AFTER: int,
    CONF_BLOCKLISTS: list,
}


# ------------------------------------------------------------------ helpers
def sign(secret: str, ts: str, method: str, path: str, body: str) -> str:
    """Hex HMAC-SHA256 as agreed with the console (same as the WordPress plugin)."""
    msg = f"{ts}\n{method.upper()}\n{path}\n{body}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def verify(
    secret: str, site_id: str, headers: Any, method: str, path: str, body: str, now: float | None = None
) -> str | None:
    """Check a console reply. Returns None if good, else why it was rejected."""
    # The signature (keyed with this site's own secret) is what proves the reply
    # is genuine. The console may echo the site id or not; if it does, it must match.
    echoed = headers.get("X-Paranoia-Site")
    if echoed is not None and echoed != site_id:
        return "wrong site id"
    ts = headers.get("X-Paranoia-Timestamp") or ""
    try:
        age = abs((now if now is not None else time.time()) - int(ts))
    except ValueError:
        return "missing timestamp"
    if age > SIGNATURE_WINDOW:
        return "stale timestamp"
    want = sign(secret, ts, method, path, body)
    if not hmac.compare_digest(want, (headers.get("X-Paranoia-Signature") or "").lower()):
        return "bad signature"
    return None


def stricter(key: str, value: Any, floor: Any) -> Any:
    """The stricter of a local option value and a level floor."""
    if floor is None:
        return value
    if key == CONF_BLOCKLISTS:
        return list(dict.fromkeys([*(value or []), *floor]))
    if isinstance(floor, bool):
        return bool(value) or floor
    if key == CONF_MAX_ATTEMPTS:
        return min(int(value), floor)
    if key == CONF_PERMANENT_AFTER:
        return floor if int(value) == 0 else min(int(value), floor)
    if key == CONF_BAN_TIME:
        return 0 if int(value) == 0 else max(int(value), floor)  # 0 = permanent
    return max(int(value), floor)


def validate_console_url(url: str) -> str | None:
    """https, or http only for a console on the local network."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "invalid_console_url"
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "invalid_console_url"
    if parts.scheme == "http":
        host = parts.hostname
        try:
            if not ip_address(host).is_private:
                return "console_needs_https"
        except ValueError:
            if host != "localhost" and not host.endswith((".local", ".lan", ".home.arpa")):
                return "console_needs_https"
    return None


def _iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_query(path: str | None) -> str:
    return (path or "").split("?", 1)[0][:300]


class _LogForwarder(logging.Handler):
    """Sends Login Analyser's own warnings and errors to the console."""

    def __init__(self, link: ParanoiaLink) -> None:
        super().__init__(logging.WARNING)
        self.link = link

    def emit(self, record: logging.LogRecord) -> None:
        if record.name == __name__:  # never report our own connection trouble in a loop
            return
        # Warnings are mostly routine ("banned 1.2.3.4"): those arrive as ban events already.
        # Forward errors, and warnings that carry an exception.
        if record.levelno < logging.ERROR and not record.exc_info:
            return
        try:
            context: dict[str, Any] = {
                "logger": record.name,
                "where": f"{record.pathname.rsplit('/', 1)[-1]}:{record.lineno} {record.funcName}",
                "template": str(record.msg)[:300],
            }
            if record.exc_info and record.exc_info[1] is not None:
                context["exception"] = repr(record.exc_info[1])[:500]
                context["traceback"] = "".join(traceback.format_exception(*record.exc_info))[-4000:]
            severity = "error" if record.levelno >= logging.ERROR else "warning"
            code = "internal_error" if record.levelno >= logging.ERROR else "internal_warning"
            self.link.queue("integration", code, record.getMessage()[:1000], context, severity=severity)
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------- link
class ParanoiaLink:
    """Talks to the Paranoia console on behalf of one Login Analyser."""

    def __init__(self, analyser: LoginAnalyser) -> None:
        self.analyser = analyser
        self.hass = analyser.hass
        self._store: Store[dict[str, Any]] = Store(self.hass, 1, STORE_KEY)
        self._queue: deque[dict[str, Any]] = deque(maxlen=MAX_QUEUE)
        self.dropped = 0
        self.policy: dict[str, Any] | None = None
        self.intel_version = 0
        self.intel: list[dict[str, Any]] = []
        self._intel_set: RangeSet | None = None
        self.state: dict[str, Any] = {}
        self._unsubs: list[Any] = []
        self._handler: _LogForwarder | None = None
        self._busy = False
        self._next_try = 0.0
        self._backoff = 0
        self._last_heartbeat = 0.0
        self._last_flush = 0.0
        self._last_policy = 0.0
        self._last_intel = 0.0
        self._config = self._read_config()

    # ----------------------------------------------------------- settings
    def _read_config(self) -> tuple[str, str, str] | None:
        opts = self.analyser.entry.options
        url = (opts.get(CONF_PARANOIA_URL) or "").strip().rstrip("/")
        site = (opts.get(CONF_PARANOIA_SITE_ID) or "").strip()
        secret = (opts.get(CONF_PARANOIA_SECRET) or "").strip()
        if url and site and secret:
            return url, site, secret
        return None

    @property
    def enabled(self) -> bool:
        return self._config is not None

    @property
    def level(self) -> int | None:
        if not self.enabled or not self.policy:
            return None
        return self.policy.get("level")

    def effective(self, key: str, value: Any) -> Any:
        """Apply console overrides and the level floor to one option.

        Both only ever tighten: even a compromised console can't switch banning
        off or shorten bans below what you set in Home Assistant.
        """
        if not self.enabled or not self.policy:
            return value
        overrides = self.policy.get("overrides") or {}
        if key in overrides:
            value = stricter(key, value, overrides[key])
        floor = LEVEL_FLOORS.get(self.policy.get("level") or 1, {}).get(key)
        return stricter(key, value, floor)

    def managed_options(self) -> dict[str, Any]:
        """Options the console is currently changing (for the panel)."""
        out: dict[str, Any] = {}
        if not self.enabled or not self.policy:
            return out
        for key in OVERRIDABLE:
            local = self.analyser.entry.options.get(key)
            if local is None:
                continue
            eff = self.analyser.opt(key)
            if eff != local:
                out[key] = {"yours": local, "now": eff}
        return out

    # ---------------------------------------------------------- lifecycle
    async def async_load(self) -> None:
        saved = await self._store.async_load() or {}
        self.policy = saved.get("policy")
        self.intel_version = saved.get("intel_version", 0)
        self.intel = saved.get("intel", [])
        self.state = saved.get("state", {})
        for ev in saved.get("queue", []):
            self._queue.append(ev)
        self._rebuild_intel()
        bus = self.hass.bus
        self._unsubs += [
            bus.async_listen(EVENT_ATTEMPT, self._on_attempt),
            bus.async_listen(EVENT_BAN, self._on_ban),
            bus.async_listen(EVENT_UNBAN, self._on_unban),
        ]
        self._handler = _LogForwarder(self)
        logging.getLogger(PACKAGE_LOGGER).addHandler(self._handler)
        if self.enabled:
            self.queue("lifecycle", "started", "Login Analyser started and is reporting to Paranoia.",
                       {"version": VERSION, "ha_version": HA_VERSION})

    async def async_unload(self) -> None:
        for unsub in self._unsubs:
            unsub()
        self._unsubs.clear()
        if self._handler is not None:
            logging.getLogger(PACKAGE_LOGGER).removeHandler(self._handler)
            self._handler = None
        if self.enabled:
            stopping = self.hass.state in (CoreState.stopping, CoreState.final_write, CoreState.not_running)
            if stopping:
                self.queue("lifecycle", "ha_stopping", "Home Assistant is shutting down.", {})
            else:
                self.queue(
                    "tamper", "integration_unloaded",
                    "Login Analyser was disabled, removed or reloaded while Home Assistant kept running.",
                    {}, severity="critical",
                )
            await self._async_flush(force=True)
        await self._async_save()

    async def _async_save(self) -> None:
        await self._store.async_save(
            {
                "policy": self.policy,
                "intel_version": self.intel_version,
                "intel": self.intel,
                "state": self.state,
                "queue": list(self._queue),
            }
        )

    async def async_options_changed(self) -> None:
        old = self._config
        new = self._read_config()
        if old == new:
            return
        if old is not None:
            # Last word to the old console, signed with the old secret.
            self.queue(
                "tamper", "unenrolled" if new is None else "console_changed",
                "The Paranoia console settings were removed in Home Assistant." if new is None
                else "Login Analyser was pointed at a different Paranoia console.",
                {"new_url": new[0] if new else None}, severity="critical",
            )
            await self._async_flush(force=True)
        self._config = new
        self._queue.clear()
        self.policy = None
        self.intel, self.intel_version = [], 0
        self._rebuild_intel()
        self.state = {}
        self._next_try = self._backoff = 0
        self._last_heartbeat = self._last_policy = self._last_intel = 0.0
        await self._async_save()
        self.analyser.policy_changed()
        if new is not None:
            self.queue("lifecycle", "enrolled", "Login Analyser was enrolled in this console.",
                       {"version": VERSION, "ha_version": HA_VERSION})
            await self.async_sync(full=True)

    # ------------------------------------------------------------ events
    def queue(
        self, category: str, code: str, message: str, context: dict[str, Any], *, severity: str = "info"
    ) -> None:
        if not self.enabled:
            return
        if len(self._queue) == self._queue.maxlen:
            self.dropped += 1
        self._queue.append(
            {
                "ts": _iso(time.time()),
                "site_id": self._config[1],
                "severity": severity,
                "category": category,
                "code": code,
                "message": message,
                "context": context,
            }
        )
        if severity == "critical":
            self._next_try = 0
            self._last_flush = 0.0

    def _geo(self, ip: str) -> dict[str, Any]:
        rec = self.analyser.ips.get(ip) or {}
        enr = rec.get("enrichment") or {}
        geo = enr.get("geo") or {}
        out = {"country": geo.get("countryCode"), "asn": geo.get("as")}
        net = self.analyser.netdb.lookup(ip) if self.analyser.netdb else None
        if net:
            out["asn"] = out["asn"] or f"AS{net.get('asn')} {net.get('name')}"
        return {k: v for k, v in out.items() if v}

    @callback
    def _on_attempt(self, event: Event) -> None:
        d = event.data
        ip = d.get("ip") or ""
        category = d.get("category")
        known_user = bool(d.get("known_user"))
        context = {
            "ip": ip,
            "attack": d.get("label"),
            "attack_category": category,
            "score": d.get("severity"),
            "source": d.get("source"),
            "method": d.get("method"),
            "path": _strip_query(d.get("path")),
            "user_agent": (d.get("user_agent") or "")[:300],
            "real_username": known_user,
            "attempts_total": d.get("attempts_total"),
            "action": d.get("action"),
            **self._geo(ip),
        }
        if d.get("username") and not known_user:
            context["username"] = str(d["username"])[:100]
        score = int(d.get("severity") or 1)
        if category == "mfa_failed" and score >= 5:
            code, sev = "mfa_wrong_code_new_ip", "critical"
            msg = f"Wrong two-step code from {ip}, which has never signed in: someone has a correct password."
        elif known_user:
            code, sev = "real_username_tried", "critical"
            msg = f"{ip} tried one of your real Home Assistant usernames."
        else:
            code = "failed_login"
            sev = "warning" if score >= 4 else "info"
            msg = f"{d.get('label') or 'Failed login'} from {ip}"
        self.queue("login", code, msg, context, severity=sev)

    @callback
    def _on_ban(self, event: Event) -> None:
        d = event.data
        ip = d.get("ip") or ""
        ban = self.analyser.bans.get(ip) or {}
        self.queue(
            "ban",
            "ip_banned",
            f"Banned {ip}: {d.get('reason')}",
            {
                "ip": ip,
                "reason": d.get("reason"),
                "permanent": bool(d.get("permanent")),
                "expires": _iso(ban.get("expires")),
                "minutes": d.get("minutes"),
                "enforced": d.get("enforced"),
                "auto": not str(d.get("reason") or "").startswith("Manual"),
                "ban_number": ban.get("ban_number"),
                **self._geo(ip),
            },
            severity="warning",
        )

    @callback
    def _on_unban(self, event: Event) -> None:
        ip = event.data.get("ip") or ""
        expired = bool(event.data.get("expired"))
        self.queue(
            "ban",
            "ban_expired" if expired else "ip_unbanned",
            f"Ban on {ip} {'expired' if expired else 'lifted by hand'}.",
            {"ip": ip},
        )

    def note_new_network(self, ip: str, net: dict[str, Any], rec: dict[str, Any]) -> None:
        self.queue(
            "signin",
            "new_network_signin",
            f"Sign-in from a network never used before: {net.get('name')} ({ip}).",
            {
                "ip": ip,
                "network": net.get("name"),
                "asn": net.get("asn"),
                "registered_in": net.get("cc"),
                "users": rec.get("users") or [],
                "clients": rec.get("clients") or [],
            },
            severity="warning",
        )

    # ------------------------------------------------------------- intel
    def _rebuild_intel(self) -> None:
        from .prefilter import RangeSet, parse_networks  # noqa: PLC0415

        now = time.time()
        cidrs: list[str] = []
        for e in self.intel:
            exp = e.get("expires_ts")
            if exp is not None and exp <= now:
                continue
            cidrs.append(e["cidr"])
        nets = parse_networks("\n".join(cidrs))
        self._intel_set = RangeSet(nets) if nets else None
        self.analyser.prefilter.clear_cache()

    def fleet_size(self) -> int:
        return self._intel_set.entries if self._intel_set else 0

    def fleet_contains(self, addr: IPv4Address | IPv6Address) -> bool:
        return self.enabled and self._intel_set is not None and addr in self._intel_set

    def fleet_entry(self, ip: str) -> dict[str, Any] | None:
        """Why the fleet list has this IP (for the IP detail view)."""
        try:
            addr = ip_address(ip)
        except ValueError:
            return None
        if not self.fleet_contains(addr):
            return None
        from ipaddress import ip_network  # noqa: PLC0415

        for e in self.intel:
            try:
                if addr in ip_network(e["cidr"], strict=False):
                    return e
            except ValueError:
                continue
        return None

    def _parse_intel(self, entries: list[Any]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for e in entries[:MAX_INTEL_ENTRIES]:
            if not isinstance(e, dict) or not isinstance(e.get("cidr"), str):
                continue
            exp = e.get("expires")
            exp_ts: float | None = None
            if isinstance(exp, (int, float)):
                exp_ts = float(exp)
            elif isinstance(exp, str) and exp:
                try:
                    exp_ts = datetime.fromisoformat(exp.replace("Z", "+00:00")).timestamp()
                except ValueError:
                    exp_ts = None
            out.append(
                {
                    "cidr": e["cidr"][:64],
                    "reason": str(e.get("reason") or "")[:200],
                    "source": str(e.get("source") or "")[:32],
                    "first_seen": e.get("first_seen"),
                    "expires_ts": exp_ts,
                }
            )
        return out

    # ------------------------------------------------------------- HTTP
    async def _request(self, method: str, api_path: str, *, query: dict[str, Any] | None = None,
                       payload: Any = None) -> Any:
        """Signed request. Returns the parsed JSON reply, or raises."""
        assert self._config is not None
        base, site, secret = self._config
        parts = urlsplit(base)
        path = f"{parts.path.rstrip('/')}{api_path}"
        if query:
            path += "?" + urlencode(query)
        body = "" if payload is None else json.dumps(payload, separators=(",", ":"), default=str)
        ts = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"LoginAnalyser/{VERSION} HomeAssistant/{HA_VERSION}",
            "X-Paranoia-Site": site,
            "X-Paranoia-Timestamp": ts,
            "X-Paranoia-Signature": sign(secret, ts, method, path, body),
        }
        url = f"{parts.scheme}://{parts.netloc}{path}"
        session = async_get_clientsession(self.hass)
        async with session.request(method, url, data=body.encode() if body else None,
                                   headers=headers, timeout=TIMEOUT) as resp:
            text = await resp.text()
            if resp.status >= 400:
                raise ConsoleError(f"HTTP {resp.status}: {text[:200]}", kind="http")
            why = verify(secret, site, resp.headers, method, path, text)
            if why is not None:
                raise ConsoleError(f"reply rejected: {why}", kind="signature")
            try:
                return json.loads(text) if text else {}
            except ValueError as err:
                raise ConsoleError("reply is not JSON", kind="http") from err

    def _ok(self) -> None:
        self._backoff = 0
        self._next_try = 0
        self.state["last_ok"] = time.time()
        self.state.pop("error", None)
        self.state.pop("error_kind", None)

    def _fail(self, err: Exception) -> None:
        kind = err.kind if isinstance(err, ConsoleError) else "network"
        msg = str(err) or err.__class__.__name__
        first = "error" not in self.state
        self.state["error"] = msg[:300]
        self.state["error_kind"] = kind
        self.state["error_at"] = time.time()
        self._backoff = min(MAX_BACKOFF, max(30, self._backoff * 2))
        self._next_try = time.monotonic() + self._backoff
        log = _LOGGER.warning if first or kind == "signature" else _LOGGER.debug
        log("Paranoia console: %s (retrying in %s s)", msg, self._backoff)

    # ------------------------------------------------------------- sync
    def tick(self) -> None:
        """Called every minute by the analyser."""
        if not self.enabled or self._busy or time.monotonic() < self._next_try:
            return
        self.hass.async_create_background_task(self.async_sync(), "login_analyser paranoia sync")

    async def async_sync(self, full: bool = False) -> dict[str, Any]:
        """Heartbeat, events, policy and intel as needed. Returns status()."""
        if not self.enabled or self._busy:
            return self.status()
        self._busy = True
        try:
            now = time.time()
            if full or now - self._last_heartbeat >= HEARTBEAT_EVERY:
                reply = await self._request("POST", "/api/v1/ha/heartbeat", payload=self._heartbeat())
                self._last_heartbeat = now
                pv = int(reply.get("policy_version") or 0)
                iv = int(reply.get("intel_version") or 0)
                have = int((self.policy or {}).get("version") or 0)
                if full or pv != have or now - self._last_policy >= POLICY_EVERY:
                    await self._async_fetch_policy()
                if full or iv != self.intel_version or now - self._last_intel >= INTEL_EVERY:
                    await self._async_fetch_intel()
            if full or self._queue and (now - self._last_flush >= FLUSH_EVERY or self._has_critical()):
                await self._async_flush()
            self._ok()
        except (aiohttp.ClientError, TimeoutError, ConsoleError, ValueError) as err:
            self._fail(err)
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("Paranoia console sync failed unexpectedly")
            self._fail(err)
        finally:
            self._busy = False
        await self._async_save()
        return self.status()

    def _has_critical(self) -> bool:
        return any(e["severity"] == "critical" for e in self._queue)

    def _heartbeat(self) -> dict[str, Any]:
        a = self.analyser
        s = a.summary()
        pre = s.get("preblocked") or {}
        return {
            "site_id": self._config[1],
            "ts": _iso(time.time()),
            "integration_version": VERSION,
            "ha_version": HA_VERSION,
            "level": self.level,
            "policy_version": (self.policy or {}).get("version"),
            "intel_version": self.intel_version,
            "status": {
                "blocking_active": a.ban_backend_available,
                "prefilter_active": bool(pre.get("active")),
                "active_bans": s.get("active_bans"),
                "failed_24h": s.get("events_24h"),
                "attackers_24h": s.get("unique_ips_24h"),
                "preblocked_24h": pre.get("requests_24h"),
                "fleet_list_entries": self.fleet_size(),
                "queued_events": len(self._queue),
                "dropped_events": self.dropped,
            },
        }

    async def _async_flush(self, force: bool = False) -> None:
        if not self.enabled or not self._queue:
            return
        try:
            while self._queue:
                batch: list[dict[str, Any]] = []
                size = 0
                for ev in list(self._queue)[:BATCH]:
                    n = len(json.dumps(ev, default=str))
                    if batch and size + n > MAX_BODY - 1000:
                        break
                    batch.append(ev)
                    size += n
                await self._request("POST", "/api/v1/ha/events",
                                    payload={"site_id": self._config[1], "events": batch})
                for _ in batch:
                    self._queue.popleft()
            self._last_flush = time.time()
        except Exception as err:  # noqa: BLE001 - a last-word flush must never break unloading
            if not force:
                raise
            _LOGGER.debug("Paranoia console: final flush failed: %s", err)

    async def _async_fetch_policy(self) -> None:
        site = self._config[1]
        reply = await self._request("GET", "/api/v1/ha/policy", query={"site_id": site})
        level = reply.get("level")
        if not isinstance(level, int) or not 1 <= level <= 5:
            self.queue("policy", "policy_rejected", "Console sent a policy without a valid level.",
                       {"level": level}, severity="error")
            raise ConsoleError("policy has no valid level", kind="policy")
        overrides: dict[str, Any] = {}
        for key, val in (reply.get("overrides") or {}).items():
            want = OVERRIDABLE.get(key)
            if want is None:
                continue
            if want is list and isinstance(val, list):
                overrides[key] = [str(v) for v in val]
            elif want is bool and isinstance(val, bool):
                overrides[key] = val
            elif want is int and isinstance(val, int) and not isinstance(val, bool) and val >= 0:
                overrides[key] = val
        old = self.policy or {}
        self.policy = {
            "level": level,
            "version": int(reply.get("version") or 0),
            "issued_at": reply.get("issued_at"),
            "overrides": overrides,
            "ring": reply.get("ring"),
            "fetched": time.time(),
        }
        self._last_policy = time.time()
        if (old.get("level"), old.get("version"), old.get("overrides")) != (level, self.policy["version"], overrides):
            self.analyser.policy_changed()
            self.queue(
                "policy", "policy_applied",
                f"Applied protection level {level} ({LEVEL_NAMES[level]}).",
                {"version": self.policy["version"], "level": level, "previous_level": old.get("level"),
                 "overrides": overrides, "managed": self.managed_options()},
            )

    async def _async_fetch_intel(self) -> None:
        site = self._config[1]
        reply = await self._request(
            "GET", "/api/v1/intel/blocklist", query={"site_id": site, "since": self.intel_version}
        )
        version = int(reply.get("version") or 0)
        self._last_intel = time.time()
        self.state["intel_fetched"] = self._last_intel
        if reply.get("unchanged"):
            self.intel_version = version
            return
        entries = reply.get("entries")
        if not isinstance(entries, list):
            raise ConsoleError("blocklist reply has no entries", kind="http")
        self.intel = self._parse_intel(entries)
        self.intel_version = version
        self._rebuild_intel()

    # ------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False}
        level = self.level
        return {
            "enabled": True,
            "console": self._config[0],
            "site_id": self._config[1],
            "level": level,
            "level_name": LEVEL_NAMES.get(level) if level else None,
            "policy": self.policy,
            "managed": self.managed_options(),
            "fleet_entries": self.fleet_size(),
            "intel_version": self.intel_version,
            "queued_events": len(self._queue),
            "dropped_events": self.dropped,
            "last_ok": self.state.get("last_ok"),
            "error": self.state.get("error"),
            "error_kind": self.state.get("error_kind"),
            "error_at": self.state.get("error_at"),
        }


class ConsoleError(Exception):
    """The console answered, but not in a way we can trust or use."""

    def __init__(self, msg: str, *, kind: str) -> None:
        super().__init__(msg)
        self.kind = kind
