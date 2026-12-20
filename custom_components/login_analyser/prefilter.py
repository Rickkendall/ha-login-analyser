"""Pre-emptive blocking: public blocklists and country rules.

Home Assistant's ban middleware does, for every request::

    if ip_bans_lookup := ban_manager.ip_bans_lookup:
        if ip_address(request.remote) in ip_bans_lookup:
            raise HTTPForbidden

We swap ``ip_bans_lookup`` for a dict subclass whose ``__contains__`` also
answers "yes" for IPs on an enabled blocklist or outside the allowed
countries. Real bans stay ordinary dict entries, so everything else that
reads or writes the dict keeps working.

The check runs on every request, inside the event loop, so it must be cheap:
ranges are kept as sorted integer intervals (binary search), and decisions
are cached per IP for a few minutes.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from bisect import bisect_right
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import TYPE_CHECKING, Any

from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.http import current_request
from homeassistant.helpers.storage import Store

from .classify import classify
from .const import (
    CONF_ABUSEIPDB_KEY,
    CONF_BLOCKLISTS,
    CONF_COUNTRIES,
    CONF_COUNTRY_MODE,
    CONF_LIST_REFRESH_HOURS,
    COUNTRY_MODE_ALLOW,
    COUNTRY_MODE_BLOCK,
)

if TYPE_CHECKING:
    from .analyser import LoginAnalyser

_LOGGER = logging.getLogger(__name__)

LISTS_STORE_KEY = "login_analyser.lists"
LISTS_DIR = "login_analyser_lists"
MAX_DOWNLOAD = 32 * 1024 * 1024
DECISION_TTL = 300
MAX_DECISION_CACHE = 20000
MAX_HITS = 5000
COUNTRY_MAX_AGE = 7 * 86400
ABUSEIPDB_MIN_AGE = 86400  # free plan: 5 blacklist downloads a day
AUTO_ENRICH_PER_HOUR = 30
EXEMPT_PATH_PREFIXES = ("/api/webhook/",)

FLEET_LABEL = "Paranoia fleet blocklist"

# key -> (label, urls, description)
SOURCES: dict[str, dict[str, Any]] = {
    "firehol_level1": {
        "label": "FireHOL level 1",
        "urls": ["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"],
        "info": "Hijacked and criminal networks, very few false positives. Includes Spamhaus DROP.",
    },
    "spamhaus_drop": {
        "label": "Spamhaus DROP",
        "urls": [
            "https://www.spamhaus.org/drop/drop_v4.json",
            "https://www.spamhaus.org/drop/drop_v6.json",
        ],
        "info": "Networks run by criminals (IPv4 and IPv6).",
    },
    "blocklist_de": {
        "label": "blocklist.de (all)",
        "urls": ["https://lists.blocklist.de/lists/all.txt"],
        "info": "IPs reported by fail2ban users in the last 48 hours.",
    },
    "cins_army": {
        "label": "CINS Army",
        "urls": ["https://cinsscore.com/list/ci-badguys.txt"],
        "info": "IPs with a poor reputation in the CINS sensor network.",
    },
    "tor_exits": {
        "label": "Tor exit nodes",
        "urls": ["https://check.torproject.org/torbulkexitlist"],
        "info": "Blocks access over Tor.",
    },
    "abuseipdb": {
        "label": "AbuseIPDB blacklist (needs API key)",
        "urls": [],
        "info": "The 10,000 most-reported IPs with confidence 90% or more.",
    },
}

COUNTRY_URLS = (
    "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone",
    "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone",
)

_CC_RE = re.compile(r"^[A-Z]{2}$")


def parse_countries(text: str | None) -> tuple[list[str], list[str]]:
    """Return (valid codes, invalid tokens) from 'CY, GB gr'."""
    good: list[str] = []
    bad: list[str] = []
    for tok in re.split(r"[\s,;]+", (text or "").upper()):
        if not tok:
            continue
        if tok == "UK":
            tok = "GB"
        (good if _CC_RE.match(tok) else bad).append(tok)
    return sorted(set(good)), bad


def _normalise(addr: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    if isinstance(addr, IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def parse_networks(text: str) -> list:
    """Parse plain IP/CIDR lists, netsets, zone files and Spamhaus JSON lines."""
    nets = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line[0] == "{":
            try:
                line = str(json.loads(line).get("cidr") or "")
            except ValueError:
                continue
        token = line.split()[0].split(";")[0].strip() if line else ""
        if not token:
            continue
        try:
            net = ip_network(token, strict=False)
        except ValueError:
            continue
        # never let a broken list block half the internet or local networks
        if net.version == 4 and net.prefixlen < 8:
            continue
        if net.version == 6 and net.prefixlen < 12:
            continue
        # skip LAN, CGNAT/Tailscale (100.64/10), loopback, bogons, multicast
        if not net.is_global or net.is_multicast or net.is_reserved:
            continue
        nets.append(net)
    return nets


def _merge(ranges: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    ranges.sort()
    starts: list[int] = []
    ends: list[int] = []
    for s, e in ranges:
        if ends and s <= ends[-1] + 1:
            if e > ends[-1]:
                ends[-1] = e
        else:
            starts.append(s)
            ends.append(e)
    return starts, ends


class RangeSet:
    """Sorted, merged integer ranges for fast membership tests."""

    __slots__ = ("_v4", "_v6", "entries")

    def __init__(self, nets: Iterable) -> None:
        r4: list[tuple[int, int]] = []
        r6: list[tuple[int, int]] = []
        count = 0
        for net in nets:
            count += 1
            pair = (int(net.network_address), int(net.broadcast_address))
            (r4 if net.version == 4 else r6).append(pair)
        self._v4 = _merge(r4)
        self._v6 = _merge(r6)
        self.entries = count

    def has_family(self, version: int) -> bool:
        return bool((self._v4 if version == 4 else self._v6)[0])

    def __contains__(self, addr: IPv4Address | IPv6Address) -> bool:
        starts, ends = self._v4 if addr.version == 4 else self._v6
        if not starts:
            return False
        n = int(addr)
        i = bisect_right(starts, n) - 1
        return i >= 0 and n <= ends[i]


def build_rangeset(text: str) -> RangeSet:
    return RangeSet(parse_networks(text))


class BanLookup(dict):
    """Drop-in for HA's ip_bans_lookup that also consults the prefilter."""

    prefilter: Prefilter | None = None

    def __bool__(self) -> bool:  # HA skips the check when the dict is "empty"
        return True

    def __contains__(self, key: object) -> bool:
        if dict.__contains__(self, key):
            return True
        pf = self.prefilter
        if pf is None or not isinstance(key, (IPv4Address, IPv6Address)):
            return False
        try:
            return pf.should_block(key)
        except Exception:  # noqa: BLE001 - never break HA's HTTP server
            _LOGGER.exception("Login Analyser prefilter check failed")
            return False


class Prefilter:
    """Blocklists + country rules, with hit statistics."""

    def __init__(self, analyser: LoginAnalyser) -> None:
        self.analyser = analyser
        self.hass = analyser.hass
        self._store: Store[dict[str, Any]] = Store(self.hass, 1, LISTS_STORE_KEY)
        self._dir = Path(self.hass.config.path(".storage", LISTS_DIR))
        self.sets: dict[str, RangeSet] = {}
        self.meta: dict[str, dict[str, Any]] = {}
        self.hits: dict[str, dict[str, Any]] = {}
        self.hourly: dict[str, int] = {}
        # networks you blocked by hand: key ("AS218785" or a CIDR) -> details
        self.netblocks: dict[str, dict[str, Any]] = {}
        self._netsets: dict[str, RangeSet] = {}
        self.dirty = False
        self._cache: dict[Any, tuple[str | None, float]] = {}
        self._refresh_task: asyncio.Task | None = None
        self._last_check = 0.0
        self._enrich_budget: list[float] = []

    # ----------------------------------------------------------- settings
    def opt(self, key: str) -> Any:
        return self.analyser.opt(key)

    def wanted(self) -> dict[str, int]:
        """Source keys needed by the current options -> max age (seconds)."""
        out: dict[str, int] = {}
        hours = max(1, int(self.opt(CONF_LIST_REFRESH_HOURS) or 12))
        for key in self.opt(CONF_BLOCKLISTS) or []:
            if key not in SOURCES:
                continue
            if key == "abuseipdb":
                if not (self.opt(CONF_ABUSEIPDB_KEY) or "").strip():
                    continue
                out[f"list:{key}"] = max(hours * 3600, ABUSEIPDB_MIN_AGE)
            else:
                out[f"list:{key}"] = hours * 3600
        if self.opt(CONF_COUNTRY_MODE) in (COUNTRY_MODE_ALLOW, COUNTRY_MODE_BLOCK):
            for cc in parse_countries(self.opt(CONF_COUNTRIES))[0]:
                out[f"cc:{cc}"] = COUNTRY_MAX_AGE
        return out

    def _fleet(self) -> Any:
        return getattr(self.analyser, "paranoia", None)

    def clear_cache(self) -> None:
        self._cache.clear()

    @property
    def active(self) -> bool:
        fleet = self._fleet()
        return (
            bool(self.opt(CONF_BLOCKLISTS))
            or bool(self.netblocks)
            or bool(fleet is not None and fleet.enabled and fleet.fleet_size())
            or self.opt(CONF_COUNTRY_MODE) in (COUNTRY_MODE_ALLOW, COUNTRY_MODE_BLOCK)
        )

    # ---------------------------------------------------------- lifecycle
    async def async_load(self, saved: dict[str, Any] | None) -> None:
        saved = saved or {}
        self.hits = saved.get("hits", {})
        self.hourly = saved.get("hourly", {})
        self.netblocks = saved.get("netblocks", {})
        self._rebuild_netsets()
        self._backfill_categories()
        self.meta = (await self._store.async_load() or {}).get("meta", {})
        for key in self.wanted():
            await self._async_load_file(key)
        self.schedule_refresh()

    def data(self) -> dict[str, Any]:
        return {"hits": self.hits, "hourly": self.hourly, "netblocks": self.netblocks}

    async def async_unload(self) -> None:
        if self._refresh_task and not self._refresh_task.done():
            self._refresh_task.cancel()

    def options_changed(self) -> None:
        wanted = self.wanted()
        for key in list(self.sets):
            if key not in wanted:
                self.sets.pop(key, None)
        self._cache.clear()
        self.schedule_refresh()

    def install(self, ban_manager: Any) -> None:
        """Make sure HA's ban manager uses our lookup (HA replaces it on load)."""
        if ban_manager is None:
            return
        current = ban_manager.ip_bans_lookup
        if isinstance(current, BanLookup) and current.prefilter is self:
            return
        new = BanLookup(current)
        new.prefilter = self
        ban_manager.ip_bans_lookup = new
        _LOGGER.debug("Login Analyser prefilter installed in HA's ban manager")

    @staticmethod
    def uninstall(ban_manager: Any) -> None:
        if ban_manager is None:
            return
        current = ban_manager.ip_bans_lookup
        if isinstance(current, BanLookup):
            ban_manager.ip_bans_lookup = dict(current)

    # ------------------------------------------------------------ decision
    def should_block(self, addr: IPv4Address | IPv6Address) -> bool:
        """Called by HA's ban middleware for every request."""
        if not self.active:
            return False
        req = current_request.get()
        # Only act inside a real request for this exact IP, never for other
        # code that happens to test membership.
        if req is None or req.remote is None or ip_address(req.remote) != addr:
            return False
        if req.path.startswith(EXEMPT_PATH_PREFIXES):
            return False
        reason = self.decide(addr)
        if reason is None:
            return False
        self._record(str(_normalise(addr)), reason, req)
        return True

    def decide(self, addr: IPv4Address | IPv6Address) -> str | None:
        now = time.monotonic()
        hit = self._cache.get(addr)
        if hit is not None and hit[1] > now:
            return hit[0]
        reason = self._decide(_normalise(addr))
        if len(self._cache) >= MAX_DECISION_CACHE:
            self._cache.clear()
        self._cache[addr] = (reason, now + DECISION_TTL)
        return reason

    def _decide(self, addr: IPv4Address | IPv6Address) -> str | None:
        if not addr.is_global:
            return None
        if self.analyser.whitelist_reason(str(addr)) is not None:
            return None
        for key, rs in self._netsets.items():
            if addr in rs:
                return f"Blocked network {self.netblocks[key].get('name') or key}"
        mode = self.opt(CONF_COUNTRY_MODE)
        if mode in (COUNTRY_MODE_ALLOW, COUNTRY_MODE_BLOCK):
            codes = parse_countries(self.opt(CONF_COUNTRIES))[0]
            sets = [(cc, self.sets.get(f"cc:{cc}")) for cc in codes]
            sets = [(cc, rs) for cc, rs in sets if rs is not None]
            if mode == COUNTRY_MODE_ALLOW:
                # fail open: only enforce once ranges for this IP family loaded
                if sets and any(rs.has_family(addr.version) for _, rs in sets):
                    if not any(addr in rs for _, rs in sets):
                        return "Country not on allow-list"
            else:
                for cc, rs in sets:
                    if addr in rs:
                        return f"Blocked country {cc}"
        for key in self.opt(CONF_BLOCKLISTS) or []:
            rs = self.sets.get(f"list:{key}")
            if rs is not None and addr in rs:
                return f"On {SOURCES[key]['label']}"
        fleet = self._fleet()
        if fleet is not None and fleet.fleet_contains(addr):
            return f"On {FLEET_LABEL}"
        return None

    # ------------------------------------------------------ network blocks
    def _rebuild_netsets(self) -> None:
        sets: dict[str, RangeSet] = {}
        for key, nb in self.netblocks.items():
            nets = parse_networks("\n".join(nb.get("cidrs") or []))
            if nets:
                sets[key] = RangeSet(nets)
        self._netsets = sets
        self._cache.clear()

    def block_network(self, key: str, name: str, cidrs: list[str], asn: int | None = None) -> dict[str, Any]:
        self.netblocks[key] = {
            "name": name,
            "asn": asn,
            "cidrs": cidrs,
            "added": time.time(),
        }
        self._rebuild_netsets()
        self.dirty = True
        return self.netblocks[key]

    def unblock_network(self, key: str) -> bool:
        existed = self.netblocks.pop(key, None) is not None
        self._rebuild_netsets()
        self.dirty = True
        return existed

    def update_asn_blocks(self, cidrs_for: Any) -> None:
        """After a network database update, refresh the ranges of blocked ASNs."""
        changed = False
        for nb in self.netblocks.values():
            if nb.get("asn"):
                cidrs = cidrs_for(nb["asn"])
                if cidrs and cidrs != nb.get("cidrs"):
                    nb["cidrs"] = cidrs
                    changed = True
        if changed:
            self._rebuild_netsets()
            self.dirty = True

    def lookup(self, ip: str) -> dict[str, Any]:
        """Which loaded lists/countries contain this IP (for the panel)."""
        try:
            addr = _normalise(ip_address(ip))
        except ValueError:
            return {}
        lists = [
            SOURCES[key.split(":", 1)[1]]["label"]
            for key, rs in self.sets.items()
            if key.startswith("list:") and addr in rs
        ]
        fleet = self._fleet()
        if fleet is not None and fleet.fleet_contains(addr):
            lists.append(FLEET_LABEL)
        countries = [key[3:] for key, rs in self.sets.items() if key.startswith("cc:") and addr in rs]
        return {
            "lists": lists,
            "countries": countries,
            "would_block": self._decide(addr) if self.active else None,
        }

    # ---------------------------------------------------------------- hits
    def _record(self, ip: str, reason: str, req: Any) -> None:
        now = time.time()
        rec = self.hits.get(ip)
        new = rec is None
        if new:
            if len(self.hits) >= MAX_HITS:
                for old in sorted(self.hits, key=lambda k: self.hits[k].get("last", 0))[: MAX_HITS // 10]:
                    self.hits.pop(old, None)
            rec = self.hits[ip] = {"count": 0, "first": now, "paths": {}, "user_agents": {}}
        rec["count"] += 1
        rec["last"] = now
        rec["reason"] = reason
        cls = classify(req.path_qs, req.headers.get("user-agent"), req.method)
        _bump(rec.setdefault("categories", {}), cls.label, 20)
        _bump(rec["paths"], f"{req.method} {req.path_qs}"[:200], 15)
        _bump(rec["user_agents"], (req.headers.get("user-agent") or "")[:200], 5)
        hour = str(int(now // 3600))
        self.hourly[hour] = self.hourly.get(hour, 0) + 1
        self.dirty = True
        if new:
            self._maybe_enrich(ip)

    def _backfill_categories(self) -> None:
        """Hits stored before 1.2 have no categories: work them out from the paths."""
        for rec in self.hits.values():
            if "categories" in rec:
                continue
            ua = next(iter(sorted((rec.get("user_agents") or {}).items(), key=lambda kv: -kv[1])), ("", 0))[0]
            cats: dict[str, int] = {}
            for key, n in (rec.get("paths") or {}).items():
                if key == "(other)":
                    label = "Other (not itemised)"
                else:
                    method, _, path = key.partition(" ")
                    label = classify(path, ua, method).label
                cats[label] = cats.get(label, 0) + n
            rec["categories"] = cats

    def _maybe_enrich(self, ip: str) -> None:
        if not self.analyser.opt("geoip_lookup"):
            return
        now = time.time()
        self._enrich_budget = [t for t in self._enrich_budget if now - t < 3600]
        if len(self._enrich_budget) >= AUTO_ENRICH_PER_HOUR:
            return
        self._enrich_budget.append(now)
        self.hass.async_create_background_task(
            self.async_enrich(ip, full=False), f"login_analyser_enrich_{ip}"
        )

    async def async_enrich(self, ip: str, full: bool = True) -> dict[str, Any] | None:
        from .enrich import enrich_ip  # noqa: PLC0415

        rec = self.hits.get(ip)
        if rec is None:
            return None
        try:
            info = await enrich_ip(
                self.hass,
                ip,
                use_geoip=bool(self.analyser.opt("geoip_lookup")),
                use_shodan=full and bool(self.analyser.opt("shodan_internetdb")),
                abuse_key=(self.analyser.opt(CONF_ABUSEIPDB_KEY) or "").strip() if full else "",
            )
        except Exception:  # noqa: BLE001
            _LOGGER.debug("Enrichment failed for pre-blocked %s", ip, exc_info=True)
            return None
        rec["enrichment"] = info
        self.dirty = True
        return info

    def purge(self, retention_days: int) -> None:
        cutoff = time.time() - retention_days * 86400
        for ip in [ip for ip, r in self.hits.items() if r.get("last", 0) < cutoff]:
            self.hits.pop(ip, None)
        min_hour = int(time.time() // 3600) - 8 * 24
        for hour in [h for h in self.hourly if int(h) < min_hour]:
            self.hourly.pop(hour, None)

    def summary(self) -> dict[str, Any]:
        now_hour = int(time.time() // 3600)
        last_24 = sum(n for h, n in self.hourly.items() if int(h) > now_hour - 24)
        day_ago = time.time() - 86400
        return {
            "active": self.active,
            "requests_24h": last_24,
            "ips_24h": sum(1 for r in self.hits.values() if r.get("last", 0) >= day_ago),
            "ips_total": len(self.hits),
        }

    def status(self) -> dict[str, Any]:
        wanted = self.wanted()
        mode = self.opt(CONF_COUNTRY_MODE)
        codes, bad = parse_countries(self.opt(CONF_COUNTRIES))
        sources = []
        for key in wanted:
            kind, name = key.split(":", 1)
            meta = self.meta.get(key, {})
            rs = self.sets.get(key)
            sources.append(
                {
                    "key": key,
                    "label": SOURCES[name]["label"] if kind == "list" else f"Country {name}",
                    "loaded": rs is not None,
                    "entries": rs.entries if rs else 0,
                    "fetched": meta.get("fetched"),
                    "error": meta.get("error"),
                    "error_at": meta.get("error_at"),
                }
            )
        fleet = self._fleet()
        if fleet is not None and fleet.enabled:
            sources.append(
                {
                    "key": "paranoia:fleet",
                    "label": FLEET_LABEL,
                    "loaded": "intel_fetched" in fleet.state,
                    "entries": fleet.fleet_size(),
                    "fetched": fleet.state.get("intel_fetched"),
                    "error": fleet.state.get("error"),
                    "error_at": fleet.state.get("error_at"),
                }
            )
        return {
            "active": self.active,
            "country_mode": mode,
            "countries": codes,
            "invalid_countries": bad,
            "sources": sources,
            "refreshing": bool(self._refresh_task and not self._refresh_task.done()),
            "hourly": self.hourly,
        }

    # ------------------------------------------------------------- refresh
    def schedule_refresh(self, force: bool = False) -> None:
        if self._refresh_task and not self._refresh_task.done():
            return
        self._last_check = time.time()
        self._refresh_task = self.hass.async_create_background_task(
            self.async_refresh(force), "login_analyser_refresh_lists"
        )

    async def async_refresh_now(self) -> None:
        """Force a refresh (or wait for the one already running)."""
        self.schedule_refresh(force=True)
        if self._refresh_task is not None:
            await asyncio.shield(self._refresh_task)

    def tick(self) -> None:
        if time.time() - self._last_check > 3600:
            self.schedule_refresh()

    async def async_refresh(self, force: bool = False) -> None:
        now = time.time()
        changed = False
        for key, max_age in self.wanted().items():
            meta = self.meta.get(key, {})
            fresh = now - meta.get("fetched", 0) < max_age
            if key == "list:abuseipdb" and now - meta.get("fetched", 0) < ABUSEIPDB_MIN_AGE:
                fresh = True  # never exceed the free plan, even on "refresh now"
            elif force:
                fresh = False
            # failed recently? wait an hour before trying again
            if not force and meta.get("error_at") and now - meta["error_at"] < 3600:
                fresh = True
            if fresh and key in self.sets:
                continue
            if fresh and await self._async_load_file(key):
                continue
            await self._async_fetch(key)
            changed = True
        if changed:
            self._cache.clear()
            await self._store.async_save({"meta": self.meta})
            self.analyser.changed()

    def _file(self, key: str) -> Path:
        return self._dir / (key.replace(":", "_") + ".txt")

    async def _async_load_file(self, key: str) -> bool:
        path = self._file(key)

        def _read() -> RangeSet | None:
            if not path.exists():
                return None
            return build_rangeset(path.read_text(encoding="utf-8", errors="replace"))

        try:
            rs = await self.hass.async_add_executor_job(_read)
        except OSError as err:
            _LOGGER.warning("Could not read %s: %s", path, err)
            return False
        if rs is None:
            return False
        self.sets[key] = rs
        self._cache.clear()
        return True

    async def _async_fetch(self, key: str) -> None:
        kind, name = key.split(":", 1)
        session = async_get_clientsession(self.hass)
        texts: list[str] = []
        error: str | None = None
        try:
            if kind == "cc":
                for i, url in enumerate(COUNTRY_URLS):
                    text, status = await self._download(session, url.format(cc=name.lower()))
                    if status == 200:
                        texts.append(text)
                    elif i == 0:
                        error = f"no ranges found for country {name} (HTTP {status})"
                        break
            elif name == "abuseipdb":
                text, status = await self._download(
                    session,
                    "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=10000",
                    headers={
                        "Key": (self.opt(CONF_ABUSEIPDB_KEY) or "").strip(),
                        "Accept": "text/plain",
                    },
                )
                if status == 200:
                    texts.append(text)
                else:
                    error = f"HTTP {status}"
            else:
                for url in SOURCES[name]["urls"]:
                    text, status = await self._download(session, url)
                    if status != 200:
                        error = f"HTTP {status} from {url}"
                        break
                    texts.append(text)
        except (TimeoutError, OSError, ValueError) as err:
            error = str(err) or type(err).__name__
        except Exception as err:  # noqa: BLE001 - aiohttp errors etc.
            error = str(err) or type(err).__name__

        text = "\n".join(texts)
        if error is None:
            rs = await self.hass.async_add_executor_job(build_rangeset, text)
            if rs.entries == 0:
                error = "downloaded list was empty"
            else:
                await self.hass.async_add_executor_job(self._write, key, text)
                self.sets[key] = rs
                self.meta[key] = {"fetched": time.time(), "entries": rs.entries}
                _LOGGER.info("Login Analyser loaded %s: %d entries", key, rs.entries)
                return
        meta = self.meta.setdefault(key, {})
        meta["error"] = error
        meta["error_at"] = time.time()
        _LOGGER.warning("Login Analyser could not update %s: %s", key, error)
        if key not in self.sets:
            await self._async_load_file(key)  # fall back to the last good copy

    def _write(self, key: str, text: str) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        tmp = self._file(key).with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(self._file(key))

    @staticmethod
    async def _download(session: Any, url: str, headers: dict[str, str] | None = None) -> tuple[str, int]:
        async with asyncio.timeout(90):
            async with session.get(url, headers=headers or {}) as resp:
                if resp.status != 200:
                    return "", resp.status
                chunks = []
                size = 0
                async for chunk in resp.content.iter_chunked(65536):
                    size += len(chunk)
                    if size > MAX_DOWNLOAD:
                        raise ValueError(f"{url} is larger than {MAX_DOWNLOAD // 1048576} MB")
                    chunks.append(chunk)
                return b"".join(chunks).decode("utf-8", errors="replace"), 200


def _bump(counter: dict[str, int], key: str, cap: int) -> None:
    if key in counter:
        counter[key] += 1
    elif len(counter) < cap:
        counter[key] = 1
    else:
        counter["(other)"] = counter.get("(other)", 0) + 1
