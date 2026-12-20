"""Offline IP -> network (ASN) lookups.

Uses the iptoasn.com database (public domain, PDDL). It is downloaded once a
week and every lookup happens locally, so no IP address - least of all the
ones you sign in from - is ever sent anywhere to find out whose network it is.

Memory: IPv4 ranges are kept in ``array('I')`` and IPv6 ranges by their top
64 bits in ``array('Q')`` (networks are never announced smaller than /64),
about 7 MB for the arrays plus the network names.
"""

from __future__ import annotations

import asyncio
import gzip
import io
import json
import logging
import socket
import sys
import time
from array import array
from bisect import bisect_right
from collections.abc import Callable
from ipaddress import (
    IPv4Address,
    IPv6Address,
    ip_address,
    summarize_address_range,
)
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

_LOGGER = logging.getLogger(__name__)

URLS = {
    4: "https://iptoasn.com/data/ip2asn-v4.tsv.gz",
    6: "https://iptoasn.com/data/ip2asn-v6.tsv.gz",
}
MAX_AGE = 7 * 86400
RETRY_AFTER = 6 * 3600
MAX_DOWNLOAD = 32 * 1024 * 1024
FILE_VERSION = 1


class Table:
    """Sorted, non-overlapping ranges -> ASN for one IP family."""

    __slots__ = ("asn", "ends", "shift", "starts")

    def __init__(self, version: int) -> None:
        code = "I" if version == 4 else "Q"
        self.starts = array(code)
        self.ends = array(code)
        self.asn = array("I")
        self.shift = 0 if version == 4 else 64

    def find(self, value: int) -> int | None:
        value >>= self.shift
        i = bisect_right(self.starts, value) - 1
        if i >= 0 and value <= self.ends[i]:
            return self.asn[i]
        return None

    def __len__(self) -> int:
        return len(self.starts)


def org_name(description: str) -> str:
    """'TC-DATACENTER TC DATACENTER LIMITED' -> 'TC DATACENTER LIMITED'."""
    handle, _, rest = description.partition(" ")
    rest = rest.strip().lstrip("-").strip()
    if rest and (handle.isupper() or "-" in handle or handle.isdigit()):
        return rest
    return description.strip()


def parse_ip2asn(data: bytes, version: int, names: dict[int, list[str]]) -> Table:
    """Parse a gzipped ip2asn TSV (range_start, range_end, asn, cc, description)."""
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    table = Table(version)
    starts, ends, asns, shift = table.starts, table.ends, table.asn, table.shift
    last_asn = -1
    last_end = -1
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
        for raw in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
            parts = raw.rstrip("\n").split("\t", 4)
            if len(parts) < 5 or parts[2] == "0":
                continue  # "Not routed"
            try:
                asn = int(parts[2])
                start = int.from_bytes(socket.inet_pton(family, parts[0]), "big") >> shift
                end = int.from_bytes(socket.inet_pton(family, parts[1]), "big") >> shift
            except (OSError, ValueError):
                continue
            if asn == last_asn and start <= last_end + 1:
                if end > last_end:
                    ends[-1] = end
                    last_end = end
                continue
            if starts and start <= ends[-1]:
                continue  # overlapping / out of order: keep the first
            starts.append(start)
            ends.append(end)
            asns.append(asn)
            last_asn, last_end = asn, end
            if asn not in names:
                names[asn] = [parts[3] if parts[3] != "None" else "", org_name(parts[4])[:80]]
    return table


class NetDB:
    """Holds the ASN tables and keeps them up to date."""

    def __init__(self, hass: HomeAssistant, on_loaded: Callable[[], None] | None = None) -> None:
        self.hass = hass
        self._dir = Path(hass.config.path(".storage", "login_analyser_lists"))
        self.tables: dict[int, Table] = {}
        self.names: dict[int, list[str]] = {}
        self.meta: dict[str, Any] = {}
        self.enabled = True
        self._task: asyncio.Task | None = None
        self._on_loaded = on_loaded
        self._last_check = 0.0

    # ------------------------------------------------------------ queries
    @property
    def loaded(self) -> bool:
        return bool(self.tables)

    def lookup(self, ip: str | IPv4Address | IPv6Address) -> dict[str, Any] | None:
        if not self.tables:
            return None
        try:
            addr = ip if isinstance(ip, (IPv4Address, IPv6Address)) else ip_address(ip)
        except ValueError:
            return None
        if isinstance(addr, IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if not addr.is_global:
            return None
        table = self.tables.get(addr.version)
        if table is None:
            return None
        asn = table.find(int(addr))
        if asn is None:
            return None
        cc, name = self.names.get(asn, ["", ""])
        return {"asn": asn, "cc": cc, "name": name or f"AS{asn}"}

    def asn_info(self, asn: int) -> dict[str, Any] | None:
        if asn not in self.names:
            return None
        cc, name = self.names[asn]
        return {"asn": asn, "cc": cc, "name": name or f"AS{asn}"}

    def cidrs(self, asn: int) -> list[str]:
        """Every range announced by an ASN, as CIDR strings."""
        out: list[str] = []
        for version, table in self.tables.items():
            cls = IPv4Address if version == 4 else IPv6Address
            pad = (1 << table.shift) - 1
            for i, a in enumerate(table.asn):
                if a != asn:
                    continue
                first = cls(table.starts[i] << table.shift)
                last = cls((table.ends[i] << table.shift) | pad)
                out.extend(str(n) for n in summarize_address_range(first, last))
        return out

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "loaded": self.loaded,
            "networks": len(self.names),
            "ranges": sum(len(t) for t in self.tables.values()),
            "fetched": self.meta.get("fetched"),
            "error": self.meta.get("error"),
            "error_at": self.meta.get("error_at"),
            "updating": bool(self._task and not self._task.done()),
            "source": "iptoasn.com (public domain)",
        }

    # ---------------------------------------------------------- lifecycle
    async def async_load(self, enabled: bool) -> None:
        self.enabled = enabled
        if not enabled:
            return
        ok = await self.hass.async_add_executor_job(self._read_cache)
        if ok and self._on_loaded:
            self._on_loaded()
        self.schedule_refresh()

    def set_enabled(self, enabled: bool) -> None:
        if enabled == self.enabled:
            return
        self.enabled = enabled
        if not enabled:
            self.tables, self.names = {}, {}
            return
        self.hass.async_create_background_task(self.async_load(True), "login_analyser_netdb_load")

    async def async_unload(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()

    def tick(self) -> None:
        if self.enabled and time.time() - self._last_check > 3600:
            self.schedule_refresh()

    def schedule_refresh(self, force: bool = False) -> None:
        if not self.enabled or (self._task and not self._task.done()):
            return
        self._last_check = time.time()
        now = time.time()
        if not force:
            if self.loaded and now - self.meta.get("fetched", 0) < MAX_AGE:
                return
            if self.meta.get("error_at") and now - self.meta["error_at"] < RETRY_AFTER:
                return
        self._task = self.hass.async_create_background_task(self._async_refresh(), "login_analyser_netdb")

    async def async_refresh_now(self) -> None:
        self.schedule_refresh(force=True)
        if self._task is not None:
            await asyncio.shield(self._task)

    async def _async_refresh(self) -> None:
        from homeassistant.helpers.aiohttp_client import async_get_clientsession  # noqa: PLC0415

        session = async_get_clientsession(self.hass)
        try:
            blobs = {v: await _download(session, url) for v, url in URLS.items()}
            ok = await self.hass.async_add_executor_job(self._build, blobs)
            if not ok:
                raise ValueError("downloaded network database was empty")
        except Exception as err:  # noqa: BLE001 - network errors of every kind
            self.meta["error"] = str(err) or type(err).__name__
            self.meta["error_at"] = time.time()
            _LOGGER.warning("Login Analyser could not update the network database: %s", self.meta["error"])
            return
        _LOGGER.info(
            "Login Analyser network database: %d networks, %d ranges",
            len(self.names),
            sum(len(t) for t in self.tables.values()),
        )
        if self._on_loaded:
            self._on_loaded()

    # ------------------------------------------------------------ storage
    def _build(self, blobs: dict[int, bytes]) -> bool:
        names: dict[int, list[str]] = {}
        tables = {v: parse_ip2asn(data, v, names) for v, data in blobs.items()}
        if not tables.get(4):
            return False
        self.tables, self.names = tables, names
        self.meta = {"fetched": time.time(), "version": FILE_VERSION, "byteorder": sys.byteorder}
        self._write_cache()
        return True

    def _write_cache(self) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        for v, table in self.tables.items():
            tmp = self._dir / f"asn_v{v}.tmp"
            with open(tmp, "wb") as fh:
                fh.write(len(table).to_bytes(8, "little"))
                table.starts.tofile(fh)
                table.ends.tofile(fh)
                table.asn.tofile(fh)
            tmp.replace(self._dir / f"asn_v{v}.bin")
        tmp = self._dir / "asn_names.tmp"
        tmp.write_text(
            json.dumps({"meta": self.meta, "names": {str(k): v for k, v in self.names.items()}}),
            encoding="utf-8",
        )
        tmp.replace(self._dir / "asn_names.json")

    def _read_cache(self) -> bool:
        try:
            blob = json.loads((self._dir / "asn_names.json").read_text(encoding="utf-8"))
            meta = blob["meta"]
            if meta.get("version") != FILE_VERSION or meta.get("byteorder") != sys.byteorder:
                return False
            tables: dict[int, Table] = {}
            for v in (4, 6):
                path = self._dir / f"asn_v{v}.bin"
                if not path.exists():
                    continue
                table = Table(v)
                with open(path, "rb") as fh:
                    n = int.from_bytes(fh.read(8), "little")
                    table.starts.fromfile(fh, n)
                    table.ends.fromfile(fh, n)
                    table.asn.fromfile(fh, n)
                tables[v] = table
            if not tables.get(4):
                return False
            self.tables = tables
            self.names = {int(k): v for k, v in blob["names"].items()}
            self.meta = meta
            return True
        except (OSError, ValueError, KeyError, EOFError) as err:
            _LOGGER.debug("No usable network database cache: %s", err)
            return False


async def _download(session: Any, url: str) -> bytes:
    async with asyncio.timeout(180):
        async with session.get(url) as resp:
            if resp.status != 200:
                raise ValueError(f"HTTP {resp.status} from {url}")
            chunks = []
            size = 0
            async for chunk in resp.content.iter_chunked(262144):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise ValueError(f"{url} is larger than {MAX_DOWNLOAD // 1048576} MB")
                chunks.append(chunk)
            return b"".join(chunks)
