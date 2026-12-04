"""Report banned attackers to AbuseIPDB (optional, needs your API key).

What is sent: the attacker's IP, AbuseIPDB category numbers and a short
comment with the attack types, request paths (without query strings) and
user agent. Never sent: usernames, passwords, your hostname or any header
of yours.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from typing import Any

import aiohttp

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

_LOGGER = logging.getLogger(__name__)

REPORT_URL = "https://api.abuseipdb.com/api/v2/report"
REPORT_INTERVAL = 86400  # report the same IP at most once a day
DAILY_CAP = 200  # free plan allows 1,000 reports a day
MAX_LOG = 300

# https://www.abuseipdb.com/categories
CAT_HACKING = 15
CAT_BRUTE_FORCE = 18
CAT_BAD_BOT = 19
CAT_WEB_APP_ATTACK = 21

LOGIN_CATEGORIES = {"ha_login", "ha_token", "ha_websocket", "ha_api", "basic_auth"}
BOT_CATEGORIES = {"crawler_files"}


def categories_for(events: list[dict[str, Any]]) -> list[int]:
    cats: set[int] = set()
    for e in events:
        c = (e.get("classification") or {}).get("category", "unknown")
        if c in LOGIN_CATEGORIES or e.get("source") in ("login_form", "token", "basic_auth"):
            cats.add(CAT_BRUTE_FORCE)
        elif c in BOT_CATEGORIES:
            cats.add(CAT_BAD_BOT)
        elif c != "unknown":
            cats.update((CAT_WEB_APP_ATTACK, CAT_HACKING))
    if not cats:
        cats.add(CAT_WEB_APP_ATTACK)
    return sorted(cats)


def build_comment(events: list[dict[str, Any]], reason: str) -> str:
    labels = Counter((e.get("classification") or {}).get("label", "?") for e in events)
    paths: list[str] = []
    for e in events:
        p = f"{e.get('method', 'GET')} {str(e.get('path', '')).split('?', 1)[0][:80]}"
        if p not in paths:
            paths.append(p)
    uas = [e.get("user_agent") for e in events if e.get("user_agent")]
    parts = [
        f"Home Assistant: {reason}.",
        "Seen: " + ", ".join(f"{k} x{n}" for k, n in labels.most_common(4)) + ".",
        "Requests: " + "; ".join(paths[:4]) + ".",
    ]
    if uas:
        parts.append(f"UA: {uas[-1][:80]}")
    comment = " ".join(parts)
    return comment[:1000]


class Reporter:
    def __init__(self, hass: HomeAssistant) -> None:
        self.hass = hass
        self.log: list[dict[str, Any]] = []

    def load(self, saved: list[dict[str, Any]] | None) -> None:
        self.log = list(saved or [])[-MAX_LOG:]

    def sent_today(self) -> int:
        day = time.time() - 86400
        return sum(1 for r in self.log if r["ts"] >= day and r.get("ok"))

    def last_report(self, ip: str) -> float:
        return max((r["ts"] for r in self.log if r["ip"] == ip and r.get("ok")), default=0)

    def should_report(self, ip: str) -> str | None:
        """None if OK to report, otherwise why not."""
        if time.time() - self.last_report(ip) < REPORT_INTERVAL:
            return "reported in the last 24 h"
        if self.sent_today() >= DAILY_CAP:
            return "daily report limit reached"
        return None

    async def async_report(self, api_key: str, ip: str, events: list[dict[str, Any]], reason: str) -> dict[str, Any]:
        cats = categories_for(events)
        comment = build_comment(events, reason)
        entry: dict[str, Any] = {"ts": time.time(), "ip": ip, "categories": cats, "comment": comment, "ok": False}
        session = async_get_clientsession(self.hass)
        try:
            async with session.post(
                REPORT_URL,
                headers={"Key": api_key, "Accept": "application/json"},
                data={"ip": ip, "categories": ",".join(map(str, cats)), "comment": comment},
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                body = await resp.json(content_type=None)
                if resp.status == 200:
                    entry["ok"] = True
                    entry["score"] = ((body or {}).get("data") or {}).get("abuseConfidenceScore")
                else:
                    errs = (body or {}).get("errors") or [{}]
                    entry["error"] = f"HTTP {resp.status}: {errs[0].get('detail', '')}"[:300]
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            entry["error"] = str(err) or type(err).__name__
        if entry["ok"]:
            _LOGGER.info("Reported %s to AbuseIPDB (categories %s)", ip, cats)
        else:
            _LOGGER.warning("AbuseIPDB report for %s failed: %s", ip, entry.get("error"))
        self.log.append(entry)
        del self.log[:-MAX_LOG]
        return entry
