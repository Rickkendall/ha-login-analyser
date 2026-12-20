"""Weekly summary: what happened in the last 7 days, compared with the week before."""

from __future__ import annotations

import time
from collections import Counter
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .analyser import LoginAnalyser

WEEK = 7 * 86400


def _flag(cc: str | None) -> str:
    if not cc or len(cc) != 2 or not cc.isalpha():
        return ""
    return "".join(chr(127397 + ord(c)) for c in cc.upper())


def build_summary(a: LoginAnalyser, now: float | None = None) -> dict[str, Any]:
    now = now or time.time()
    start, prev = now - WEEK, now - 2 * WEEK
    week = [e for e in a.events if e["ts"] >= start]
    last_week = [e for e in a.events if prev <= e["ts"] < start]
    ips = {e["ip"] for e in week}
    countries: Counter[str] = Counter()
    for e in week:
        geo = ((a.ips.get(e["ip"]) or {}).get("enrichment") or {}).get("geo") or {}
        if geo.get("countryCode"):
            countries[geo["countryCode"]] += 1
    kinds = Counter(e["classification"]["label"] for e in week)
    usernames = Counter(e["username"] for e in week if e.get("username") and not e.get("known_user"))
    real = sorted({e.get("username") or "?" for e in week if e.get("known_user")})
    new_bans = [ip for ip, b in a.bans.items() if b.get("banned_at", 0) >= start]
    now_hour = int(now // 3600)
    preblocked = sum(n for h, n in a.prefilter.hourly.items() if int(h) > now_hour - 24 * 7)
    new_logins = [
        ip for ip, r in a.successes.items() if r.get("first", 0) >= start and a.is_public(ip)
    ]
    new_networks = [
        f"{n['name']} ({n['cc']})" if n.get("cc") else n["name"]
        for n in a.networks_seen.values()
        if n.get("first", 0) >= start
    ]
    pre_kinds: Counter[str] = Counter()
    for rec in a.prefilter.hits.values():
        if rec.get("last", 0) >= start:
            pre_kinds.update(
                {k: n for k, n in (rec.get("categories") or {}).items() if k != "Other (not itemised)"}
            )
    reports = [r for r in a.reporter.log if r["ts"] >= start and r.get("ok")]
    return {
        "attempts": len(week),
        "attempts_prev": len(last_week),
        "ips": len(ips),
        "top_countries": countries.most_common(5),
        "top_kinds": kinds.most_common(5),
        "top_usernames": usernames.most_common(5),
        "real_usernames": real,
        "new_bans": len(new_bans),
        "preblocked": preblocked,
        "new_login_ips": new_logins,
        "new_login_networks": new_networks,
        "preblocked_kinds": pre_kinds.most_common(4),
        "networks_known": bool(a.networks_seen) and all(
            (a.successes[ip].get("net") or {}).get("asn") is not None for ip in new_logins
        ),
        "abuse_reports": len(reports),
    }


def format_summary(s: dict[str, Any]) -> str:
    diff = s["attempts"] - s["attempts_prev"]
    trend = "same as" if diff == 0 else f"{abs(diff)} {'more' if diff > 0 else 'fewer'} than"
    lines = [
        f"**{s['attempts']}** failed attempts from **{s['ips']}** IPs ({trend} the week before).",
        f"⛔ {s['new_bans']} new ban(s) · 🚫 {s['preblocked']} request(s) pre-blocked"
        + (f" · 📣 {s['abuse_reports']} reported to AbuseIPDB" if s["abuse_reports"] else ""),
    ]
    if s["top_countries"]:
        lines.append("📍 " + ", ".join(f"{_flag(cc)} {cc} {n}" for cc, n in s["top_countries"]))
    if s["top_kinds"]:
        lines.append("🔎 " + ", ".join(f"{k} {n}" for k, n in s["top_kinds"]))
    if s["top_usernames"]:
        lines.append("👤 Usernames tried: " + ", ".join(f"{u} ({n})" for u, n in s["top_usernames"]))
    if s["real_usernames"]:
        lines.append(
            "⚠️ **Attackers used real usernames: " + ", ".join(s["real_usernames"])
            + ".** Make sure those accounts have strong passwords and two-step verification."
        )
    if s.get("preblocked_kinds"):
        lines.append("🚫 Pre-blocked were after: " + ", ".join(f"{k} {n}" for k, n in s["preblocked_kinds"]))
    if s.get("new_login_networks"):
        lines.append(
            "🔑 **Sign-ins from networks never used before: " + ", ".join(s["new_login_networks"][:6])
            + ".** Check you recognise them."
        )
    elif s["new_login_ips"]:
        lines.append(
            f"🔑 {len(s['new_login_ips'])} new sign-in address(es), all on networks you have used before."
            if s.get("networks_known") else
            "🔑 Logins from new internet addresses: " + ", ".join(s["new_login_ips"][:8])
            + ". Check you recognise them."
        )
    if not s["attempts"] and not s["preblocked"]:
        # keep anything about your own sign-ins: that matters most in a quiet week
        lines = ["A quiet week: no failed logins and nothing pre-blocked."] + [
            line for line in lines if line.startswith("🔑")
        ]
    return "\n\n".join(lines)
