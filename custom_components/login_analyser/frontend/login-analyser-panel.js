// Login Analyser panel for Home Assistant.
import { WORLD_PATH } from "./world.js";

// Everything shown here can be attacker-controlled (paths, user agents,
// usernames, passwords, headers) so EVERY dynamic value goes through esc().

const esc = (v) =>
  String(v ?? "").replace(/[&<>"'`]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" })[c]);

const flag = (cc) =>
  cc && /^[A-Z]{2}$/i.test(cc) ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 127397 + c.charCodeAt(0))) : "🏳️";

const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "—");
const ago = (ts, now) => {
  if (!ts) return "—";
  const s = Math.max(0, Math.round((now ?? Date.now() / 1000) - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
const sevClass = (s) => (s >= 5 ? "sev5" : s >= 4 ? "sev4" : s >= 3 ? "sev3" : "sev1");
const shortUA = (ua) => {
  ua = ua || "";
  let m = ua.match(/Home ?Assistant\/[\d.]+[^(]*\(([^;)]+);\s*([^)]+)\)/);
  if (m) return `HA app · ${m[2].trim()}`;
  m = ua.match(/HomeAssistant\/|io\.robbie/);
  if (m) return "HA app (iOS)";
  if (/okhttp/i.test(ua)) return "Android app (background)";
  if (/websockets|python/i.test(ua)) return "Local script / add-on";
  const os = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "";
  const br = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "";
  return [br, os].filter(Boolean).join(" on ") || ua.slice(0, 40) || "(no user agent)";
};
const netLabel = (n) => (n ? `${n.name}${n.cc ? ` (${n.cc})` : ""}` : "");
const top = (obj, n = 10) => Object.entries(obj || {}).sort((a, b) => b[1] - a[1]).slice(0, n);

class LoginAnalyserPanel extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._tab = "attackers";
    this._filter = "";
    this._sort = "last_seen";
    this._selected = null;
    this._detail = null;
    this._data = null;
    this._error = null;
    this._security = null;
    this._exposure = null;
    this._busy = {};
  }

  set hass(hass) {
    const first = !this._hass;
    this._hass = hass;
    if (first) {
      this._load();
      this._timer = setInterval(() => this._load(), 15000);
    }
  }
  set narrow(v) { this._narrow = v; }
  set panel(v) { this._panel = v; }

  disconnectedCallback() { clearInterval(this._timer); }

  async _ws(msg) { return this._hass.callWS(msg); }

  async _load() {
    try {
      this._data = await this._ws({ type: "login_analyser/data", event_limit: 1500 });
      this._error = null;
      try {
        this._http = await this._ws({ type: "http/config" });
      } catch (e) {
        this._http = null; // older HA without UI-managed HTTP settings
      }
      if (this._selected) this._detail = await this._ws({ type: "login_analyser/ip", ip: this._selected });
    } catch (e) {
      this._error = e.message || String(e);
    }
    this._render();
  }

  async _open(ip) {
    this._selected = ip;
    this._detail = null;
    this._render();
    this._detail = await this._ws({ type: "login_analyser/ip", ip });
    this._render();
  }

  async _action(kind, ip, extra = {}) {
    try {
      if (kind === "ban") await this._ws({ type: "login_analyser/ban", ip, ...extra });
      if (kind === "unban") await this._ws({ type: "login_analyser/unban", ip });
      if (kind === "enrich") await this._ws({ type: "login_analyser/enrich", ip });
      if (kind === "refreshlists") await this._ws({ type: "login_analyser/refresh_lists" });
      if (kind === "unblocknet") await this._ws({ type: "login_analyser/unblock_network", key: ip });
    } catch (e) {
      alert(`Failed: ${e.message || e}`);
    }
    await this._load();
  }

  async _blockNetwork(asn, cidr, label) {
    if (!confirm(`Block every address on ${label}?\n\nThey will get "403 Forbidden" before they can try anything. You can unblock it on the Networks tab.`)) return;
    try {
      let r = await this._ws({ type: "login_analyser/block_network", ...(asn ? { asn } : { cidr }) });
      if (!r.blocked && r.lockout_risk?.length) {
        if (!confirm(`Careful: ${r.lockout_risk.length} address(es) that signed in to your Home Assistant are on this network:\n${r.lockout_risk.slice(0, 8).join(", ")}\n\nThose exact addresses stay allowed for 30 days after their last sign-in, but anyone else on this network (for example a new mobile IP) would be locked out.\n\nBlock it anyway?`)) return;
        r = await this._ws({ type: "login_analyser/block_network", ...(asn ? { asn } : { cidr }), force: true });
      }
    } catch (e) {
      alert(`Failed: ${e.message || e}`);
    }
    await this._load();
  }

  async _loadSecurity() {
    this._busy.security = true;
    this._render();
    try {
      this._security = (await this._ws({ type: "login_analyser/security" })) || [];
    } catch (e) {
      this._security = [{ status: "bad", title: "Security check failed", detail: e.message || String(e) }];
    }
    this._busy.security = false;
    this._render();
  }

  async _loadExposure() {
    this._busy.exposure = true;
    this._render();
    try {
      this._exposure = await this._ws({ type: "login_analyser/exposure" });
    } catch (e) {
      this._exposure = { status: "info", title: "Port check failed", detail: e.message || String(e) };
    }
    this._busy.exposure = false;
    this._render();
  }

  async _sendSummary() {
    this._busy.summary = true;
    this._render();
    try {
      await this._hass.callService("login_analyser", "send_summary", {});
      this._summarySent = Date.now() / 1000;
    } catch (e) {
      alert(`Could not send: ${e.message || e}`);
    }
    this._busy.summary = false;
    this._render();
  }

  // HA 2026.11+: HTTP settings live in Settings > System > Network and are
  // changed via http/config/configure (restart + 5 minute auto-revert).
  async _enableBlocking() {
    const h = this._http;
    const base = { ...((h.pending && !h.pending.error) ? h.pending : h.stable) };
    for (const k of ["created_at", "error", "error_message"]) delete base[k];
    base.ip_ban_enabled = true;
    base.login_attempts_threshold = -1;
    if (!confirm("Turn on IP blocking?\n\nThis sets ip_ban_enabled = true and login_attempts_threshold = -1 in Home Assistant's HTTP settings (all other settings are kept). Home Assistant will RESTART.\n\nAfter the restart, come back here (or to Settings > System > Network) within 5 minutes and confirm, otherwise HA automatically reverts the change.")) return;
    try {
      await this._ws({ type: "http/config/configure", config: base });
      alert("Saved. Home Assistant is restarting. Re-open this page afterwards and press 'Keep these HTTP settings'.");
    } catch (e) {
      alert(`Could not change HTTP settings: ${e.message || e}`);
    }
  }

  async _promoteHttp() {
    try {
      await this._ws({ type: "http/config/promote" });
      await this._load();
    } catch (e) {
      alert(`Could not confirm: ${e.message || e}`);
    }
  }

  _setupBanner(s) {
    const h = this._http;
    const pendingActive = h && h.active_config_type === "pending" && h.revert_at;
    if (pendingActive) {
      return `<div class="alert"><b>New HTTP settings are on trial.</b> Home Assistant reverts them automatically at
        ${esc(new Date(h.revert_at).toLocaleTimeString())} unless you confirm. <button id="promotehttp">Keep these HTTP settings</button></div>`;
    }
    if (s.ban_backend_available) return "";
    if (h) {
      return `<div class="alert bad"><b>Blocking is not active.</b> Attempts are being recorded, but IPs can't be blocked until
        Home Assistant's IP-ban layer is switched on. <button id="enableblocking">Enable blocking</button>
        <div class="small muted">Changes Settings → System → Network → HTTP server, then restarts HA.</div></div>`;
    }
    return `<div class="alert bad"><b>Blocking is not active.</b> Add <code>ip_ban_enabled: true</code> and
      <code>login_attempts_threshold: -1</code> under <code>http:</code> in configuration.yaml and restart.</div>`;
  }

  // ------------------------------------------------------------------ views
  _tiles(s, d) {
    const tc = s.top_countries?.[0];
    return `
      <div class="tiles">
        <div class="tile"><div class="n">${esc(s.events_24h)}</div><div class="l">attempts · 24h</div></div>
        <div class="tile"><div class="n">${esc(s.events_7d)}</div><div class="l">attempts · 7 days</div></div>
        <div class="tile"><div class="n">${esc(s.unique_ips_24h)}</div><div class="l">attacking IPs · 24h</div></div>
        <div class="tile"><div class="n">${esc(s.unique_ips)}</div><div class="l">IPs on record</div></div>
        <div class="tile"><div class="n">${esc(s.active_bans)}</div><div class="l">active bans</div></div>
        <div class="tile"><div class="n">${tc ? flag(tc[0]) + " " + esc(tc[0]) : "—"}</div><div class="l">top country</div></div>
        <div class="tile"><div class="n">${s.preblocked?.active ? esc(s.preblocked.requests_24h) : "off"}</div><div class="l">pre-blocked · 24h${s.preblocked?.active ? ` <span class="small">(${esc(s.preblocked.ips_24h)} IPs)</span>` : ""}</div></div>
        ${s.preblocked?.active ? `<div class="tile"><div class="n">${esc(this._pre7d(d))}</div><div class="l">pre-blocked · 7 days</div></div>` : ""}
        ${this._paranoiaTile(d.paranoia)}
      </div>`;
  }

  _paranoiaTile(p) {
    if (!p?.enabled) return "";
    const n = p.error ? "offline" : p.level ? `${esc(p.level)} · ${esc(p.level_name)}` : "waiting";
    const title = p.error ? `Can't reach the console: ${p.error}` : `Fleet blocklist: ${p.fleet_entries} addresses`;
    return `<div class="tile" title="${esc(title)}"><div class="n">${n}</div><div class="l">Paranoia level${p.fleet_entries ? ` <span class="small">(${esc(p.fleet_entries)} fleet IPs)</span>` : ""}</div></div>`;
  }

  _pre7d(d) {
    const nowH = Math.floor(d.now / 3600);
    return Object.entries(d.prefilter?.hourly || {}).reduce((a, [h, n]) => a + (Number(h) > nowH - 168 ? n : 0), 0);
  }

  _chart(d) {
    const { events, now } = d;
    const hours = 7 * 24;
    const buckets = new Array(hours).fill(0);
    const banned = new Array(hours).fill(0);
    const pre = new Array(hours).fill(0);
    for (const e of events) {
      const h = Math.floor((now - e.ts) / 3600);
      if (h >= 0 && h < hours) {
        buckets[hours - 1 - h]++;
        if (e.action === "banned") banned[hours - 1 - h]++;
      }
    }
    const nowH = Math.floor(now / 3600);
    for (const [hr, n] of Object.entries(d.prefilter?.hourly || {})) {
      const h = nowH - Number(hr);
      if (h >= 0 && h < hours) pre[hours - 1 - h] += n;
    }
    const max = Math.max(1, ...buckets.map((v, i) => v + pre[i]));
    const bars = buckets
      .map((v, i) => {
        const hAgo = hours - 1 - i;
        const when = hAgo < 48 ? `${hAgo}h ago` : `${Math.floor(hAgo / 24)}d ${hAgo % 24}h ago`;
        return `<div class="bar" title="${esc(v)} failed attempt(s), ${esc(banned[i])} ban(s), ${esc(pre[i])} pre-blocked · ${when}"><div class="pre" style="height:${(pre[i] / max) * 100}%"></div><div style="height:${(v / max) * 100}%"></div></div>`;
      })
      .join("");
    return `<div class="card"><div class="ct">Requests per hour · last 7 days <span class="muted">(peak ${max})</span></div><div class="chart">${bars}</div>
      <div class="axis"><span>7 days ago</span><span>3½ days ago</span><span>now</span></div>
      <div class="legend small muted"><span><i style="background:var(--primary-color)"></i>failed sign-ins / probes that reached HA</span><span><i class="sq" style="background:var(--prebar)"></i>refused by blocklists / blocked networks</span></div></div>`;
  }

  _attackers(d) {
    const f = this._filter.toLowerCase();
    let rows = Object.entries(d.ips).map(([ip, r]) => ({ ip, ...r }));
    if (f) {
      rows = rows.filter((r) => {
        const g = r.enrichment?.geo || {};
        return [r.ip, r.enrichment?.rdns, g.country, g.city, g.isp, g.org, g.as, ...Object.keys(r.categories || {}), ...Object.keys(r.usernames || {})]
          .join(" ").toLowerCase().includes(f);
      });
    }
    const key = this._sort;
    rows.sort((a, b) => (b[key] ?? 0) - (a[key] ?? 0));
    const body = rows.slice(0, 500).map((r) => {
      const g = r.enrichment?.geo || {};
      const ab = r.enrichment?.abuse;
      const ban = d.bans[r.ip];
      const badges = [
        g.hosting ? `<span class="b warn">datacenter</span>` : "",
        g.proxy ? `<span class="b warn">proxy/VPN</span>` : "",
        g.mobile ? `<span class="b">mobile</span>` : "",
        ab?.score != null ? `<span class="b ${ab.score >= 50 ? "bad" : ""}">abuse ${esc(ab.score)}%</span>` : "",
        ...(r.enrichment?.shodan?.tags || []).map((t) => `<span class="b ${t === "compromised" || t === "malware" ? "bad" : ""}">${esc(t)}</span>`),
        r.likely_own_device ? `<span class="b ok">HA app?</span>` : "",
        r.successful_logins ? `<span class="b ok">logged in ok</span>` : "",
      ].join("");
      return `<tr data-ip="${esc(r.ip)}" class="${this._selected === r.ip ? "sel" : ""}">
        <td><span class="sev ${sevClass(r.max_severity)}"></span><code>${esc(r.ip)}</code><div class="muted small">${esc(r.enrichment?.rdns || "")}</div></td>
        <td>${flag(g.countryCode)} ${esc(g.country || (r.enrichment ? "" : "looking up…"))}<div class="muted small">${esc([g.city, g.regionName].filter(Boolean).join(", "))}</div></td>
        <td>${esc(d.nets?.[r.ip]?.name || g.isp || g.org || "")}<div class="muted small">${esc(d.nets?.[r.ip] ? "AS" + d.nets[r.ip].asn : g.as || "")}</div>${badges}</td>
        <td>${top(r.categories, 3).map(([c, n]) => `<div class="small">${esc(c)} <span class="muted">×${esc(n)}</span></div>`).join("")}</td>
        <td class="num">${esc(r.count)}</td>
        <td>${ago(r.last_seen, d.now)}<div class="muted small">first ${ago(r.first_seen, d.now)}</div></td>
        <td>${ban ? `<span class="b bad">${ban.expires ? "banned " + esc(this._until(ban.expires, d.now)) : "banned ∞"}</span>` : ""}</td>
      </tr>`;
    }).join("");
    return `
      <div class="toolbar">
        <input id="filter" placeholder="Filter by IP, country, ISP, category, username…" value="${esc(this._filter)}">
        <select id="sort">
          ${[["last_seen", "Most recent"], ["count", "Most attempts"], ["max_severity", "Most severe"], ["first_seen", "Newest attacker"]]
            .map(([v, l]) => `<option value="${v}" ${v === key ? "selected" : ""}>${l}</option>`).join("")}
        </select>
      </div>
      <div class="tablewrap"><table class="list">
        <thead><tr><th>IP / host</th><th>Location</th><th>Network</th><th>What they did</th><th>Hits</th><th>Seen</th><th>Status</th></tr></thead>
        <tbody>${body || `<tr><td colspan="7" class="muted">No failed attempts recorded yet. They will appear here as they happen.</td></tr>`}</tbody>
      </table></div>`;
  }

  _until(exp, now) {
    const s = exp - now;
    if (s <= 0) return "expiring";
    if (s < 3600) return `${Math.ceil(s / 60)}m`;
    if (s < 86400) return `${Math.round(s / 3600)}h`;
    return `${Math.round(s / 86400)}d`;
  }

  _feed(d) {
    const ev = [...d.events].reverse().slice(0, 300);
    return `<div class="tablewrap"><table class="list">
      <thead><tr><th>When</th><th>IP</th><th>Request</th><th>Category</th><th>Credentials</th><th>Action</th></tr></thead>
      <tbody>${ev.map((e) => {
        const g = d.ips[e.ip]?.enrichment?.geo || {};
        return `<tr data-ip="${esc(e.ip)}">
          <td class="nowrap">${esc(fmtTime(e.ts))}</td>
          <td>${flag(g.countryCode)} <code>${esc(e.ip)}</code></td>
          <td><code class="path">${esc(e.method)} ${esc(e.path)}</code><div class="muted small ua">${esc(e.user_agent)}</div></td>
          <td><span class="sev ${sevClass(e.classification?.severity)}"></span>${esc(e.classification?.label)}</td>
          <td>${e.username ? `👤 <code>${esc(e.username)}</code>` : ""}${e.password ? `<br>🔑 <code>${esc(e.password)}</code>` : e.password_reason === "hidden_real_username" ? `<br><span class="b warn">real username! pw hidden</span>` : ""}</td>
          <td>${e.action ? esc(e.action) : ""}</td></tr>`;
      }).join("") || `<tr><td colspan="6" class="muted">Nothing yet.</td></tr>`}</tbody></table></div>`;
  }

  _creds(d) {
    const s = d.summary;
    const known = d.events.filter((e) => e.known_user);
    const list = (arr, label) => `<div class="card half"><div class="ct">${label}</div>
      ${arr.length ? `<table class="kv">${arr.map(([k, n]) => `<tr><td><code>${esc(k)}</code></td><td class="num">${esc(n)}</td></tr>`).join("")}</table>` : `<div class="muted">None captured yet.</div>`}</div>`;
    return `
      ${known.length ? `<div class="alert">⚠️ <b>${known.length}</b> attempt(s) used a username that really exists in your Home Assistant
        (${[...new Set(known.map((e) => esc(e.username)))].join(", ")}). Someone knows or guessed a real account name — make sure its password is strong and enable 2FA (MFA).
        Passwords for real usernames are never stored.</div>` : ""}
      <div class="row">
        ${list(s.top_usernames, "Usernames tried")}
        ${list(s.top_passwords, "Passwords tried <span class='muted small'>(only for usernames that don't exist here)</span>")}
      </div>
      <div class="row">
        <div class="card half"><div class="ct">Attack types</div><table class="kv">${s.top_categories.map(([k, n]) => `<tr><td>${esc(k)}</td><td class="num">${esc(n)}</td></tr>`).join("") || "<tr><td class='muted'>—</td></tr>"}</table></div>
        <div class="card half"><div class="ct">Countries</div><table class="kv">${s.top_countries.map(([k, n]) => `<tr><td>${flag(k)} ${esc(k)}</td><td class="num">${esc(n)}</td></tr>`).join("") || "<tr><td class='muted'>—</td></tr>"}</table></div>
      </div>`;
  }

  _bans(d) {
    const rows = Object.entries(d.bans).sort((a, b) => b[1].banned_at - a[1].banned_at);
    return `
      <div class="toolbar">
        <input id="manualip" placeholder="IP to ban manually">
        <button id="manualban">Ban 24h</button><button id="manualperm" class="danger">Ban permanently</button>
      </div>
      <div class="tablewrap"><table class="list"><thead><tr><th>IP</th><th>Reason</th><th>Banned</th><th>Expires</th><th>#</th><th>Enforced</th><th></th></tr></thead>
      <tbody>${rows.map(([ip, b]) => `<tr data-ip="${esc(ip)}">
        <td><code>${esc(ip)}</code></td><td>${esc(b.reason)}</td><td>${esc(fmtTime(b.banned_at))}</td>
        <td>${b.expires ? esc(fmtTime(b.expires)) + ` <span class="muted">(${esc(this._until(b.expires, d.now))})</span>` : "never"}</td>
        <td>${esc(b.ban_number)}</td><td>${b.enforced ? "✅" : "❌"}</td>
        <td><button data-unban="${esc(ip)}">Unban</button></td></tr>`).join("") || `<tr><td colspan="7" class="muted">No bans.</td></tr>`}</tbody></table></div>`;
  }

  _preblocked(d) {
    const p = d.prefilter || {};
    const modeText = { allow: "Only these countries may connect:", block: "Blocked countries:", off: "Country rule: off" }[p.country_mode] || "";
    const status = `<div class="card">
      <div class="ct">Pre-emptive blocking ${p.active ? `<span class="b ok">on</span>` : `<span class="b">off</span>`}</div>
      ${p.active ? "" : `<p class="muted">Pick public blocklists and/or a country rule in <b>Settings → Devices & services → Login Analyser → Configure → Pre-emptive blocking</b>.
        Matching IPs then get “403 Forbidden” on their first request, before they can try a password.</p>`}
      <div>${esc(modeText)} ${p.country_mode === "off" ? "" : (p.countries || []).map((c) => `${flag(c)} ${esc(c)}`).join(", ")}
        ${(p.invalid_countries || []).length ? `<span class="b bad">ignored: ${esc(p.invalid_countries.join(", "))}</span>` : ""}</div>
      ${(p.sources || []).length ? `<table class="kv" style="margin-top:8px">${p.sources.map((x) => `<tr><td>${esc(x.label)}</td><td>
        ${x.loaded ? `✅ ${esc(Number(x.entries).toLocaleString())} ranges` : "⏳ not loaded yet"}
        ${x.fetched ? `<span class="muted small"> · updated ${ago(x.fetched, d.now)}</span>` : ""}
        ${x.error ? `<div class="badt small">Last update failed ${ago(x.error_at, d.now)}: ${esc(x.error)}${x.loaded ? " (using the previous copy)" : ""}</div>` : ""}
      </td></tr>`).join("")}</table>
      <div class="actions"><button id="refreshlists" ${p.refreshing ? "disabled" : ""}>${p.refreshing ? "Updating…" : "Update lists now"}</button></div>` : ""}
      ${Object.keys(d.netblocks || {}).length ? `<div class="small" style="margin:8px 0">Blocked networks: ${Object.entries(d.netblocks).map(([k, nb]) => `<span class="b bad">${esc(nb.name)} · ${esc(nb.ranges)} range(s)</span>`).join(" ")} <span class="muted">(manage on the Networks tab)</span></div>` : ""}
      <div class="muted small">Never blocked: LAN/private IPs, your whitelist, IPs that logged in successfully in the last 30 days, and webhooks (<code>/api/webhook/…</code>).
      If an allowed person is blocked, add their IP to the whitelist.</div>
    </div>`;
    const rows = Object.entries(d.preblock_hits || {}).map(([ip, r]) => ({ ip, ...r })).sort((a, b) => (b.last ?? 0) - (a.last ?? 0));
    const after = {};
    for (const r of rows) for (const [k, n] of Object.entries(r.categories || {})) after[k] = (after[k] || 0) + n;
    const other = after["Other (not itemised)"];
    delete after["Other (not itemised)"];
    const afterRows = top(after, 12);
    if (other) afterRows.push(["Other (recorded before 1.2, not itemised)", other]);
    const total = rows.reduce((a, r) => a + (r.count || 0), 0);
    const afterCard = afterRows.length ? `<div class="card" style="margin-top:12px"><div class="ct">What they were after <span class="muted small">(${esc(total)} requests from ${esc(rows.length)} IPs, all refused)</span></div>
      <table class="kv">${afterRows.map(([k, n]) => `<tr><td>${esc(k)}</td><td class="num">${esc(n)}</td><td style="width:40%"><div class="hbar" style="width:${Math.min(100, Math.max(2, (n / afterRows[0][1]) * 100))}%"></div></td></tr>`).join("")}</table></div>` : "";
    const body = rows.slice(0, 500).map((r) => {
      const g = r.enrichment?.geo || {};
      const n = d.nets?.[r.ip];
      return `<tr data-ip="${esc(r.ip)}" class="${this._selected === r.ip ? "sel" : ""}">
        <td><code>${esc(r.ip)}</code></td>
        <td>${flag(g.countryCode || n?.cc)} ${esc(g.country || "")}<div class="muted small">${esc(n?.name || g.isp || g.org || "")}</div></td>
        <td>${esc(r.reason)}</td>
        <td>${top(r.categories, 3).map(([k, c]) => `<div class="small">${esc(k)} <span class="muted">×${esc(c)}</span></div>`).join("")}
          ${top(r.paths, 1).map(([k]) => `<div class="small muted"><code class="path">${esc(k.slice(0, 70))}</code></div>`).join("")}</td>
        <td class="num">${esc(r.count)}</td>
        <td>${ago(r.last, d.now)}<div class="muted small">first ${ago(r.first, d.now)}</div></td></tr>`;
    }).join("");
    return `${status}${afterCard}
      <div class="tablewrap" style="margin-top:12px"><table class="list">
        <thead><tr><th>IP</th><th>Location / network</th><th>Why blocked</th><th>What they wanted</th><th>Requests</th><th>Seen</th></tr></thead>
        <tbody>${body || `<tr><td colspan="6" class="muted">Nothing pre-blocked yet.</td></tr>`}</tbody></table></div>`;
  }

  _networks(d) {
    const db = d.netdb || {};
    if (!db.enabled) return `<div class="card"><p>Turn on <b>Offline network lookup</b> in the integration options to group attackers by the company whose network they use.</p></div>`;
    if (!db.loaded) return `<div class="card"><p>${db.error ? `<span class="badt">Could not download the network database: ${esc(db.error)}</span>` : "Downloading the network database (about 11 MB, once a week)…"}</p></div>`;
    const nets = {};
    const add = (ip, kind, count, cats) => {
      const n = d.nets?.[ip];
      if (!n) return;
      const k = "AS" + n.asn;
      const row = nets[k] ||= { key: k, asn: n.asn, name: n.name, cc: n.cc, ips: new Set(), failed: 0, pre: 0, cats: {}, last: 0 };
      row.ips.add(ip);
      row[kind] += count || 0;
      for (const [c, m] of Object.entries(cats || {})) row.cats[c] = (row.cats[c] || 0) + m;
    };
    for (const [ip, r] of Object.entries(d.ips)) { add(ip, "failed", r.count, r.categories); if (nets["AS" + d.nets?.[ip]?.asn]) nets["AS" + d.nets[ip].asn].last = Math.max(nets["AS" + d.nets[ip].asn].last, r.last_seen || 0); }
    for (const [ip, r] of Object.entries(d.preblock_hits || {})) { add(ip, "pre", r.count, r.categories); if (nets["AS" + d.nets?.[ip]?.asn]) nets["AS" + d.nets[ip].asn].last = Math.max(nets["AS" + d.nets[ip].asn].last, r.last || 0); }
    const own = new Set(Object.keys(d.successes).map((ip) => d.nets?.[ip] && "AS" + d.nets[ip].asn).filter(Boolean));
    const rows = Object.values(nets).sort((a, b) => (b.failed + b.pre) - (a.failed + a.pre));
    const total = rows.reduce((a, r) => a + r.failed + r.pre, 0) || 1;
    const blocked = Object.entries(d.netblocks || {});
    return `<p class="muted">Attackers grouped by the company whose network they use. A handful of hosting companies usually send most of the traffic; blocking one of them stops every IP they rent out, including ones that aren't on any blocklist yet.</p>
      ${blocked.length ? `<div class="card" style="margin-bottom:12px"><div class="ct">Blocked networks</div><table class="kv">${blocked.map(([k, nb]) => `<tr><td>${esc(nb.name)} <span class="muted small">${esc(k)}</span></td><td>${esc(nb.ranges)} range(s) · since ${esc(fmtTime(nb.added))} <button data-unblocknet="${esc(k)}">Unblock</button></td></tr>`).join("")}</table></div>` : ""}
      <div class="tablewrap"><table class="list"><thead><tr><th>Network</th><th>IPs</th><th>Failed</th><th>Pre-blocked</th><th>Share</th><th>What they did</th><th>Last</th><th></th></tr></thead>
      <tbody>${rows.map((r) => `<tr class="net" data-netip="${esc([...r.ips][0])}">
        <td>${flag(r.cc)} <b>${esc(r.name)}</b><div class="muted small">AS${esc(r.asn)}${r.cc ? " · registered in " + esc(r.cc) : ""}</div>
          ${own.has(r.key) ? `<span class="b ok">you sign in from here too</span>` : ""}</td>
        <td class="num">${esc(r.ips.size)}</td><td class="num">${esc(r.failed)}</td><td class="num">${esc(r.pre)}</td>
        <td class="num">${Math.round(((r.failed + r.pre) / total) * 100)}%</td>
        <td>${top(r.cats, 3).map(([k, n]) => `<div class="small">${esc(k)} <span class="muted">×${esc(n)}</span></div>`).join("")}</td>
        <td>${ago(r.last, d.now)}</td>
        <td>${d.netblocks?.[r.key] ? `<span class="b bad">blocked</span>`
          : own.has(r.key) ? `<span class="small muted">not blockable: you use it</span>`
          : Object.keys(r.cats).every((c) => c === "MCP client connecting") ? `<span class="small muted">MCP client (e.g. Claude)</span>`
          : `<button data-blocknet="${esc(r.asn)}" data-netname="${esc(r.name)}">Block network</button>`}</td></tr>`).join("") || `<tr><td colspan="8" class="muted">No attackers yet.</td></tr>`}</tbody></table></div>
      <p class="small muted">Network data: ${esc(db.source)}, ${esc(Number(db.networks).toLocaleString())} networks, updated ${ago(db.fetched, d.now)}. Looked up on your Home Assistant; no IP is sent anywhere. “Registered in” is where the network's owner is registered, not where the machine is.</p>`;
  }

  _map(d) {
    const W = 720, H = 300;
    const pt = (lat, lon) => [((lon + 180) * 2).toFixed(1), ((90 - Math.max(lat, -60)) * 2).toFixed(1)];
    const sevColor = (s) => (s >= 5 ? "var(--bad)" : s >= 4 ? "#f26b00" : s >= 3 ? "var(--warn)" : "var(--secondary-text-color)");
    const dots = [];
    const seen = new Set();
    for (const [ip, r] of Object.entries(d.ips)) {
      const g = r.enrichment?.geo;
      if (g?.lat == null || g?.lon == null) continue;
      seen.add(ip);
      const [x, y] = pt(g.lat, g.lon);
      const rad = Math.min(12, 2.5 + Math.sqrt(r.count || 1));
      const banned = !!d.bans[ip];
      dots.push(`<circle class="dot" data-ip="${esc(ip)}" cx="${x}" cy="${y}" r="${rad.toFixed(1)}" fill="${sevColor(r.max_severity)}"
        stroke="${banned ? "var(--primary-text-color)" : "none"}" stroke-width="1"><title>${esc(ip)} · ${esc([g.city, g.country].filter(Boolean).join(", "))} · ${esc(r.count)} attempt(s)${banned ? " · banned" : ""}</title></circle>`);
    }
    for (const [ip, r] of Object.entries(d.preblock_hits || {})) {
      const g = r.enrichment?.geo;
      if (seen.has(ip) || g?.lat == null || g?.lon == null) continue;
      const [x, y] = pt(g.lat, g.lon);
      dots.push(`<rect class="dot" data-ip="${esc(ip)}" x="${(x - 2.5).toFixed(1)}" y="${(y - 2.5).toFixed(1)}" width="5" height="5" fill="var(--primary-color)" opacity=".7"><title>${esc(ip)} · ${esc([g.city, g.country].filter(Boolean).join(", "))} · pre-blocked ${esc(r.count)}×</title></rect>`);
    }
    const s = d.summary;
    return `<div class="card">
      <svg class="map" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Map of attacker locations">
        <path d="${WORLD_PATH}" fill="var(--secondary-background-color)" stroke="var(--divider-color)" stroke-width=".5"/>
        ${dots.join("")}
      </svg>
      <div class="legend small muted">
        <span><i style="background:var(--bad)"></i>severe</span><span><i style="background:#f26b00"></i>high</span>
        <span><i style="background:var(--warn)"></i>medium</span><span><i style="background:var(--secondary-text-color)"></i>low</span>
        <span><i class="ring"></i>banned</span><span><i class="sq"></i>pre-blocked</span>
        <span>Bigger dot = more attempts. Locations are city-level and approximate. Click a dot for details.</span>
      </div>
    </div>
    <div class="row" style="margin-top:12px">
      <div class="card half"><div class="ct">Countries (all time)</div><table class="kv">${s.top_countries.map(([k, n]) => `<tr><td>${flag(k)} ${esc(k)}</td><td class="num">${esc(n)}</td></tr>`).join("") || "<tr><td class='muted'>—</td></tr>"}</table></div>
    </div>`;
  }

  _securityView(d) {
    const icon = { ok: "✅", warn: "⚠️", bad: "⛔", info: "ℹ️" };
    const item = (c) => `<div class="check ${esc(c.status)}"><div class="ci">${icon[c.status] || "•"}</div><div>
      <div class="ctitle">${esc(c.title)}</div>${c.detail ? `<div class="small">${esc(c.detail)}</div>` : ""}
      ${c.fix ? `<div class="small fix">👉 ${esc(c.fix)}</div>` : ""}</div></div>`;
    const checks = this._security;
    if (!checks && !this._busy.security) { this._busy.security = true; setTimeout(() => this._loadSecurity(), 0); }
    const reports = (d.abuse_reports || []).slice().reverse();
    return `<div class="toolbar"><button id="rerunsec" ${this._busy.security ? "disabled" : ""}>${this._busy.security ? "Checking…" : "Run checks again"}</button>
        <button id="sendsummary" ${this._busy.summary ? "disabled" : ""}>${this._busy.summary ? "Sending…" : "Send weekly summary now"}</button>
        ${this._summarySent ? `<span class="muted small" style="align-self:center">Sent ${ago(this._summarySent)}. Check your notifications.</span>` : ""}</div>
      ${checks ? checks.map(item).join("") : `<div class="muted">Checking…</div>`}
      <div class="card" style="margin-top:12px"><div class="ct">Open ports on your internet connection</div>
        <p class="small muted">Asks api.ipify.org for your public IP, then looks it up on Shodan InternetDB (what internet scanners have seen open). Only runs when you press the button.</p>
        ${this._exposure ? item(this._exposure) : ""}
        <button id="exposure" ${this._busy.exposure ? "disabled" : ""}>${this._busy.exposure ? "Checking…" : this._exposure ? "Check again" : "Check open ports"}</button>
      </div>
      <div class="card" style="margin-top:12px"><div class="ct">AbuseIPDB reports ${d.abuse_reporting ? `<span class="b ok">on</span>` : `<span class="b">off</span>`}</div>
        ${d.abuse_reporting ? "" : `<p class="small muted">Turn on "Report banned attackers to AbuseIPDB" in the integration options (needs a free API key) so your bans warn other people too.</p>`}
        ${reports.length ? `<div class="tablewrap"><table class="list"><thead><tr><th>When</th><th>IP</th><th>Result</th><th>Sent</th></tr></thead><tbody>
          ${reports.slice(0, 100).map((r) => `<tr data-ip="${esc(r.ip)}"><td class="nowrap">${esc(fmtTime(r.ts))}</td><td><code>${esc(r.ip)}</code></td>
            <td>${r.ok ? `✅ reported${r.score != null ? ` · score now ${esc(r.score)}%` : ""}` : `<span class="badt">❌ ${esc(r.error)}</span>`}</td>
            <td class="small">categories ${esc((r.categories || []).join(", "))}<div class="muted">${esc(r.comment)}</div></td></tr>`).join("")}
        </tbody></table></div>` : `<div class="muted small">No reports sent yet.</div>`}
      </div>`;
  }

  _success(d) {
    const groups = {};
    for (const [ip, r] of Object.entries(d.successes)) {
      const n = d.nets?.[ip] || r.net;
      const priv = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1|fd|fe80|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/i.test(ip);
      const key = n ? "AS" + n.asn : priv ? "local" : "unknown";
      const g = groups[key] ||= { key, net: n, priv, ips: [], count: 0, last: 0, first: Infinity, devices: {}, users: new Set() };
      g.ips.push([ip, r]);
      g.count += r.count || 0;
      g.last = Math.max(g.last, r.last || 0);
      g.first = Math.min(g.first, r.first || Infinity);
      for (const [ua, c] of Object.entries(r.user_agents || { [r.user_agent || ""]: r.count || 1 })) {
        const k = shortUA(ua);
        g.devices[k] = (g.devices[k] || 0) + c;
      }
      for (const u of r.users || []) g.users.add(u);
    }
    const seen = d.networks_seen || {};
    const week = d.now - 7 * 86400;
    const rows = Object.values(groups).sort((a, b) => b.last - a.last);
    const open = this._openNets ||= new Set();
    return `<p class="muted">Where you (and your household) sign in from, grouped by network. Phones on mobile data change IP all the time, so one carrier can have dozens of addresses. A network you don't recognise is the thing to look at.</p>
      <div class="tablewrap"><table class="list"><thead><tr><th>Network</th><th>IPs</th><th>Sign-ins</th><th>Devices</th><th>Users</th><th>First</th><th>Last</th></tr></thead>
      <tbody>${rows.map((g) => {
        const isNew = g.net && (seen[g.key]?.first ?? g.first) >= week;
        const title = g.net ? `${flag(g.net.cc)} <b>${esc(g.net.name)}</b><div class="muted small">AS${esc(g.net.asn)}${g.net.cc ? " · registered in " + esc(g.net.cc) : ""}</div>`
          : g.priv ? `🏠 <b>Your local network</b>` : `<b>Unknown network</b><div class="muted small">${d.netdb?.loaded ? "not in the network database" : "network database not loaded"}</div>`;
        const ipRows = open.has(g.key) ? `<tr class="sub"><td colspan="7"><table class="kv small">${g.ips.sort((a, b) => b[1].last - a[1].last).map(([ip, r]) => `<tr><td><code>${esc(ip)}</code></td><td>${esc(r.count)} sign-in(s) · last ${esc(fmtTime(r.last))} · ${esc(shortUA(r.user_agent))}${(r.users || []).length ? " · " + esc(r.users.join(", ")) : ""}</td></tr>`).join("")}</table></td></tr>` : "";
        return `<tr class="grp" data-grp="${esc(g.key)}"><td>${open.has(g.key) ? "▾" : "▸"} ${title} ${isNew ? `<span class="b warn">new this week</span>` : ""}</td>
          <td class="num">${esc(g.ips.length)}</td><td class="num">${esc(g.count)}</td>
          <td class="small">${top(g.devices, 4).map(([k, n]) => `<div>${esc(k)} <span class="muted">×${esc(n)}</span></div>`).join("")}</td>
          <td class="small">${esc([...g.users].join(", ") || "—")}</td>
          <td class="nowrap small">${esc(fmtTime(g.first))}</td><td class="nowrap small">${ago(g.last, d.now)}</td></tr>${ipRows}`;
      }).join("") || `<tr><td colspan="7" class="muted">None recorded since install.</td></tr>`}</tbody></table></div>
      <p class="small muted">Click a network to see its addresses. Users are matched from Home Assistant's sign-in tokens, so older entries may not have one.</p>`;
  }

  _recordDetail(r, x) {
    const kv = (k, v) => (v === undefined || v === null || v === "" ? "" : `<tr><td>${k}</td><td>${v}</td></tr>`);
    return `
      <div class="ct">Activity</div>
      <table class="kv">
        ${kv("Failed attempts", esc(r.count))}${kv("First seen", esc(fmtTime(r.first_seen)))}${kv("Last seen", esc(fmtTime(r.last_seen)))}
        ${kv("Times banned", esc(r.ban_count))}${kv("Successful logins", esc(x.success?.count || 0))}
        ${kv("Methods", esc(top(r.methods).map(([k, n]) => `${k}×${n}`).join(", ")))}
      </table>
      <div class="ct">What they tried</div>
      ${top(r.categories).map(([k, n]) => `<div>${esc(k)} <span class="muted">×${esc(n)}</span></div>`).join("")}
      ${Object.keys(r.usernames || {}).length ? `<div class="ct">Usernames</div><div>${top(r.usernames, 50).map(([k, n]) => `<code class="chip">${esc(k)} ×${esc(n)}</code>`).join(" ")}</div>` : ""}
      ${Object.keys(r.passwords || {}).length ? `<div class="ct">Passwords</div><div>${top(r.passwords, 50).map(([k, n]) => `<code class="chip">${esc(k)} ×${esc(n)}</code>`).join(" ")}</div>` : ""}
      <div class="ct">User agents</div>${top(r.user_agents, 10).map(([k, n]) => `<div class="small"><code>${esc(k || "(none)")}</code> ×${esc(n)}</div>`).join("")}
      <div class="ct">URLs requested</div>${top(r.paths, 40).map(([k, n]) => `<div class="small"><code class="path">${esc(k)}</code> ×${esc(n)}</div>`).join("")}
    `;
  }

  _drawer(d) {
    if (!this._selected) return "";
    const x = this._detail;
    const ip = this._selected;
    if (!x) return `<div class="drawer"><div class="dh"><b>${esc(ip)}</b><button id="close">✕</button></div><div class="muted">Loading…</div></div>`;
    const r = x.record || {};
    const pb = x.preblock;
    const en = r.enrichment || pb?.enrichment || {};
    const g = en.geo || {};
    const sh = en.shodan;
    const ab = en.abuse;
    const ban = x.ban;
    const kv = (k, v) => (v === undefined || v === null || v === "" ? "" : `<tr><td>${k}</td><td>${v}</td></tr>`);
    const yes = (v) => (v ? "yes" : "no");
    const ipq = encodeURIComponent(ip);
    const events = [...(x.events || [])].reverse();
    return `<div class="drawer">
      <div class="dh"><div><b class="big"><code>${esc(ip)}</code></b> ${flag(g.countryCode)}
        <div class="muted">${esc(en.rdns || "no reverse DNS")}${en.rdns_confirmed === false ? " (rDNS not forward-confirmed — may be spoofed)" : ""}</div></div>
        <button id="close">✕</button></div>

      <div class="actions">
        ${ban ? `<button data-unban="${esc(ip)}">Unban</button>` : `
          <button data-ban="${esc(ip)}" data-min="60">Ban 1h</button>
          <button data-ban="${esc(ip)}" data-min="1440">Ban 24h</button>
          <button data-ban="${esc(ip)}" data-min="10080">Ban 7d</button>
          <button class="danger" data-ban="${esc(ip)}" data-perm="1">Ban forever</button>`}
        <button data-enrich="${esc(ip)}">Refresh lookup</button>
        ${x.net && !d.netblocks?.["AS" + x.net.asn] && !x.success ? `<button class="danger" data-blocknet="${esc(x.net.asn)}" data-netname="${esc(x.net.name)}">Block network: ${esc(x.net.name)}</button>` : ""}
      </div>
      ${x.net ? `<div class="small">🌐 Network: <b>${esc(x.net.name)}</b> · AS${esc(x.net.asn)}${x.net.cc ? " · registered in " + esc(x.net.cc) : ""}${d.netblocks?.["AS" + x.net.asn] ? ` <span class="b bad">network blocked</span>` : ""}</div>` : ""}
      ${ban ? `<div class="alert bad">⛔ Banned: ${esc(ban.reason)} — ${ban.expires ? "until " + esc(fmtTime(ban.expires)) : "permanently"}${ban.enforced ? "" : " — <b>NOT enforced</b> (see setup)"}</div>` : ""}
      ${x.whitelisted ? `<div class="alert ok">Whitelisted: ${esc(x.whitelisted)}</div>` : ""}
      ${pb ? `<div class="alert bad">🚫 Pre-blocked ${esc(pb.count)} request(s): ${esc(pb.reason)} · last ${ago(pb.last, d.now)}</div>` : ""}
      ${(x.reports || []).filter((r) => r.ok).length ? `<div class="alert ok">📣 Reported to AbuseIPDB ${esc(fmtTime(x.reports.filter((r) => r.ok).slice(-1)[0].ts))}</div>` : ""}
      ${x.lists?.lists?.length ? `<div class="alert">Listed on: ${x.lists.lists.map((l) => `<span class="b bad">${esc(l)}</span>`).join(" ")}</div>` : ""}
      ${r.likely_own_device ? `<div class="alert ok">This IP used a Home Assistant app user agent — it may be one of your own devices with an expired token.</div>` : ""}

      <div class="ct">Where</div>
      <table class="kv">
        ${kv("Location", esc([g.district, g.city, g.regionName, g.zip, g.country, g.continent].filter(Boolean).join(", ")))}
        ${kv("Coordinates", g.lat != null ? `<a target="_blank" rel="noreferrer" href="https://www.openstreetmap.org/?mlat=${esc(g.lat)}&mlon=${esc(g.lon)}#map=8/${esc(g.lat)}/${esc(g.lon)}">${esc(g.lat)}, ${esc(g.lon)} 🗺️</a> <span class="muted small">(city-level, approximate)</span>` : "")}
        ${kv("Timezone", esc(g.timezone))}
        ${kv("ISP", esc(g.isp))}${kv("Organisation", esc(g.org))}${kv("ASN", esc(g.as))}${kv("AS name", esc(g.asname))}
        ${g.country ? kv("Datacenter / hosting", yes(g.hosting)) + kv("Proxy / VPN / Tor", yes(g.proxy)) + kv("Mobile network", yes(g.mobile)) : ""}
      </table>

      ${ab ? `<div class="ct">AbuseIPDB</div><table class="kv">
        ${kv("Abuse confidence", `<b class="${ab.score >= 50 ? "badt" : ""}">${esc(ab.score)}%</b>`)}${kv("Reports (90d)", esc(ab.total_reports))}
        ${kv("Distinct reporters", esc(ab.distinct_reporters))}${kv("Last reported", esc(ab.last_reported))}
        ${kv("Usage type", esc(ab.usage_type))}${kv("Domain", esc(ab.domain))}${kv("Tor exit", yes(ab.is_tor))}</table>` : ""}

      ${sh ? `<div class="ct">Shodan InternetDB <span class="muted small">(what this attacker's own machine exposes)</span></div><table class="kv">
        ${kv("Open ports", esc((sh.ports || []).join(", ") || "none known"))}
        ${kv("Tags", (sh.tags || []).map((t) => `<span class="b">${esc(t)}</span>`).join(" "))}
        ${kv("Hostnames", esc((sh.hostnames || []).join(", ")))}
        ${kv("Software", esc((sh.cpes || []).slice(0, 8).join(", ")))}
        ${kv("Known CVEs", esc((sh.vulns || []).slice(0, 12).join(", ")))}</table>` : ""}

      ${pb ? `<div class="ct">Pre-blocked requests</div>${top(pb.paths, 15).map(([k, n]) => `<div class="small"><code class="path">${esc(k)}</code> ×${esc(n)}</div>`).join("")}
        ${top(pb.user_agents, 5).map(([k, n]) => `<div class="small muted"><code>${esc(k || "(no user agent)")}</code> ×${esc(n)}</div>`).join("")}` : ""}
      ${x.record ? this._recordDetail(r, x) : ""}

      <div class="ct">Investigate elsewhere</div>
      <div class="links">
        <a target="_blank" rel="noreferrer" href="https://www.abuseipdb.com/check/${ipq}">AbuseIPDB</a>
        <a target="_blank" rel="noreferrer" href="https://www.shodan.io/host/${ipq}">Shodan</a>
        <a target="_blank" rel="noreferrer" href="https://viz.greynoise.io/ip/${ipq}">GreyNoise</a>
        <a target="_blank" rel="noreferrer" href="https://www.virustotal.com/gui/ip-address/${ipq}">VirusTotal</a>
        <a target="_blank" rel="noreferrer" href="https://ipinfo.io/${ipq}">ipinfo</a>
        <a target="_blank" rel="noreferrer" href="https://bgp.he.net/ip/${ipq}">BGP (HE)</a>
      </div>

      <div class="ct">Every request (${events.length})</div>
      ${events.map((e) => `<details class="ev"><summary><span class="sev ${sevClass(e.classification?.severity)}"></span>
          <span class="nowrap">${esc(fmtTime(e.ts))}</span> · <code>${esc(e.method)} ${esc(e.path.slice(0, 90))}</code>
          ${e.username ? ` · 👤 <code>${esc(e.username)}</code>` : ""}${e.password ? ` 🔑 <code>${esc(e.password)}</code>` : ""}${e.action ? ` · <b>${esc(e.action)}</b>` : ""}</summary>
        <table class="kv">
          ${kv("Category", esc(e.classification?.label) + ` (severity ${esc(e.classification?.severity)}/5)`)}
          ${kv("Why", esc((e.classification?.descriptions || []).join(" ")))}
          ${kv("Source", esc(e.source))}${kv("Full URL", `<code class="path">${esc(e.scheme)}://${esc(e.host)}${esc(e.path)}</code>`)}
          ${kv("HTTP", esc(e.http_version))}${kv("Referer", esc(e.referer))}${kv("X-Forwarded-For", esc(e.forwarded_for))}
          ${kv("Password", e.password_reason === "hidden_real_username" ? "<span class='badt'>hidden — this username exists in your HA</span>" : esc(e.password_reason))}
        </table>
        <div class="small muted">Headers</div>
        <table class="kv small">${Object.entries(e.headers || {}).map(([k, v]) => `<tr><td>${esc(k)}</td><td><code>${esc(v)}</code></td></tr>`).join("")}</table>
      </details>`).join("")}
    </div>`;
  }

  _render() {
    const d = this._data;
    const s = d?.summary;
    const tabs = [["attackers", "Attackers"], ["feed", "Live feed"], ["creds", "Credentials & stats"], ["bans", "Bans"], ["preblocked", "Pre-blocked"], ["networks", "Networks"], ["map", "Map"], ["security", "Security check"], ["success", "Your sign-ins"]];
    let body = "";
    if (this._error) body = `<div class="alert bad">${esc(this._error)}</div>`;
    else if (!d) body = `<div class="muted">Loading…</div>`;
    else {
      body = `
        ${this._setupBanner(s)}
        ${this._tiles(s, d)}
        ${this._chart(d)}
        <div class="tabs">${tabs.map(([k, l]) => `<button class="tab ${this._tab === k ? "on" : ""}" data-tab="${k}">${l}</button>`).join("")}</div>
        <div class="tabbody">${
          this._tab === "attackers" ? this._attackers(d) :
          this._tab === "feed" ? this._feed(d) :
          this._tab === "creds" ? this._creds(d) :
          this._tab === "bans" ? this._bans(d) :
          this._tab === "preblocked" ? this._preblocked(d) :
          this._tab === "networks" ? this._networks(d) :
          this._tab === "map" ? this._map(d) :
          this._tab === "security" ? this._securityView(d) : this._success(d)}</div>`;
    }

    const focusFilter = this.shadowRoot.activeElement?.id === "filter";
    const caret = focusFilter ? this.shadowRoot.activeElement.selectionStart : null;
    const drawerScroll = this.shadowRoot.querySelector(".drawer")?.scrollTop;
    const openDetails = [...this.shadowRoot.querySelectorAll("details.ev")].map((el) => el.open);
    const manualVal = this.shadowRoot.getElementById("manualip")?.value;

    this.shadowRoot.innerHTML = `<style>${STYLE}</style>
      <div class="top">
        <ha-menu-button></ha-menu-button>
        <div class="title">🛡️ Login Analyser</div>
        <div class="muted small">${d ? "updated " + new Date().toLocaleTimeString() : ""}</div>
        <button id="refresh">Refresh</button>
      </div>
      <div class="layout ${this._selected ? "withdrawer" : ""}"><div class="main">${body}</div>${d ? this._drawer(d) : ""}</div>`;

    const mb = this.shadowRoot.querySelector("ha-menu-button");
    if (mb) { mb.hass = this._hass; mb.narrow = this._narrow; }

    if (focusFilter) {
      const el = this.shadowRoot.getElementById("filter");
      el.focus();
      el.setSelectionRange(caret, caret);
    }
    const dr = this.shadowRoot.querySelector(".drawer");
    if (dr && drawerScroll) dr.scrollTop = drawerScroll;
    this.shadowRoot.querySelectorAll("details.ev").forEach((el, i) => { if (openDetails[i]) el.open = true; });
    const mi = this.shadowRoot.getElementById("manualip");
    if (mi && manualVal) mi.value = manualVal;
    this._bind();
  }

  _bind() {
    const $ = (sel) => this.shadowRoot.querySelector(sel);
    const $$ = (sel) => this.shadowRoot.querySelectorAll(sel);
    $("#refresh")?.addEventListener("click", () => { if (this._tab === "security") this._security = null; this._load(); });
    $("#enableblocking")?.addEventListener("click", () => this._enableBlocking());
    $("#promotehttp")?.addEventListener("click", () => this._promoteHttp());
    $("#refreshlists")?.addEventListener("click", (e) => { e.target.disabled = true; e.target.textContent = "Updating…"; this._action("refreshlists"); });
    $$(".tab").forEach((b) => b.addEventListener("click", () => { this._tab = b.dataset.tab; this._render(); }));
    $("#filter")?.addEventListener("input", (e) => { this._filter = e.target.value; this._render(); });
    $("#sort")?.addEventListener("change", (e) => { this._sort = e.target.value; this._render(); });
    $$(".dot[data-ip]").forEach((el) => el.addEventListener("click", () => this._open(el.getAttribute("data-ip"))));
    $("#rerunsec")?.addEventListener("click", () => this._loadSecurity());
    $("#exposure")?.addEventListener("click", () => this._loadExposure());
    $("#sendsummary")?.addEventListener("click", () => this._sendSummary());
    $$("[data-blocknet]").forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); this._blockNetwork(Number(b.dataset.blocknet), null, b.dataset.netname); }));
    $$("[data-unblocknet]").forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); this._action("unblocknet", b.dataset.unblocknet); }));
    $$("tr[data-netip]").forEach((tr) => tr.addEventListener("click", (ev) => { if (!ev.target.closest("button")) this._open(tr.dataset.netip); }));
    $$("tr[data-grp]").forEach((tr) => tr.addEventListener("click", () => {
      const k = tr.dataset.grp;
      this._openNets.has(k) ? this._openNets.delete(k) : this._openNets.add(k);
      this._render();
    }));
    $$("tr[data-ip]").forEach((tr) => tr.addEventListener("click", (ev) => {
      if (ev.target.closest("button")) return;
      this._open(tr.dataset.ip);
    }));
    $("#close")?.addEventListener("click", () => { this._selected = null; this._detail = null; this._render(); });
    $$("[data-ban]").forEach((b) => b.addEventListener("click", () => {
      const perm = !!b.dataset.perm;
      if (perm && !confirm(`Permanently ban ${b.dataset.ban}?`)) return;
      this._action("ban", b.dataset.ban, perm ? { permanent: true, reason: "Manual permanent ban" } : { minutes: Number(b.dataset.min), reason: "Manual ban" });
    }));
    $$("[data-unban]").forEach((b) => b.addEventListener("click", (ev) => { ev.stopPropagation(); this._action("unban", b.dataset.unban); }));
    $$("[data-enrich]").forEach((b) => b.addEventListener("click", () => this._action("enrich", b.dataset.enrich)));
    const manual = (perm) => {
      const ip = $("#manualip").value.trim();
      if (!ip) return;
      this._action("ban", ip, perm ? { permanent: true, reason: "Manual permanent ban" } : { minutes: 1440, reason: "Manual ban" });
    };
    $("#manualban")?.addEventListener("click", () => manual(false));
    $("#manualperm")?.addEventListener("click", () => manual(true));
  }
}

const STYLE = `
:host { display:block; height:100%; background: var(--primary-background-color); color: var(--primary-text-color);
  font-family: var(--ha-font-family-body, Roboto, sans-serif); --bad:#d93025; --warn:#e8a200; --ok:#1e8e3e;
  --prebar: color-mix(in srgb, var(--secondary-text-color) 45%, transparent); }
.top { display:flex; align-items:center; gap:12px; height:56px; padding:0 12px; background: var(--app-header-background-color, var(--primary-color));
  color: var(--app-header-text-color, #fff); position:sticky; top:0; z-index:3; }
.top .title { font-size:20px; flex:1; }
.top .muted { color: inherit; opacity:.8; }
.top button { background: rgba(255,255,255,.15); color:inherit; border:1px solid rgba(255,255,255,.4); }
.layout { display:flex; height: calc(100% - 56px); }
.main { flex:1; overflow:auto; padding:16px; min-width:0; }
.drawer { width: 520px; max-width: 100%; overflow:auto; padding:16px; border-left:1px solid var(--divider-color);
  background: var(--card-background-color); box-sizing:border-box; }
@media (max-width: 1000px) { .layout.withdrawer .main { display:none; } .drawer { width:100%; border:0; } }
.dh { display:flex; justify-content:space-between; align-items:flex-start; gap:8px; margin-bottom:8px; }
.big { font-size:20px; }
.tiles { display:grid; grid-template-columns: repeat(auto-fit, minmax(140px,1fr)); gap:12px; margin-bottom:12px; }
.tile, .card { background: var(--card-background-color); border-radius: var(--ha-card-border-radius, 12px); padding:14px;
  box-shadow: var(--ha-card-box-shadow, none); border:1px solid var(--divider-color); }
.tile .n { font-size:28px; font-weight:500; }
.tile .l, .muted { color: var(--secondary-text-color); }
.small { font-size:12px; }
.ct { font-weight:500; margin:14px 0 6px; }
.card .ct { margin-top:0; }
.chart { display:flex; align-items:flex-end; gap:1px; height:90px; }
.bar { flex:1; height:100%; display:flex; align-items:flex-end; }
.bar { flex-direction:column; justify-content:flex-end; }
.bar > div { width:100%; background: var(--primary-color); min-height:0; }
.bar > div.pre { background: var(--prebar); }
.axis { display:flex; justify-content:space-between; font-size:11px; color: var(--secondary-text-color); margin-top:4px; }
.tabs { display:flex; gap:4px; margin:16px 0 8px; flex-wrap:wrap; }
.tab { background:none; border:none; border-bottom:2px solid transparent; border-radius:0; padding:8px 12px; color: var(--secondary-text-color); }
.tab.on { color: var(--primary-color); border-bottom-color: var(--primary-color); }
.toolbar { display:flex; gap:8px; margin-bottom:8px; flex-wrap:wrap; }
input, select { padding:8px; border-radius:8px; border:1px solid var(--divider-color); background: var(--card-background-color);
  color: var(--primary-text-color); font:inherit; }
#filter { flex:1; min-width:200px; }
button { padding:6px 12px; border-radius:8px; border:1px solid var(--divider-color); background: var(--card-background-color);
  color: var(--primary-text-color); cursor:pointer; font:inherit; }
button:hover { border-color: var(--primary-color); }
button.danger { border-color: var(--bad); color: var(--bad); }
.actions { display:flex; gap:6px; flex-wrap:wrap; margin: 8px 0; }
.tablewrap { overflow-x:auto; }
table.list { width:100%; border-collapse:collapse; background: var(--card-background-color); border-radius:12px; overflow:hidden; }
table.list th { text-align:left; font-weight:500; font-size:12px; color: var(--secondary-text-color); padding:8px; border-bottom:1px solid var(--divider-color); }
table.list td { padding:8px; border-bottom:1px solid var(--divider-color); vertical-align:top; font-size:14px; }
table.list tbody tr { cursor:pointer; }
table.list tbody tr:hover, tr.sel { background: var(--secondary-background-color); }
table.kv { border-collapse:collapse; width:100%; }
table.kv td { padding:3px 6px; vertical-align:top; border-bottom:1px solid var(--divider-color); word-break:break-word; }
table.kv td:first-child { color: var(--secondary-text-color); width:38%; }
.num { text-align:right; font-variant-numeric: tabular-nums; }
.nowrap { white-space:nowrap; }
code { font-family: var(--ha-font-family-code, monospace); font-size:12.5px; word-break: break-all; }
code.path { color: var(--primary-text-color); }
.ua { max-width:420px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.chip { display:inline-block; background: var(--secondary-background-color); padding:2px 6px; border-radius:6px; margin:2px; }
.b { display:inline-block; font-size:11px; padding:1px 6px; border-radius:10px; margin:2px 2px 0 0; background: var(--secondary-background-color); }
.b.warn { background: color-mix(in srgb, var(--warn) 22%, transparent); }
.b.bad { background: color-mix(in srgb, var(--bad) 22%, transparent); }
.b.ok { background: color-mix(in srgb, var(--ok) 22%, transparent); }
.badt { color: var(--bad); }
.sev { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; vertical-align:middle; }
.sev1 { background: var(--secondary-text-color); } .sev3 { background: var(--warn); } .sev4 { background:#f26b00; } .sev5 { background: var(--bad); }
.alert { padding:10px 12px; border-radius:10px; margin:8px 0; background: color-mix(in srgb, var(--warn) 18%, transparent); }
.alert.bad { background: color-mix(in srgb, var(--bad) 16%, transparent); }
.alert.ok { background: color-mix(in srgb, var(--ok) 16%, transparent); }
.row { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:12px; }
.half { flex:1; min-width:260px; }
.links a { margin-right:10px; color: var(--primary-color); }
.hbar { height:8px; border-radius:4px; background: var(--primary-color); opacity:.7; }
tr.sub td { background: var(--secondary-background-color); cursor:default; }
svg.map { width:100%; height:auto; display:block; }
svg.map .dot { cursor:pointer; opacity:.85; }
svg.map .dot:hover { opacity:1; }
.legend { display:flex; flex-wrap:wrap; gap:12px; margin-top:6px; align-items:center; }
.legend i { display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:4px; vertical-align:middle; }
.legend i.ring { border:1.5px solid var(--primary-text-color); background:none; width:7px; height:7px; }
.legend i.sq { border-radius:1px; background: var(--primary-color); }
.check { display:flex; gap:10px; padding:10px 12px; border-radius:10px; margin:6px 0; background: var(--card-background-color); border:1px solid var(--divider-color); }
.check.bad { border-color: var(--bad); background: color-mix(in srgb, var(--bad) 8%, var(--card-background-color)); }
.check.warn { border-color: var(--warn); }
.check .ci { font-size:18px; }
.check .ctitle { font-weight:500; margin-bottom:2px; }
.check .fix { margin-top:4px; }
button[disabled] { opacity:.6; cursor:default; }
details.ev { border-bottom:1px solid var(--divider-color); padding:6px 0; }
details.ev summary { cursor:pointer; font-size:13px; }
details.ev table { margin-top:6px; }
`;

customElements.define("login-analyser-panel", LoginAnalyserPanel);
