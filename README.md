# Login Analyser for Home Assistant

A custom integration that logs every failed login and unauthorised request to Home Assistant, works out where each one came from and what it was after, and blocks attackers the way fail2ban does.

## What you get

**For every failed attempt**
- Time, IP, reverse DNS, and whether that reverse DNS checks out going the other way
- Method, full URL, host, scheme, HTTP version, referer, `X-Forwarded-For`, user agent, and all request headers (auth tokens and cookies are redacted)
- **Username tried** (from the login form or HTTP Basic auth)
- **Password tried**, but *only* when the username does not exist in your HA. An attacker trying `admin / 123456` gets recorded. If you mistype your own password, it is never stored.
- An alert when an attacker uses one of your **real** usernames
- What the attempt was: HA login brute force, token abuse, REST API probe, WordPress/Joomla/phpMyAdmin scanner, `.env`/git secrets hunt, router/IoT botnet exploit, Log4Shell, path traversal, command injection, known scanner tools, and so on. Each comes with a severity score.
- A flag when the request came from a **Home Assistant app**. That is usually your own phone with an expired token, so it is not banned straight away.
- Your own mistakes are labelled as such. A failed sign-in from an address that has signed in before is shown as "your device", at low severity, not as a brute-force attack.
- **Wrong two-step code.** Home Assistant only asks for the code after a correct username and password. A wrong code from an address that has never signed in is flagged at the highest severity, because it means someone has that password.
- An MCP client connecting (for example Claude's Home Assistant connector) is refused on its first request and then signs in with OAuth. That is shown as "MCP client connecting", not as an attack.

**For every attacking IP**
- Country, region, city, coordinates, timezone, ISP, organisation, ASN ([ip-api.com](https://ip-api.com), free, no key)
- Datacenter/VPS, proxy/VPN/Tor and mobile-network flags
- [Shodan InternetDB](https://internetdb.shodan.io): the attacker's own open ports, software, known CVEs, and tags like `compromised` or `scanner` (free, no key)
- Optional [AbuseIPDB](https://www.abuseipdb.com) abuse score and report count (needs a free API key)
- Every username, password, URL and user agent it tried, plus first seen, last seen, hit count and ban history
- One-click links to AbuseIPDB, Shodan, GreyNoise, VirusTotal, ipinfo and BGP lookup

**Blocking (works like fail2ban)**
- Bans an IP after *N* failures within *T* minutes (default: 3 in 60 min). Default ban length is 24 h.
- Bans requests that are never legitimate for HA straight away (WordPress, `.env`, router exploits and similar)
- Repeat offenders get longer bans (the time doubles each time), and the 3rd ban is permanent (you can change both)
- Bans expire on their own. HA's built-in bans never expire.
- Never bans LAN/private IPs, IPs you have whitelisted (IP or CIDR), or IPs that logged in successfully in the last 30 days
- Ban or unban from the panel, or with the `login_analyser.ban_ip` / `unban_ip` actions. Unbanning also removes the IP from `ip_bans.yaml`.

**Pre-emptive blocking (blocklists and countries, off until you turn it on)**
- Blocks known-bad IPs on their **first** request, before they can try a password. They get `403 Forbidden`.
- Public blocklists, downloaded and refreshed automatically (every 12 h by default):
  - [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1): hijacked and criminal networks, very few false positives. The safe choice.
  - [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), IPv4 and IPv6
  - [blocklist.de](https://www.blocklist.de): IPs reported by fail2ban users in the last 48 hours
  - [CINS Army](https://cinsscore.com/#list)
  - [Tor exit nodes](https://check.torproject.org/torbulkexitlist)
  - The [AbuseIPDB](https://www.abuseipdb.com) blacklist (needs your free API key; downloaded at most once a day to stay within the free plan)
- A country rule: **only allow** the countries you choose (for example just `CY, GB`), or **block** the countries you choose. Country ranges come from [ipdeny.com](https://www.ipdeny.com) and are refreshed weekly.
- Never blocked: LAN/private IPs, Tailscale/CGNAT (`100.64.0.0/10`), your whitelist, IPs that logged in successfully in the last 30 days, and webhooks (`/api/webhook/…`).
- If a list can't be downloaded, the last good copy is used. If a country has never been downloaded, the country rule lets everything through rather than locking you out.
- The **Pre-blocked** tab shows each blocked IP, why it was blocked, what it was after (secrets and `.env` files, WordPress, Laravel, exposed dev servers, AI API keys, exploit tools and so on), and where it is. The IP detail view shows which lists an IP is on, even for normal attackers.
- Turn it on under **Settings → Devices & services → Login Analyser → Configure → Pre-emptive blocking**.

**Networks (offline, no IP leaves your HA)**
- Every IP is matched to the company whose network it is on, using the free [iptoasn.com](https://iptoasn.com) database (public domain). It is downloaded once a week (about 11 MB) and every lookup happens on your Home Assistant.
- The **Networks** tab groups attackers by network. A handful of hosting companies usually send most of the traffic.
- **Block network** stops every address a company announces, including ones that are not on any blocklist yet. If you or your household have signed in from that network in the last 90 days, or you are using it right now, you are warned first. Unblock it on the same tab.
- You can also block a single range (CIDR) from the IP detail view.

**Your sign-ins**
- The **Your sign-ins** tab groups successful sign-ins by network (your home ISP, each mobile carrier, a VPN), with the devices, the Home Assistant user (matched from sign-in tokens), and when each network was first used. A phone on mobile data can use dozens of addresses; they show as one row.
- **New network alert:** when someone signs in from a network that has never been used to sign in before, you get a notification (and a push notification if you set a service) with the network, IP, user and device. If it was you on a new network, ignore it. If not, change the password and remove the session.

**Security check**
- A **Security check** tab that looks for weak spots and tells you how to fix each one:
  - administrators and users without two-step verification
  - attacks that used one of your real usernames
  - blocking not active, pre-emptive blocking off or a list failing to load
  - trusted networks that include public or very wide ranges, and old login methods such as `legacy_api_password`
  - trusted proxies that include public addresses (lets anyone fake their IP)
  - long-lived access tokens nobody has used for 90 days
  - logins from internet addresses seen for the first time this week, with their network
  - a wrong two-step code from an address that never signed in (someone has the password)
  - whether Nabu Casa remote access is on
- An optional **open ports** check: finds your public IP (api.ipify.org) and asks [Shodan InternetDB](https://internetdb.shodan.io) what scanners have seen open on it, for example a forwarded port 8123. It only runs when you press the button.

**Reporting to AbuseIPDB (optional)**
- With your AbuseIPDB key and **Report banned attackers to AbuseIPDB** turned on, every automatic ban is reported, so other people's blocklists learn about the attacker too.
- Each IP is reported at most once a day, and at most 200 reports a day (the free plan allows 1,000). Manual bans are not reported.
- What is sent: the attacker's IP, the category (brute force, web app attack, bad bot) and a short comment with the attack types, request paths (without query strings) and user agent. Never usernames, passwords, your hostname or your own address.
- The Security check tab lists every report and whether it worked.

**Paranoia console (optional)**
- If you protect your Macs, Windows PCs or WordPress sites with Paranoia, Login Analyser can join the same console. Create a site of kind *Home Assistant* in the console (that needs your authenticator code), then paste the console URL, site ID and secret under **Configure → Paranoia console**.
- **Shared bans.** Every IP that any enrolled computer, WordPress site or Home Assistant bans goes on the console's fleet blocklist. Login Analyser refuses those IPs on their first request, and its own bans go on the list for everyone else.
- **Protection levels.** Home Assistant follows the console's level, 1 Safe to 5 Paranoid. The level is a floor: Login Analyser uses whichever is stricter, your setting or the level, so it can only tighten things (fewer attempts before a ban, longer bans, more blocklists). Your whitelist, LAN and recent sign-ins are never blocked at any level.

  | Level | Ban after | Window | First ban | Permanent after | Blocklists added |
  |---|---|---|---|---|---|
  | 1 Safe | your setting | your setting | your setting | your setting | fleet list only |
  | 2 | 3 | 1 h | 24 h | 3 bans | FireHOL level 1 |
  | 3 | 3 | 2 h | 7 days | 2 bans | + Spamhaus DROP, blocklist.de |
  | 4 | 2 | 6 h | 30 days | 2 bans | + CINS Army |
  | 5 Paranoid | 1 | 24 h | 90 days | 1 ban | + Tor exit nodes |
- **Reporting.** Failed logins (with attack type, score, country and network), bans, sign-ins from new networks and Login Analyser's own errors (with tracebacks) are sent to the console, so they show up in its diagnostics next to your computers'. Passwords are never sent, and usernames only when they are not real users.
- **Signed both ways.** Every message is signed with the site secret (HMAC-SHA256) and replies older than 5 minutes or with a bad signature are ignored, so nobody in between can lower your level or slip addresses onto the list. Removing the console settings, or disabling the integration, sends a critical alert to the console first.
- The panel shows the current level, and the **Security check** tab shows whether the console is reachable. Run `login_analyser.paranoia_sync` to sync now.

**In Home Assistant**
- **Login Analyser** sidebar panel (admin only) with tiles, a 7-day chart of failed attempts and pre-blocked requests, and tabs for Attackers, Live feed, Credentials & stats, Bans, Pre-blocked, Networks, Map, Security check and Your sign-ins
- A world **map** of where attackers are (dot size = attempts, colour = severity, outlined = banned, squares = pre-blocked). Click a dot to see the IP's details.
- A **weekly summary** every Monday at 09:00: attempts compared with the week before, new bans, pre-blocked requests, top countries and usernames, what pre-blocked attackers were after, and anything that needs attention (real usernames tried, sign-ins from networks never used before). It arrives as a notification, and on your phone if you set a push service. Run `login_analyser.send_summary` to get one now
- Sensors: failed attempts (24h), attacking IPs (24h), active bans, last attacker (with location and ISP as attributes), last attempt time, top country, pre-blocked requests (24h)
- Events `login_analyser_attempt`, `login_analyser_ban` and `login_analyser_unban` to use in your own automations
- Replaces HA's vague "Login attempt failed" notification with a detailed one
- Optional push notification to your phone, at most one per IP per hour (bans always notify). Alerts to the Home Assistant app are sent as high priority, so Android delivers them even when the phone is idle. Each site only alerts the service set in its own options; leave it empty for no push messages

## Install

### One click (Marketplace / HACS)

[![Open your Home Assistant and add this repository to the Marketplace.](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=Rickkendall&repository=ha-login-analyser&category=integration)

1. Click the button above. Home Assistant opens and offers to add this repository. Then press **Download**.
   (Without the button: **Settings → Marketplace** (HACS on older versions) → ⋮ → **Custom repositories** → add `https://github.com/Rickkendall/ha-login-analyser` with category **Integration**, then download **Login Analyser**.)
2. Restart Home Assistant.
3. [![Add the Login Analyser integration.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=login_analyser)
   or go to **Settings → Devices & services → Add integration → Login Analyser**. Check the options (the defaults are sensible) and submit.
4. Open **Login Analyser** in the sidebar.
   - If it shows **Blocking is not active**, press **Enable blocking**. This sets `ip_ban_enabled: true` and `login_attempts_threshold: -1` in HA's HTTP server settings (since HA 2026.11 these live in **Settings → System → Network**, not `configuration.yaml`) and restarts HA. Afterwards, press **Keep these HTTP settings** within 5 minutes. If you don't, HA undoes the change by itself.
   - `-1` turns off HA's own "ban forever after N tries" rule, so Login Analyser decides who gets banned, for how long, and who is whitelisted.
5. Before you rely on the blocking, check the panel's **Successful logins** tab. If you sometimes log in from a fixed IP outside your home network (work, Tailscale `100.64.0.0/10`, etc.), add it to the whitelist in the integration's options.

Updates show up in Home Assistant like any other Marketplace integration.

### Manual install

Copy `custom_components/login_analyser` into `/config/custom_components/` (for example with the Studio Code Server app), restart, then carry on from step 3.

### If you lock yourself out

Unban yourself from any device that still works, either from the panel or by running the action `login_analyser.unban_ip`. Or, from the Terminal & SSH app:
```bash
ha core restart   # clears in-memory bans that are not permanent
```
To clear permanent bans, delete the IP's line from `/config/ip_bans.yaml` and restart.

## Development

The tests use [pytest-homeassistant-custom-component](https://github.com/MatthewFlamm/pytest-homeassistant-custom-component) and run on every push (GitHub Actions, together with HACS and hassfest validation):

```bash
pip install -r requirements_test.txt
pytest
```

## Notes

- **Most of what you see is automated scanners, not a person.** Bots crawl the whole IPv4 internet looking for WordPress, Joomla and router exploits. Your HA answers them with 401, and HA counts each 401 as a failed login. That is where those notifications come from.
- **Nabu Casa (Home Assistant Cloud) doesn't hide you.** It means you don't need to open a port on your router, but every `xxxx.ui.nabu.casa` address gets a security certificate, and certificates are listed in public logs that scanners read. Bots will still find it, and Home Assistant sees their real IPs through the Nabu Casa connection. To find out which way an attacker got in, open a request in the panel and look at **Full URL**: a `…ui.nabu.casa` address means Nabu Casa, your IP with `:8123` means a port is open on your router.
- Only a private connection such as Tailscale or WireGuard, or a reverse proxy with an allow-list, keeps scanners out completely. If you rarely need remote access, you can switch it off under Settings → Home Assistant Cloud → Remote access. Whatever you use, turn on **multi-factor authentication** for every user (Profile → Security).
- **Before you use "only allow these countries"**, think about what needs to reach Home Assistant from outside: your phone abroad (it stays allowed for 30 days after a successful login from that IP, but a new hotel or roaming IP will be blocked until you whitelist it or switch the rule off), and Alexa or Google Assistant if you link them without Nabu Casa. Webhooks are always let through. A country rule works on where an IP range is registered, which is usually, but not always, where the user is.
- HA's own security filter rejects some exploit requests (path traversal, SQL injection, `<script>` in the URL) with a 400 before any login check runs. Those are already blocked, so they never show up as failed logins or in this panel.
- Network names come from the offline iptoasn.com database, so your own sign-in addresses are never sent anywhere. "Registered in" is the country where the network's owner is registered, not necessarily where the machine is.
- Only the IP is sent to ip-api.com, Shodan and AbuseIPDB (plus the report comment described above, if reporting is on). Blocklists are downloaded from the sites listed above; country ranges from ipdeny.com. ip-api.com's free tier is plain HTTP and limited to 45 lookups a minute. Results are cached for 7 days.
- Captured passwords are stored in plain text in `/config/.storage/login_analyser.data`, together with the rest of the history. Turn off **Record passwords tried** if you don't want that.
- The integration hooks into HA's internal auth functions (`process_wrong_login` and the login form step). A future HA update could break the hook. If it does, the integration logs an error and HA's own login keeps working as normal.
