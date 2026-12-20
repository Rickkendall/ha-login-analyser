"""Constants for Login Analyser."""

from typing import Final

DOMAIN: Final = "login_analyser"
VERSION: Final = "1.3.0"
STORAGE_KEY: Final = "login_analyser.data"
STORAGE_VERSION: Final = 1

PANEL_URL: Final = "login-analyser"
PANEL_STATIC_URL: Final = "/login_analyser_static"
PANEL_COMPONENT: Final = "login-analyser-panel"

EVENT_ATTEMPT: Final = "login_analyser_attempt"
EVENT_BAN: Final = "login_analyser_ban"
EVENT_UNBAN: Final = "login_analyser_unban"
SIGNAL_UPDATE: Final = "login_analyser_update"

NOTIFICATION_ID: Final = "login_analyser"
BUILTIN_LOGIN_NOTIFICATION: Final = "http-login"

# Options
CONF_BAN_ENABLED: Final = "ban_enabled"
CONF_MAX_ATTEMPTS: Final = "max_attempts"
CONF_FIND_TIME: Final = "find_time_minutes"
CONF_BAN_TIME: Final = "ban_time_minutes"
CONF_ESCALATE: Final = "escalate_repeat_offenders"
CONF_PERMANENT_AFTER: Final = "permanent_after_bans"
CONF_INSTANT_BAN_PROBES: Final = "instant_ban_probes"
CONF_WHITELIST: Final = "whitelist"
CONF_WHITELIST_PRIVATE: Final = "whitelist_private"
CONF_WHITELIST_SUCCESS: Final = "whitelist_successful_logins"
CONF_CAPTURE_PASSWORDS: Final = "capture_passwords"
CONF_GEOIP: Final = "geoip_lookup"
CONF_SHODAN: Final = "shodan_internetdb"
CONF_ABUSEIPDB_KEY: Final = "abuseipdb_api_key"
CONF_NOTIFY_SERVICE: Final = "notify_service"
CONF_REPLACE_NOTIFICATION: Final = "replace_builtin_notification"
CONF_RETENTION_DAYS: Final = "retention_days"
CONF_BLOCKLISTS: Final = "blocklists"
CONF_COUNTRY_MODE: Final = "country_mode"
CONF_COUNTRIES: Final = "countries"
CONF_LIST_REFRESH_HOURS: Final = "list_refresh_hours"
CONF_ABUSEIPDB_REPORT: Final = "abuseipdb_report"
CONF_WEEKLY_SUMMARY: Final = "weekly_summary"
CONF_NETWORK_LOOKUP: Final = "network_lookup"
CONF_NEW_NETWORK_ALERT: Final = "new_network_alert"
CONF_PARANOIA_URL: Final = "paranoia_console_url"
CONF_PARANOIA_SITE_ID: Final = "paranoia_site_id"
CONF_PARANOIA_SECRET: Final = "paranoia_secret"

COUNTRY_MODE_OFF: Final = "off"
COUNTRY_MODE_ALLOW: Final = "allow"
COUNTRY_MODE_BLOCK: Final = "block"

SECTION_PREFILTER: Final = "pre_emptive_blocking"
SECTION_PARANOIA: Final = "paranoia_console"

DEFAULTS: Final = {
    CONF_BAN_ENABLED: True,
    CONF_MAX_ATTEMPTS: 3,
    CONF_FIND_TIME: 60,
    CONF_BAN_TIME: 1440,  # 24h
    CONF_ESCALATE: True,
    CONF_PERMANENT_AFTER: 3,
    CONF_INSTANT_BAN_PROBES: True,
    CONF_WHITELIST: "",
    CONF_WHITELIST_PRIVATE: True,
    CONF_WHITELIST_SUCCESS: True,
    CONF_CAPTURE_PASSWORDS: True,
    CONF_GEOIP: True,
    CONF_SHODAN: True,
    CONF_ABUSEIPDB_KEY: "",
    CONF_NOTIFY_SERVICE: "",
    CONF_REPLACE_NOTIFICATION: True,
    CONF_RETENTION_DAYS: 90,
    # Pre-emptive blocking is off until you choose lists / countries.
    CONF_BLOCKLISTS: [],
    CONF_COUNTRY_MODE: COUNTRY_MODE_OFF,
    CONF_COUNTRIES: "",
    CONF_LIST_REFRESH_HOURS: 12,
    CONF_ABUSEIPDB_REPORT: False,
    CONF_WEEKLY_SUMMARY: True,
    CONF_NETWORK_LOOKUP: True,
    CONF_NEW_NETWORK_ALERT: True,
    # Paranoia console (off until you enrol)
    CONF_PARANOIA_URL: "",
    CONF_PARANOIA_SITE_ID: "",
    CONF_PARANOIA_SECRET: "",
}

PREFILTER_KEYS: Final = (CONF_BLOCKLISTS, CONF_COUNTRY_MODE, CONF_COUNTRIES, CONF_LIST_REFRESH_HOURS)
PARANOIA_KEYS: Final = (CONF_PARANOIA_URL, CONF_PARANOIA_SITE_ID, CONF_PARANOIA_SECRET)

MAX_EVENTS: Final = 10000
MAX_EVENTS_PER_IP: Final = 500
