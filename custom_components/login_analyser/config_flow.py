"""Config flow for Login Analyser."""

from __future__ import annotations

from typing import Any

try:
    import probatio as vol
except ImportError:  # pragma: no cover
    import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.core import callback
from homeassistant.data_entry_flow import section
from homeassistant.helpers import selector

from .const import (
    CONF_ABUSEIPDB_KEY,
    CONF_ABUSEIPDB_REPORT,
    CONF_BAN_ENABLED,
    CONF_BAN_TIME,
    CONF_BLOCKLISTS,
    CONF_CAPTURE_PASSWORDS,
    CONF_COUNTRIES,
    CONF_COUNTRY_MODE,
    CONF_ESCALATE,
    CONF_FIND_TIME,
    CONF_GEOIP,
    CONF_INSTANT_BAN_PROBES,
    CONF_LIST_REFRESH_HOURS,
    CONF_MAX_ATTEMPTS,
    CONF_NETWORK_LOOKUP,
    CONF_NEW_NETWORK_ALERT,
    CONF_NOTIFY_SERVICE,
    CONF_PARANOIA_SECRET,
    CONF_PARANOIA_SITE_ID,
    CONF_PARANOIA_URL,
    CONF_PERMANENT_AFTER,
    CONF_REPLACE_NOTIFICATION,
    CONF_RETENTION_DAYS,
    CONF_SHODAN,
    CONF_WEEKLY_SUMMARY,
    CONF_WHITELIST,
    CONF_WHITELIST_PRIVATE,
    CONF_WHITELIST_SUCCESS,
    COUNTRY_MODE_ALLOW,
    COUNTRY_MODE_BLOCK,
    COUNTRY_MODE_OFF,
    DEFAULTS,
    DOMAIN,
    PARANOIA_KEYS,
    PREFILTER_KEYS,
    SECTION_PARANOIA,
    SECTION_PREFILTER,
)
from .paranoia import SECRET_RE, validate_console_url
from .prefilter import SOURCES, parse_countries


def _num(lo: int, hi: int, unit: str | None = None) -> selector.NumberSelector:
    extra = {"unit_of_measurement": unit} if unit else {}
    return selector.NumberSelector(
        selector.NumberSelectorConfig(min=lo, max=hi, step=1, mode=selector.NumberSelectorMode.BOX, **extra)
    )


def _schema(cur: dict[str, Any]) -> vol.Schema:
    def d(k: str) -> Any:
        return cur.get(k, DEFAULTS[k])

    return vol.Schema(
        {
            vol.Required(CONF_BAN_ENABLED, default=d(CONF_BAN_ENABLED)): bool,
            vol.Required(CONF_MAX_ATTEMPTS, default=d(CONF_MAX_ATTEMPTS)): _num(1, 100),
            vol.Required(CONF_FIND_TIME, default=d(CONF_FIND_TIME)): _num(1, 10080, "min"),
            vol.Required(CONF_BAN_TIME, default=d(CONF_BAN_TIME)): _num(0, 525600, "min"),
            vol.Required(CONF_ESCALATE, default=d(CONF_ESCALATE)): bool,
            vol.Required(CONF_PERMANENT_AFTER, default=d(CONF_PERMANENT_AFTER)): _num(0, 100),
            vol.Required(CONF_INSTANT_BAN_PROBES, default=d(CONF_INSTANT_BAN_PROBES)): bool,
            vol.Optional(CONF_WHITELIST, default=d(CONF_WHITELIST)): selector.TextSelector(
                selector.TextSelectorConfig(multiline=True)
            ),
            vol.Required(CONF_WHITELIST_PRIVATE, default=d(CONF_WHITELIST_PRIVATE)): bool,
            vol.Required(CONF_WHITELIST_SUCCESS, default=d(CONF_WHITELIST_SUCCESS)): bool,
            vol.Required(CONF_CAPTURE_PASSWORDS, default=d(CONF_CAPTURE_PASSWORDS)): bool,
            vol.Required(CONF_GEOIP, default=d(CONF_GEOIP)): bool,
            vol.Required(CONF_SHODAN, default=d(CONF_SHODAN)): bool,
            vol.Required(CONF_NETWORK_LOOKUP, default=d(CONF_NETWORK_LOOKUP)): bool,
            vol.Required(CONF_NEW_NETWORK_ALERT, default=d(CONF_NEW_NETWORK_ALERT)): bool,
            vol.Optional(CONF_ABUSEIPDB_KEY, default=d(CONF_ABUSEIPDB_KEY)): selector.TextSelector(
                selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
            ),
            vol.Required(CONF_ABUSEIPDB_REPORT, default=d(CONF_ABUSEIPDB_REPORT)): bool,
            vol.Optional(CONF_NOTIFY_SERVICE, default=d(CONF_NOTIFY_SERVICE)): str,
            vol.Required(CONF_WEEKLY_SUMMARY, default=d(CONF_WEEKLY_SUMMARY)): bool,
            vol.Required(CONF_REPLACE_NOTIFICATION, default=d(CONF_REPLACE_NOTIFICATION)): bool,
            vol.Required(CONF_RETENTION_DAYS, default=d(CONF_RETENTION_DAYS)): _num(1, 3650, "days"),
            vol.Required(SECTION_PREFILTER): section(
                vol.Schema(
                    {
                        vol.Optional(CONF_BLOCKLISTS, default=list(d(CONF_BLOCKLISTS))): selector.SelectSelector(
                            selector.SelectSelectorConfig(
                                options=[
                                    selector.SelectOptionDict(value=k, label=f"{v['label']} – {v['info']}")
                                    for k, v in SOURCES.items()
                                ],
                                multiple=True,
                                mode=selector.SelectSelectorMode.LIST,
                            )
                        ),
                        vol.Required(CONF_COUNTRY_MODE, default=d(CONF_COUNTRY_MODE)): selector.SelectSelector(
                            selector.SelectSelectorConfig(
                                options=[
                                    selector.SelectOptionDict(value=COUNTRY_MODE_OFF, label="Off"),
                                    selector.SelectOptionDict(
                                        value=COUNTRY_MODE_ALLOW, label="Only allow the countries below"
                                    ),
                                    selector.SelectOptionDict(value=COUNTRY_MODE_BLOCK, label="Block the countries below"),
                                ],
                                mode=selector.SelectSelectorMode.DROPDOWN,
                            )
                        ),
                        vol.Optional(CONF_COUNTRIES, default=d(CONF_COUNTRIES)): str,
                        vol.Required(CONF_LIST_REFRESH_HOURS, default=d(CONF_LIST_REFRESH_HOURS)): _num(
                            1, 168, "h"
                        ),
                    }
                ),
                {"collapsed": not (cur.get(CONF_BLOCKLISTS) or cur.get(CONF_COUNTRY_MODE, COUNTRY_MODE_OFF) != COUNTRY_MODE_OFF)},
            ),
            vol.Required(SECTION_PARANOIA): section(
                vol.Schema(
                    {
                        vol.Optional(CONF_PARANOIA_URL, default=d(CONF_PARANOIA_URL)): selector.TextSelector(
                            selector.TextSelectorConfig(type=selector.TextSelectorType.URL)
                        ),
                        vol.Optional(CONF_PARANOIA_SITE_ID, default=d(CONF_PARANOIA_SITE_ID)): str,
                        vol.Optional(CONF_PARANOIA_SECRET, default=d(CONF_PARANOIA_SECRET)): selector.TextSelector(
                            selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
                        ),
                    }
                ),
                {"collapsed": not cur.get(CONF_PARANOIA_URL)},
            ),
        }
    )


def _validate(data: dict[str, Any]) -> dict[str, str]:
    if data.get(CONF_ABUSEIPDB_REPORT) and not (data.get(CONF_ABUSEIPDB_KEY) or "").strip():
        return {"base": "report_needs_key"}
    codes, bad = parse_countries(data.get(CONF_COUNTRIES))
    if bad:
        return {"base": "invalid_countries"}
    if data.get(CONF_COUNTRY_MODE, COUNTRY_MODE_OFF) != COUNTRY_MODE_OFF and not codes:
        return {"base": "no_countries"}
    paranoia = [data.get(k) for k in PARANOIA_KEYS]
    if any(paranoia):
        if not all(paranoia):
            return {"base": "paranoia_incomplete"}
        if err := validate_console_url(data[CONF_PARANOIA_URL]):
            return {"base": err}
        if not SECRET_RE.match(data[CONF_PARANOIA_SECRET]):
            return {"base": "paranoia_bad_secret"}
    return {}


def _clean(user_input: dict[str, Any]) -> dict[str, Any]:
    out = dict(user_input)
    out.update(out.pop(SECTION_PREFILTER, None) or {})
    out.update(out.pop(SECTION_PARANOIA, None) or {})
    for key in (*PREFILTER_KEYS, *PARANOIA_KEYS):
        out.setdefault(key, DEFAULTS[key])
    for key in PARANOIA_KEYS:
        out[key] = (out[key] or "").strip()
    out[CONF_PARANOIA_URL] = out[CONF_PARANOIA_URL].rstrip("/")
    for key in (
        CONF_MAX_ATTEMPTS,
        CONF_FIND_TIME,
        CONF_BAN_TIME,
        CONF_PERMANENT_AFTER,
        CONF_RETENTION_DAYS,
        CONF_LIST_REFRESH_HOURS,
    ):
        out[key] = int(out[key])
    out[CONF_BLOCKLISTS] = [k for k in out[CONF_BLOCKLISTS] if k in SOURCES]
    out[CONF_COUNTRIES] = (out[CONF_COUNTRIES] or "").strip()
    return out


def _finalise(data: dict[str, Any]) -> dict[str, Any]:
    """Normalise country codes once the input has been validated."""
    return {**data, CONF_COUNTRIES: ", ".join(parse_countries(data[CONF_COUNTRIES])[0])}


class LoginAnalyserConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        errors: dict[str, str] = {}
        data: dict[str, Any] = {}
        if user_input is not None:
            data = _clean(user_input)
            if not (errors := _validate(data)):
                return self.async_create_entry(title="Login Analyser", data={}, options=_finalise(data))
        return self.async_show_form(step_id="user", data_schema=_schema(data), errors=errors)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return LoginAnalyserOptionsFlow()


class LoginAnalyserOptionsFlow(OptionsFlow):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        data: dict[str, Any] = dict(self.config_entry.options)
        if user_input is not None:
            data = _clean(user_input)
            if not (errors := _validate(data)):
                return self.async_create_entry(data=_finalise(data))
        return self.async_show_form(step_id="init", data_schema=_schema(data), errors=errors)
