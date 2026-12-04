"""Options form cleaning and validation."""

from custom_components.login_analyser.config_flow import _clean, _finalise, _validate
from custom_components.login_analyser.const import DEFAULTS, SECTION_PREFILTER


def form(**pre):
    base = {k: v for k, v in DEFAULTS.items() if k not in ("blocklists", "country_mode", "countries", "list_refresh_hours")}
    section = {"blocklists": [], "country_mode": "off", "countries": "", "list_refresh_hours": 12, **pre}
    return {**base, SECTION_PREFILTER: section}


def test_section_is_flattened():
    data = _clean(form(blocklists=["firehol_level1", "bogus"]))
    assert SECTION_PREFILTER not in data
    assert data["blocklists"] == ["firehol_level1"]
    assert data["list_refresh_hours"] == 12


def test_invalid_country_rejected():
    assert _validate(_clean(form(country_mode="block", countries="CN, Russia"))) == {"base": "invalid_countries"}


def test_country_rule_needs_countries():
    assert _validate(_clean(form(country_mode="allow", countries=""))) == {"base": "no_countries"}


def test_valid_countries_normalised():
    data = _clean(form(country_mode="allow", countries="cy uk"))
    assert _validate(data) == {}
    assert _finalise(data)["countries"] == "CY, GB"


def test_reporting_needs_key():
    data = _clean({**form(), "abuseipdb_report": True, "abuseipdb_api_key": ""})
    assert _validate(data) == {"base": "report_needs_key"}
