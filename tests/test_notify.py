"""Push alerts: priority, and each site only alerting its own service."""

import pytest
from pytest_homeassistant_custom_component.common import async_mock_service

from custom_components.login_analyser.analyser import LoginAnalyser
from custom_components.login_analyser.const import CONF_NOTIFY_SERVICE, DEFAULTS

from .conftest import make_entry

IP = "45.138.12.24"
EVENT = {
    "method": "GET",
    "path": "/api/config",
    "action": None,
    "classification": {"category": "ha_api", "label": "HA REST API probe", "severity": 3, "descriptions": []},
}


async def _alert(hass, **options):
    entry = make_entry(**options)
    entry.add_to_hass(hass)
    a = LoginAnalyser(hass, entry)
    await a.async_load()
    try:
        await a._async_notify(IP, dict(EVENT))
        await hass.async_block_till_done()
    finally:
        await a.async_unload()


@pytest.mark.parametrize("service", ["notify.mobile_app_phone", "mobile_app_phone"])
async def test_companion_app_alert_is_high_priority(hass, service):
    calls = async_mock_service(hass, "notify", "mobile_app_phone")
    await _alert(hass, notify_service=service)
    assert len(calls) == 1
    data = calls[0].data["data"]
    assert data["priority"] == "high" and data["ttl"] == 0
    assert data["tag"] == f"la_{IP}" and data["clickAction"] == "/login-analyser"


async def test_other_services_get_no_priority(hass):
    calls = async_mock_service(hass, "notify", "pushover")
    await _alert(hass, notify_service="notify.pushover")
    assert len(calls) == 1
    assert "priority" not in calls[0].data["data"] and "ttl" not in calls[0].data["data"]


async def test_no_push_unless_the_site_sets_a_service(hass):
    calls = async_mock_service(hass, "notify", "mobile_app_phone")
    assert DEFAULTS[CONF_NOTIFY_SERVICE] == ""
    await _alert(hass)
    assert calls == []


async def test_weekly_summary_stays_normal_priority(hass, analyser):
    calls = async_mock_service(hass, "notify", "mobile_app_phone")
    hass.config_entries.async_update_entry(
        analyser.entry, options={**analyser.entry.options, "notify_service": "notify.mobile_app_phone"}
    )
    await analyser.async_send_summary()
    await hass.async_block_till_done()
    assert len(calls) == 1 and "data" not in calls[0].data
