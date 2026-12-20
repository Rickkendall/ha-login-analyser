"""Shared fixtures."""

from __future__ import annotations

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.login_analyser.analyser import LoginAnalyser
from custom_components.login_analyser.const import DEFAULTS, DOMAIN


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Allow loading custom_components in every test."""
    return


def make_entry(**options) -> MockConfigEntry:
    opts = {**DEFAULTS, "geoip_lookup": False, "shodan_internetdb": False, "network_lookup": False, **options}
    return MockConfigEntry(domain=DOMAIN, title="Login Analyser", data={}, options=opts)


@pytest.fixture
async def analyser(hass):
    """A LoginAnalyser with no network lookups, unloaded after the test."""
    entry = make_entry()
    entry.add_to_hass(hass)
    a = LoginAnalyser(hass, entry)
    await a.async_load()
    yield a
    await a.async_unload()
