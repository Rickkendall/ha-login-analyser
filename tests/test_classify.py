"""Request classification."""

import pytest

from custom_components.login_analyser.classify import classify


@pytest.mark.parametrize(
    ("path", "ua", "category", "probe"),
    [
        ("/auth/login_flow/abc", "Mozilla/5.0", "ha_login", False),
        ("/wp-login.php", "Mozilla/5.0", "wordpress", True),
        ("/.env", "curl/8.0", "env_secrets", True),
        ("/administrator/index.php", "Mozilla/5.0", "joomla", True),
        ("/cgi-bin/../../../../etc/passwd", "", "path_traversal", True),
        ("/api/states", "Home Assistant/2026.12 (io.homeassistant.companion.android)", "ha_api", False),
    ],
)
def test_classify_paths(path, ua, category, probe):
    c = classify(path, ua, "GET")
    assert c.category == category
    assert c.probe is probe


def test_ha_app_is_flagged_as_own_device():
    c = classify("/api/websocket", "Home Assistant/2026.12.0 (io.robbie.HomeAssistant; build:1) iOS 26", "GET")
    assert c.likely_own_device


def test_scanner_user_agent_tagged():
    c = classify("/", "Mozilla/5.0 zgrab/0.x", "GET")
    assert c.tags


def test_double_encoded_traversal():
    c = classify("/static/%252e%252e/%252e%252e/etc/passwd", "x", "GET")
    assert c.category == "path_traversal"
