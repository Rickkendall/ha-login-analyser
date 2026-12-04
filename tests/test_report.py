"""AbuseIPDB report contents."""

from custom_components.login_analyser.report import (
    CAT_BAD_BOT,
    CAT_BRUTE_FORCE,
    CAT_HACKING,
    CAT_WEB_APP_ATTACK,
    build_comment,
    categories_for,
)


def ev(category, path="/x", label="X", source="http", **extra):
    return {
        "classification": {"category": category, "label": label},
        "path": path,
        "method": "GET",
        "source": source,
        "user_agent": "zgrab/0.x",
        **extra,
    }


def test_categories():
    assert categories_for([ev("ha_login", source="login_form")]) == [CAT_BRUTE_FORCE]
    assert categories_for([ev("wordpress")]) == [CAT_HACKING, CAT_WEB_APP_ATTACK]
    assert categories_for([ev("crawler_files")]) == [CAT_BAD_BOT]
    assert categories_for([ev("unknown")]) == [CAT_WEB_APP_ATTACK]


def test_comment_never_leaks_credentials_host_or_query():
    events = [
        ev(
            "ha_login",
            path="/auth/login_flow/abc?redirect_uri=https://my-home.ui.nabu.casa/secret",
            label="HA login brute force",
            username="rick",
            password="hunter2",
            host="my-home.ui.nabu.casa",
        )
    ]
    c = build_comment(events, "3 failed attempts in 60 min")
    assert "rick" not in c and "hunter2" not in c
    assert "nabu.casa" not in c and "redirect_uri" not in c
    assert "HA login brute force" in c and "/auth/login_flow/abc" in c
    assert len(c) <= 1000
