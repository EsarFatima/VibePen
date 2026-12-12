import pytest
from fastapi import HTTPException
from starlette.requests import Request

from request_security import require_same_origin


def make_request(headers):
    return Request({
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/scan",
        "raw_path": b"/api/scan",
        "query_string": b"",
        "headers": [
            (name.lower().encode("ascii"), value.encode("ascii"))
            for name, value in headers.items()
        ],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
    })


def test_valid_origin_is_accepted(monkeypatch):
    monkeypatch.setenv("APP_URL", "https://app.example.test")

    require_same_origin(make_request({"Origin": "https://app.example.test"}))

@pytest.mark.parametrize(
    "app_url",
    [
        "https://app.example.test/",
        "https://app.example.test/frontend",
    ],
)
def test_configured_app_url_may_include_path(monkeypatch, app_url):
    monkeypatch.setenv("APP_URL", app_url)

    require_same_origin(
        make_request({"Origin": "https://app.example.test"})
    )

@pytest.mark.parametrize(
    "origin",
    [
        "https://app.example.test/path",
        "https://app.example.test?query=1",
        "https://app.example.test#fragment",
        "https://app.example.test:",
        "https://user:password@app.example.test",
    ],
)
def test_origin_with_non_origin_components_is_rejected(monkeypatch, origin):
    monkeypatch.setenv("APP_URL", "https://app.example.test")

    with pytest.raises(HTTPException) as error:
        require_same_origin(make_request({"Origin": origin}))

    assert error.value.status_code == 403


def test_same_origin_referer_with_path_and_query_is_accepted(monkeypatch):
    monkeypatch.setenv("APP_URL", "https://app.example.test")

    require_same_origin(make_request({
        "Referer": "https://app.example.test/scanner?tab=results",
    }))


def test_cross_origin_referer_is_rejected(monkeypatch):
    monkeypatch.setenv("APP_URL", "https://app.example.test")

    with pytest.raises(HTTPException) as error:
        require_same_origin(make_request({"Referer": "https://other.example.test/path"}))

    assert error.value.status_code == 403


def test_local_development_referer_with_path_keeps_opt_in_allowance(monkeypatch):
    monkeypatch.setenv("APP_URL", "https://app.example.test")
    monkeypatch.setenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", "true")

    require_same_origin(make_request({
        "Referer": "https://127.0.0.1:8443/scanner?tab=results",
    }))


def test_invalid_origin_does_not_fall_back_to_valid_referer(monkeypatch):
    monkeypatch.setenv("APP_URL", "https://app.example.test")

    with pytest.raises(HTTPException) as error:
        require_same_origin(make_request({
            "Origin": "https://app.example.test/path",
            "Referer": "https://app.example.test/scanner",
        }))

    assert error.value.status_code == 403
