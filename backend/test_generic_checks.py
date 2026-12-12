from types import SimpleNamespace

import pytest
import requests

from detector.dynamic import generic_checks


class FakeResponse:
    def __init__(self, *, url="https://app.example.test/", headers=None, history=None):
        self.url = url
        self.headers = headers or {}
        self.history = history or []


def run_with_response(monkeypatch, response):
    monkeypatch.setattr(generic_checks, "safe_get", lambda *_args, **_kwargs: response)
    return generic_checks.run_generic_checks("https://app.example.test")


def test_secure_http_response_passes_with_security_headers_and_session_cookie(monkeypatch):
    response = FakeResponse(
        headers={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=()",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=31536000",
            "Set-Cookie": "session_id=private-value; Secure; HttpOnly; SameSite=Lax",
        },
    )

    results = run_with_response(monkeypatch, response)

    assert results == []
    assert results.check_results[0]["status"] == "passed"


def test_missing_headers_are_reported_as_hardening_not_exploit_evidence(monkeypatch):
    results = run_with_response(monkeypatch, FakeResponse(headers={}))

    finding = next(item for item in results if item["type"] == "missing_security_headers")
    assert "Content-Security-Policy" in finding["evidence"]
    assert "does not demonstrate exploitability" in finding["evidence"]
    assert finding["location"] == "https://app.example.test/"
    assert results.check_results[0]["status"] == "finding"


def test_authentication_cookie_missing_attributes_is_reported_without_cookie_value(monkeypatch):
    results = run_with_response(
        monkeypatch,
        FakeResponse(
            headers={
                "Set-Cookie": "session_token=private-value; Path=/; SameSite=None",
            },
        ),
    )

    finding = next(item for item in results if item["type"] == "insecure_session_cookie")
    assert "private-value" not in repr(finding)
    assert "Secure, HttpOnly, and SameSite" in finding["evidence"]


def test_non_session_cookie_is_not_mislabeled_as_authentication_cookie(monkeypatch):
    results = run_with_response(
        monkeypatch,
        FakeResponse(headers={"Set-Cookie": "csrf_token=client-readable; Path=/"}),
    )

    assert not any(item["type"] == "insecure_session_cookie" for item in results)
    assert results.check_results[0]["status"] == "finding"


def test_http_final_response_reports_unencrypted_transport(monkeypatch):
    results = run_with_response(
        monkeypatch,
        FakeResponse(url="http://app.example.test/", headers={}),
    )

    finding = next(item for item in results if item["type"] == "insecure_transport")
    assert "HTTP" in finding["evidence"]
    assert finding["location"] == "http://app.example.test/"


@pytest.mark.parametrize(
    "failure",
    [requests.Timeout("private timeout detail"), requests.ConnectionError("private connection detail")],
)
def test_transport_failures_are_reported_as_errors(monkeypatch, failure):
    def fail(*_args, **_kwargs):
        raise failure

    monkeypatch.setattr(generic_checks, "safe_get", fail)

    results = generic_checks.run_generic_checks("https://app.example.test")

    assert results == []
    assert results.check_results[0]["status"] == "error"
    assert "private" not in repr(results.scanner_errors)
