from http.cookies import SimpleCookie
from urllib.parse import urlsplit

from outbound_requests import safe_get
from detector.dynamic.results import ScanResults, run_checks

SESSION_COOKIE_MARKERS = (
    "session",
    "sessid",
    "auth",
    "jwt",
    "access_token",
    "refresh_token",
    "phpsessid",
    "connect.sid",
)


def _set_cookie_headers(response) -> list[str]:
    values = []
    for item in [*(getattr(response, "history", None) or []), response]:
        raw_headers = getattr(getattr(item, "raw", None), "headers", None)
        getlist = getattr(raw_headers, "getlist", None)
        if callable(getlist):
            values.extend(getlist("Set-Cookie"))
        else:
            value = item.headers.get("Set-Cookie")
            if value:
                values.append(value)
    return values


def _session_cookie_attribute_gaps(response) -> bool:
    for header in _set_cookie_headers(response):
        cookie = SimpleCookie()
        cookie.load(header)
        for name, morsel in cookie.items():
            lowered_name = name.lower()
            is_session_cookie = (
                lowered_name == "sid"
                or lowered_name.endswith(("-sid", "_sid"))
                or any(marker in lowered_name for marker in SESSION_COOKIE_MARKERS)
            )
            if not is_session_cookie:
                continue
            if not all(
                (
                    morsel["secure"],
                    morsel["httponly"],
                    morsel["samesite"],
                )
            ):
                return True
    return False


def _check_response(base_url: str) -> list[dict]:
    response = safe_get(base_url.rstrip("/"), timeout=5, allow_redirects=True)
    final_url = response.url or base_url
    final_scheme = urlsplit(final_url).scheme.lower()
    findings = []

    if final_scheme != "https":
        findings.append({
            "type": "insecure_transport",
            "evidence": (
                f"The final website response uses {final_scheme.upper() or 'an unknown scheme'}, "
                "not HTTPS."
            ),
            "location": final_url,
        })

    headers = response.headers
    missing = [
        name
        for name in (
            "Content-Security-Policy",
            "Referrer-Policy",
            "Permissions-Policy",
            "X-Content-Type-Options",
        )
        if not headers.get(name)
    ]
    content_security_policy = headers.get("Content-Security-Policy", "").lower()
    if (
        not headers.get("X-Frame-Options")
        and "frame-ancestors" not in content_security_policy
    ):
        missing.append("X-Frame-Options or CSP frame-ancestors")
    if final_scheme == "https" and not headers.get("Strict-Transport-Security"):
        missing.append("Strict-Transport-Security")

    if missing:
        findings.append({
            "type": "missing_security_headers",
            "evidence": (
                "Recommended browser-policy headers were absent: "
                f"{', '.join(missing)}. Their absence alone does not demonstrate exploitability."
            ),
            "location": final_url,
        })

    if _session_cookie_attribute_gaps(response):
        findings.append({
            "type": "insecure_session_cookie",
            "evidence": (
                "An authentication/session cookie was set without one or more of "
                "the Secure, HttpOnly, and SameSite attributes."
            ),
            "location": final_url,
        })

    return findings


def run_generic_checks(base_url: str) -> ScanResults:
    return run_checks(
        "HTTP security observations",
        [("HTTPS, headers, and session cookies", lambda: _check_response(base_url))],
    )
