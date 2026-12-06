import logging

from outbound_requests import SafeSession
from detector.dynamic.auth_bypass_checks import check_unauthenticated_access
from detector.dynamic.auth_session import (
    get_dvwa_security_level,
    login_dvwa,
)
from detector.dynamic.cors_checks import (
    check_cors_credentials_misconfig,
    check_wildcard_cors,
)
from detector.dynamic.error_handling_checks import check_verbose_error_handling
from detector.dynamic.injection_checks import (
    check_sql_injection_boolean,
    check_sql_injection_error_based,
)
from detector.dynamic.rate_limit_checks import check_rate_limit
from detector.dynamic.results import ScanResults, merge_results, run_checks
from detector.dynamic.xss_checks import check_reflected_xss

logger = logging.getLogger(__name__)


def run_dvwa_checks(
    base_url: str = "http://localhost:8080",
    username: str | None = None,
    password: str | None = None,
    security_level: str = "low",
    include_intrusive_checks: bool = False,
) -> tuple[ScanResults, dict | None]:
    base_url = base_url.rstrip("/")

    try:
        with SafeSession() as public_session:
            public_results = run_checks(
                "DVWA",
                [
                    (
                        "Wildcard CORS",
                        lambda: check_wildcard_cors(
                            public_session, f"{base_url}/index.php"
                        ),
                    ),
                    (
                        "Credentialed CORS",
                        lambda: check_cors_credentials_misconfig(
                            public_session, f"{base_url}/index.php"
                        ),
                    ),
                    (
                        "Unauthenticated access control",
                        lambda: check_unauthenticated_access(
                            base_url,
                            [
                                "/vulnerabilities/sqli/",
                                "/vulnerabilities/xss_r/",
                                "/security.php",
                            ],
                        ),
                    ),
                ],
            )
    except Exception as error:
        logger.warning(
            "DVWA public checks could not start (error_type=%s).",
            type(error).__name__,
        )
        public_results = ScanResults()
        public_results.add_error(
            "DVWA",
            "Anonymous checks",
            "Anonymous checks could not be started.",
        )

    authenticated_checks = [
        "Current security level",
        "Rate limiting",
        "SQL error handling",
        "SQL response behavior",
        "Reflected XSS",
        "Verbose error handling",
        "Stored XSS",
    ]

    if bool(username) != bool(password):
        public_results.add_error(
            "DVWA",
            "Authentication configuration",
            "Configure both DVWA username and password to run authenticated checks.",
        )
        for check in authenticated_checks:
            public_results.add_skipped(
                "DVWA",
                check,
                "Authenticated checks were skipped because the credentials are incomplete.",
            )
        return public_results, None

    if not username:
        for check in authenticated_checks:
            if check == "Stored XSS":
                reason = "Stored XSS was skipped because it submits persistent test data."
            elif check == "Current security level":
                reason = (
                    "The current DVWA security level was not read because "
                    "credentials were not configured."
                )
            else:
                reason = "DVWA credentials were not configured."
            public_results.add_skipped("DVWA", check, reason)
        return public_results, None

    try:
        session = login_dvwa(base_url, username, password)
    except Exception as error:
        logger.warning(
            "DVWA authentication could not complete (error_type=%s).",
            type(error).__name__,
        )
        public_results.add_error(
            "DVWA",
            "Authentication",
            "DVWA authentication could not complete; authenticated checks were not run.",
        )
        for check in authenticated_checks:
            public_results.add_skipped(
                "DVWA",
                check,
                "Authenticated checks were skipped because login did not complete.",
            )
        return public_results, None

    try:
        security_results = ScanResults()
        try:
            actual_level = get_dvwa_security_level(session, base_url)
        except Exception as error:
            logger.warning(
                "DVWA security level could not be read (error_type=%s).",
                type(error).__name__,
            )
            actual_level = None
            security_results.add_error(
                "DVWA",
                "Current security level",
                "The current DVWA security level could not be read; scan checks still ran without changing it.",
            )
        else:
            if actual_level != security_level:
                security_results.add_skipped(
                    "DVWA",
                    "Requested security level",
                    "DVWA was left at its current security level; the scanner does not change target configuration.",
                )

        sqli_url = f"{base_url}/vulnerabilities/sqli/"
        authenticated_results = run_checks(
            "DVWA",
            [
                (
                    "Rate limiting",
                    lambda: check_rate_limit(
                        session, f"{base_url}/login.php", attempts=10
                    ),
                ),
                (
                    "SQL error handling",
                    lambda: check_sql_injection_error_based(
                        session, sqli_url, "id", {"Submit": "Submit"}
                    ),
                ),
                (
                    "SQL response behavior",
                    lambda: check_sql_injection_boolean(
                        session, sqli_url, "id", {"Submit": "Submit"}
                    ),
                ),
                (
                    "Reflected XSS",
                    lambda: check_reflected_xss(
                        session, f"{base_url}/vulnerabilities/xss_r/", "name"
                    ),
                ),
                (
                    "Verbose error handling",
                    lambda: check_verbose_error_handling(
                        session, sqli_url, "id", {"Submit": "Submit"}
                    ),
                ),
            ],
        )

        intrusive_results = ScanResults()
        intrusive_results.add_skipped(
            "DVWA",
            "Stored XSS",
            (
                "Stored XSS was not run because it submits persistent test data."
                if include_intrusive_checks
                else "Stored XSS was skipped because it submits persistent test data."
            ),
        )

        return (
            merge_results(
                public_results,
                security_results,
                authenticated_results,
                intrusive_results,
            ),
            {
                "username": username,
                "authenticated": True,
                "security_level": actual_level,
            },
        )
    finally:
        session.close()
