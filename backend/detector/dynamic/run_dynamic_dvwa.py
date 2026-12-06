import logging

from outbound_requests import SafeSession
from detector.dynamic.auth_bypass_checks import check_unauthenticated_access
from detector.dynamic.auth_session import (
    get_dvwa_security_level,
    login_dvwa,
    set_dvwa_security,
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
from detector.dynamic.xss_checks import check_reflected_xss, check_stored_xss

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
            reason = (
                "Stored XSS is disabled unless explicitly opted in."
                if check == "Stored XSS"
                else "DVWA credentials were not configured."
            )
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
        try:
            set_dvwa_security(session, base_url, security_level)
            actual_level = get_dvwa_security_level(session, base_url)
            if actual_level != security_level:
                raise RuntimeError("The requested DVWA security level was not confirmed.")
        except Exception as error:
            logger.warning(
                "DVWA security-level setup could not complete (error_type=%s).",
                type(error).__name__,
            )
            public_results.add_error(
                "DVWA",
                "Security-level setup",
                "The requested DVWA security level could not be confirmed.",
            )
            for check in authenticated_checks:
                public_results.add_skipped(
                    "DVWA",
                    check,
                    "Authenticated checks were skipped because security-level setup failed.",
                )
            return public_results, None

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

        if include_intrusive_checks:
            intrusive_results = run_checks(
                "DVWA",
                [
                    (
                        "Stored XSS",
                        lambda: check_stored_xss(
                            session,
                            f"{base_url}/vulnerabilities/xss_s/",
                            "txtName",
                            "mtxMessage",
                        ),
                    ),
                ],
            )
        else:
            intrusive_results = ScanResults()
            intrusive_results.add_skipped(
                "DVWA",
                "Stored XSS",
                "Stored XSS may leave persistent test data; explicit opt-in is required.",
            )

        return (
            merge_results(public_results, authenticated_results, intrusive_results),
            {
                "username": username,
                "authenticated": True,
                "security_level": actual_level,
            },
        )
    finally:
        session.close()
