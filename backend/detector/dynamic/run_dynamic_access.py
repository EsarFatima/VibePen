import logging

from outbound_requests import SafeSession
from detector.dynamic.auth_session import login_dvwa
from detector.dynamic.cors_checks import (
    check_wildcard_cors,
    check_cors_credentials_misconfig,
)
from detector.dynamic.auth_bypass_checks import check_unauthenticated_access
from detector.dynamic.rate_limit_checks import check_rate_limit
from detector.dynamic.results import ScanResults, merge_results, run_checks

logger = logging.getLogger(__name__)

def run_access_checks(
    base_url: str = "http://localhost:8080",
    username: str | None = None,
    password: str | None = None,
) -> ScanResults:
    base_url = base_url.rstrip("/")
    try:
        with SafeSession() as public_session:
            results = run_checks(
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
            "DVWA anonymous checks could not start (error_type=%s).",
            type(error).__name__,
        )
        results = ScanResults()
        results.add_error(
            "DVWA",
            "Anonymous checks",
            "Anonymous checks could not be started.",
        )

    if bool(username) != bool(password):
        results.add_error(
            "DVWA",
            "Authentication configuration",
            "Configure both DVWA username and password to run authenticated checks.",
        )
        return results
    if not username:
        results.add_skipped(
            "DVWA",
            "Rate limiting",
            "DVWA credentials were not configured.",
        )
        return results

    try:
        session = login_dvwa(base_url, username, password)
    except Exception as error:
        logger.warning(
            "DVWA authentication could not complete (error_type=%s).",
            type(error).__name__,
        )
        results.add_error(
            "DVWA",
            "Authentication",
            "DVWA authentication could not complete; authenticated checks were not run.",
        )
        results.add_skipped(
            "DVWA",
            "Rate limiting",
            "Authentication did not complete.",
        )
        return results

    try:
        authenticated = run_checks(
            "DVWA",
            [
                (
                    "Rate limiting",
                    lambda: check_rate_limit(
                        session, f"{base_url}/login.php", attempts=10
                    ),
                ),
            ],
        )
        return merge_results(results, authenticated)
    finally:
        session.close()


if __name__ == "__main__":
    print("Starting access checks...")
    try:
        results = run_access_checks()
        print(f"Total findings: {len(results)}")
        for finding in results:
            print(finding)
    except Exception:
        import traceback
        print("ERROR occurred:")
        traceback.print_exc()
