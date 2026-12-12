import os
import logging

from detector.dynamic.auth_session import (
    login_dvwa,
    get_dvwa_security_level,
)
from detector.dynamic.injection_checks import (
    check_sql_injection_error_based,
    check_sql_injection_boolean,
)
from detector.dynamic.xss_checks import check_reflected_xss
from detector.dynamic.error_handling_checks import check_verbose_error_handling
from detector.dynamic.results import ScanResults, merge_results, run_checks

logger = logging.getLogger(__name__)


def run_injection_checks(
    base_url: str = "http://localhost:8080",
    security_level: str = "low",
    include_intrusive_checks: bool = False,
    username: str | None = None,
    password: str | None = None,
) -> ScanResults:
    base_url = base_url.rstrip("/")
    username = username or os.getenv("DVWA_USERNAME")
    password = password or os.getenv("DVWA_PASSWORD")
    if not username or not password:
        results = ScanResults()
        results.add_error(
            "DVWA",
            "Authentication",
            "Configure DVWA_USERNAME and DVWA_PASSWORD before running injection checks.",
        )
        for check in (
            "Current security level",
            "SQL injection checks",
            "Reflected XSS",
            "Verbose error handling",
        ):
            results.add_skipped(
                "DVWA",
                check,
                (
                    "The current security level was not read; the scanner does not "
                    "change target configuration."
                    if check == "Current security level"
                    else "Authenticated checks were skipped because credentials are unavailable."
                ),
            )
        results.add_skipped(
            "DVWA",
            "Stored XSS",
            "Stored XSS was skipped because it can leave persistent test data.",
        )
        return results

    try:
        session = login_dvwa(base_url, username, password)
    except Exception as error:
        results = ScanResults()
        results.add_error(
            "DVWA",
            "Authentication",
            "DVWA authentication could not complete; injection checks were not run.",
        )
        for check in (
            "SQL injection checks",
            "Reflected XSS",
            "Verbose error handling",
            "Stored XSS",
        ):
            results.add_skipped(
                "DVWA",
                check,
                "Authentication did not complete.",
            )
        return results

    try:
        results = ScanResults()
        try:
            actual_level = get_dvwa_security_level(session, base_url)
        except Exception as error:
            logger.warning(
                "DVWA security level could not be read (error_type=%s).",
                type(error).__name__,
            )
            actual_level = None
            results.add_error(
                "DVWA",
                "Current security level",
                "The current DVWA security level could not be read; scan checks still ran without changing it.",
            )

        sqli_url = f"{base_url}/vulnerabilities/sqli/"
        sqli_extra = {"Submit": "Submit"}
        checks = [
            (
                "SQL error handling",
                lambda: check_sql_injection_error_based(
                    session, sqli_url, "id", sqli_extra
                ),
            ),
            (
                "SQL response behavior",
                lambda: check_sql_injection_boolean(
                    session, sqli_url, "id", sqli_extra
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
                    session, sqli_url, "id", sqli_extra
                ),
            ),
        ]
        injection_results = run_checks("DVWA", checks)
        results = merge_results(results, injection_results)
        if actual_level is not None and actual_level != security_level:
            results.add_skipped(
                "DVWA",
                "Requested security level",
                "DVWA was left at its current security level; the scanner does not change target configuration.",
            )
        results.add_skipped(
            "DVWA",
            "Stored XSS",
            (
                "Stored XSS was not run because it submits persistent test data."
                if include_intrusive_checks
                else "Stored XSS was skipped because it submits persistent test data."
            ),
        )
        return results
    finally:
        session.close()


if __name__ == "__main__":
    print("Starting injection checks...")
    try:
        results = run_injection_checks(security_level="impossible")
        print(f"Total findings: {len(results)}")
        for finding in results:
            print(finding)
    except Exception:
        import traceback
        traceback.print_exc()
