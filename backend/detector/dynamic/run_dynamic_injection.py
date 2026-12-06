import os

from detector.dynamic.auth_session import (
    login_dvwa,
    set_dvwa_security,
    get_dvwa_security_level,
)
from detector.dynamic.injection_checks import (
    check_sql_injection_error_based,
    check_sql_injection_boolean,
)
from detector.dynamic.xss_checks import check_reflected_xss, check_stored_xss
from detector.dynamic.error_handling_checks import check_verbose_error_handling
from detector.dynamic.results import ScanResults, run_checks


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
            "Security-level setup",
            "SQL injection checks",
            "Reflected XSS",
            "Verbose error handling",
        ):
            results.add_skipped(
                "DVWA",
                check,
                "Authenticated checks were skipped because credentials are unavailable.",
            )
        results.add_skipped(
            "DVWA",
            "Stored XSS",
            "Authentication is required; stored XSS may leave persistent test data.",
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
        try:
            set_dvwa_security(session, base_url, security_level)
            actual_level = get_dvwa_security_level(session, base_url)
            if actual_level != security_level:
                raise RuntimeError("The requested DVWA security level was not confirmed.")
        except Exception as error:
            results = ScanResults()
            results.add_error(
                "DVWA",
                "Security-level setup",
                "The requested DVWA security level could not be confirmed.",
            )
            for check in (
                "SQL error handling",
                "SQL response behavior",
                "Reflected XSS",
                "Verbose error handling",
                "Stored XSS",
            ):
                results.add_skipped(
                    "DVWA",
                    check,
                    "Authenticated checks were skipped because security-level setup failed.",
                )
            return results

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
        results = run_checks("DVWA", checks)
        if include_intrusive_checks:
            stored = run_checks(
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
            results.check_results.extend(stored.check_results)
            results.scanner_errors.extend(stored.scanner_errors)
            results.extend(stored)
        else:
            results.add_skipped(
                "DVWA",
                "Stored XSS",
                "Stored XSS may leave persistent test data; explicit opt-in is required.",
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
