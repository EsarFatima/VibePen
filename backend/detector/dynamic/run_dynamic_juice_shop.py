
import argparse
import json
import logging
import os

from outbound_requests import SafeSession
from detector.dynamic.results import ScanResults, merge_results, run_checks

from detector.dynamic.juice_shop_checks import (
    check_juice_shop_anonymous_admin_access,
    check_juice_shop_anonymous_basket_access,
    check_juice_shop_cross_account_basket,
    check_juice_shop_cors,
    check_juice_shop_endpoint_errors,
    check_juice_shop_reflected_input,
    check_juice_shop_security_headers,
    check_juice_shop_search_errors,
    login_juice_shop,
    verify_juice_shop_account,
    check_juice_shop_authenticated_user_area,
)
from detector.scoring.scorer import build_scan_report

logger = logging.getLogger(__name__)


def run_juice_shop_checks(
    base_url: str = "http://localhost:3000",
    email: str | None = None,
    password: str | None = None,
    second_email: str | None = None,
    second_password: str | None = None,
    basket_id: int = 1,
) -> tuple[ScanResults, dict | None]:
    base_url = base_url.rstrip("/")
    results = ScanResults()
    auth_context = None

    try:
        with SafeSession() as session:
            results = run_checks(
                "OWASP Juice Shop",
                [
                    ("CORS", lambda: check_juice_shop_cors(session, base_url)),
                    (
                        "Search error handling",
                        lambda: check_juice_shop_search_errors(session, base_url),
                    ),
                    (
                        "Endpoint error handling",
                        lambda: check_juice_shop_endpoint_errors(session, base_url),
                    ),
                    (
                        "Reflected input",
                        lambda: check_juice_shop_reflected_input(session, base_url),
                    ),
                    (
                        "Security headers",
                        lambda: check_juice_shop_security_headers(session, base_url),
                    ),
                    (
                        "Anonymous basket access",
                        lambda: check_juice_shop_anonymous_basket_access(
                            session, base_url
                        ),
                    ),
                    (
                        "Anonymous administrative access",
                        lambda: check_juice_shop_anonymous_admin_access(
                            session, base_url
                        ),
                    ),
                ],
            )
            session.headers.pop("Authorization", None)

            if bool(email) != bool(password):
                results.add_error(
                    "OWASP Juice Shop",
                    "Authentication configuration",
                    "Configure both Juice Shop email and password to run authenticated checks.",
                )
                results.add_skipped(
                    "OWASP Juice Shop",
                    "Authenticated user area",
                    "Authentication credentials are incomplete.",
                )
            elif not email:
                results.add_skipped(
                    "OWASP Juice Shop",
                    "Authenticated user area",
                    "Juice Shop credentials were not configured.",
                )
                results.add_skipped(
                    "OWASP Juice Shop",
                    "Cross-account basket access",
                    "Primary and second-account credentials were not configured.",
                )
            else:
                try:
                    login_juice_shop(session, base_url, email, password)
                    account = verify_juice_shop_account(session, base_url, email)
                except Exception as error:
                    logger.warning(
                        "Juice Shop authentication could not complete (error_type=%s).",
                        type(error).__name__,
                    )
                    results.add_error(
                        "OWASP Juice Shop",
                        "Authentication",
                        "Juice Shop authentication could not complete; authenticated checks were not run.",
                    )
                    results.add_skipped(
                        "OWASP Juice Shop",
                        "Authenticated user area",
                        "Authentication did not complete.",
                    )
                else:
                    authenticated_results = run_checks(
                        "OWASP Juice Shop",
                        [
                            (
                                "Authenticated user area",
                                lambda: check_juice_shop_authenticated_user_area(
                                    session, base_url
                                ),
                            ),
                        ],
                    )
                    results = merge_results(results, authenticated_results)
                    auth_context = {
                        "primary": account,
                        "secondary": None,
                        "cross_account_checked": False,
                    }

                    if bool(second_email) != bool(second_password):
                        results.add_error(
                            "OWASP Juice Shop",
                            "Second-account configuration",
                            "Configure both second-account email and password to run the cross-account check.",
                        )
                        results.add_skipped(
                            "OWASP Juice Shop",
                            "Cross-account basket access",
                            "Second-account credentials are incomplete.",
                        )
                    elif second_email:
                        if second_email == email:
                            results.add_error(
                                "OWASP Juice Shop",
                                "Second-account configuration",
                                "Cross-account checks require two distinct accounts.",
                            )
                            results.add_skipped(
                                "OWASP Juice Shop",
                                "Cross-account basket access",
                                "The configured accounts are not distinct.",
                            )
                        else:
                            try:
                                with SafeSession() as second_session:
                                    login_juice_shop(
                                        second_session,
                                        base_url,
                                        second_email,
                                        second_password,
                                    )
                                    second_account = verify_juice_shop_account(
                                        second_session, base_url, second_email
                                    )
                                    secondary_results = run_checks(
                                        "OWASP Juice Shop",
                                        [
                                            (
                                                "Cross-account basket access",
                                                lambda: check_juice_shop_cross_account_basket(
                                                    second_session,
                                                    base_url,
                                                    basket_id,
                                                ),
                                            ),
                                        ],
                                    )
                                results = merge_results(results, secondary_results)
                                auth_context["secondary"] = second_account
                                auth_context["cross_account_checked"] = any(
                                    check["label"] == "Cross-account basket access"
                                    and check["status"] in {"passed", "finding"}
                                    for check in secondary_results.check_results
                                )
                            except Exception as error:
                                logger.warning(
                                    "Juice Shop second-account check could not complete (error_type=%s).",
                                    type(error).__name__,
                                )
                                results.add_error(
                                    "OWASP Juice Shop",
                                    "Cross-account basket access",
                                    "The second account could not be verified; the cross-account check did not complete.",
                                )
                    else:
                        results.add_skipped(
                            "OWASP Juice Shop",
                            "Cross-account basket access",
                            "Second-account credentials were not configured.",
                        )
    except Exception as error:
        logger.warning(
            "Juice Shop checks could not start (error_type=%s).",
            type(error).__name__,
        )
        results.add_error(
            "OWASP Juice Shop",
            "Scanner startup",
            "Juice Shop checks could not be started.",
        )
        if not results.check_results:
            for check in (
                "CORS",
                "Search error handling",
                "Endpoint error handling",
                "Reflected input",
                "Security headers",
                "Anonymous basket access",
                "Anonymous administrative access",
            ):
                results.add_skipped(
                    "OWASP Juice Shop",
                    check,
                    "The scanner session could not be started.",
                )

    return results, auth_context


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Run public API checks against OWASP Juice Shop"
    )
    parser.add_argument(
        "--url", default="http://localhost:3000",
        help="Juice Shop base URL",
    )
    parser.add_argument(
        "--email", default=os.getenv("JUICE_SHOP_EMAIL"),
        help="Optional Juice Shop email",
    )
    parser.add_argument(
        "--password", default=os.getenv("JUICE_SHOP_PASSWORD"),
        help="Optional Juice Shop password",
    )
    parser.add_argument(
        "--second-email", default=os.getenv("JUICE_SHOP_SECOND_EMAIL"),
        help="Optional second test account email",
    )
    parser.add_argument(
        "--second-password", default=os.getenv("JUICE_SHOP_SECOND_PASSWORD"),
        help="Optional second test account password",
    )
    parser.add_argument(
        "--basket-id", type=int, default=1,
        help="Basket ID owned by the first test account",
    )
    args = parser.parse_args()

    print(f"Starting Juice Shop checks against {args.url}...")
    results, account = run_juice_shop_checks(
        args.url,
        args.email,
        args.password,
        args.second_email,
        args.second_password,
        args.basket_id,
    )
    report = build_scan_report(args.url, results)
    report["authentication"] = {
        "checked": account is not None,
        "account": account,
    }
    print(json.dumps(report, indent=2))
