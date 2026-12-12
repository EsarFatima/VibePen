from unittest.mock import MagicMock, patch

from detector.dynamic import run_dynamic_dvwa as dvwa
from detector.dynamic import run_dynamic_injection as injection
from detector.dynamic import run_dynamic_juice_shop as juice


def mock_context_session():
    session = MagicMock()
    session.__enter__.return_value = session
    return session


def test_dvwa_public_session_closes_without_credentials():
    public = mock_context_session()

    with (
        patch.object(dvwa, "SafeSession", return_value=public),
        patch.object(dvwa, "check_wildcard_cors", return_value=[]),
        patch.object(dvwa, "check_cors_credentials_misconfig", return_value=[]),
        patch.object(dvwa, "check_unauthenticated_access", return_value=[]),
    ):
        findings, account = dvwa.run_dvwa_checks()

    assert findings == []
    assert account is None
    public.__exit__.assert_called_once()


def test_dvwa_runs_checks_and_closes_session_when_security_level_read_fails():
    public = mock_context_session()
    authenticated = MagicMock()

    with (
        patch.object(dvwa, "SafeSession", return_value=public),
        patch.object(dvwa, "check_wildcard_cors", return_value=[]),
        patch.object(dvwa, "check_cors_credentials_misconfig", return_value=[]),
        patch.object(dvwa, "check_unauthenticated_access", return_value=[]),
        patch.object(dvwa, "login_dvwa", return_value=authenticated),
        patch.object(
            dvwa,
            "get_dvwa_security_level",
            side_effect=RuntimeError("simulated failure"),
        ),
        patch.object(dvwa, "check_rate_limit", return_value=[]),
        patch.object(dvwa, "check_sql_injection_error_based", return_value=[]),
        patch.object(dvwa, "check_sql_injection_boolean", return_value=[]),
        patch.object(dvwa, "check_reflected_xss", return_value=[]),
        patch.object(dvwa, "check_verbose_error_handling", return_value=[]),
    ):
        findings, account = dvwa.run_dvwa_checks(
            username="admin",
            password="test-password",
        )

    assert account == {
        "username": "admin",
        "authenticated": True,
        "security_level": None,
    }
    assert any(check["status"] == "error" for check in findings.check_results)
    assert any(check["status"] == "skipped" for check in findings.check_results)
    assert any(check["status"] == "passed" for check in findings.check_results)
    public.__exit__.assert_called_once()
    authenticated.close.assert_called_once()


def test_juice_shop_primary_session_closes_after_anonymous_scan():
    primary = mock_context_session()

    with (
        patch.object(juice, "SafeSession", return_value=primary),
        patch.object(juice, "check_juice_shop_cors", return_value=[]),
        patch.object(juice, "check_juice_shop_search_errors", return_value=[]),
        patch.object(juice, "check_juice_shop_endpoint_errors", return_value=[]),
        patch.object(juice, "check_juice_shop_reflected_input", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_basket_access", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_admin_access", return_value=[]),
    ):
        findings, account = juice.run_juice_shop_checks()

    assert findings == []
    assert account is None
    primary.__exit__.assert_called_once()


def test_juice_shop_both_sessions_close_after_cross_account_scan():
    primary = mock_context_session()
    secondary = mock_context_session()

    with (
        patch.object(
            juice, "SafeSession",
            side_effect=[primary, secondary],
        ),
        patch.object(juice, "check_juice_shop_cors", return_value=[]),
        patch.object(juice, "check_juice_shop_search_errors", return_value=[]),
        patch.object(juice, "check_juice_shop_endpoint_errors", return_value=[]),
        patch.object(juice, "check_juice_shop_reflected_input", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_basket_access", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_admin_access", return_value=[]),
        patch.object(juice, "login_juice_shop"),
        patch.object(
            juice, "verify_juice_shop_account",
            side_effect=[
                {"email": "one@example.com", "id": 1},
                {"email": "two@example.com", "id": 2},
            ],
        ),
        patch.object(juice, "check_juice_shop_authenticated_user_area", return_value=[]),
        patch.object(juice, "check_juice_shop_cross_account_basket", return_value=[]),
    ):
        findings, account = juice.run_juice_shop_checks(
            email="one@example.com",
            password="first-password",
            second_email="two@example.com",
            second_password="second-password",
        )

    assert findings == []
    assert account["cross_account_checked"] is True
    primary.__exit__.assert_called_once()
    secondary.__exit__.assert_called_once()


def test_juice_shop_reports_cross_account_check_failure_as_not_completed():
    primary = mock_context_session()
    secondary = mock_context_session()

    with (
        patch.object(juice, "SafeSession", side_effect=[primary, secondary]),
        patch.object(juice, "check_juice_shop_cors", return_value=[]),
        patch.object(juice, "check_juice_shop_search_errors", return_value=[]),
        patch.object(juice, "check_juice_shop_endpoint_errors", return_value=[]),
        patch.object(juice, "check_juice_shop_reflected_input", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_basket_access", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_admin_access", return_value=[]),
        patch.object(juice, "login_juice_shop"),
        patch.object(
            juice,
            "verify_juice_shop_account",
            side_effect=[
                {"email": "one@example.com", "id": 1},
                {"email": "two@example.com", "id": 2},
            ],
        ),
        patch.object(juice, "check_juice_shop_authenticated_user_area", return_value=[]),
        patch.object(
            juice,
            "check_juice_shop_cross_account_basket",
            side_effect=RuntimeError("simulated failure"),
        ),
    ):
        findings, account = juice.run_juice_shop_checks(
            email="one@example.com",
            password="first-password",
            second_email="two@example.com",
            second_password="second-password",
        )

    assert findings == []
    assert account["cross_account_checked"] is False
    cross_account = [
        check for check in findings.check_results
        if check["label"] == "Cross-account basket access"
    ]
    assert len(cross_account) == 1
    assert cross_account[0]["status"] == "error"
    primary.__exit__.assert_called_once()
    secondary.__exit__.assert_called_once()


def test_injection_runner_keeps_checks_read_only_when_security_level_is_unavailable():
    authenticated = MagicMock()

    with (
        patch.object(injection, "login_dvwa", return_value=authenticated),
        patch.object(
            injection,
            "get_dvwa_security_level",
            side_effect=RuntimeError("simulated failure"),
        ),
        patch.object(injection, "check_sql_injection_error_based", return_value=[]),
        patch.object(injection, "check_sql_injection_boolean", return_value=[]),
        patch.object(injection, "check_reflected_xss", return_value=[]),
        patch.object(injection, "check_verbose_error_handling", return_value=[]),
    ):
        findings = injection.run_injection_checks(
            username="admin",
            password="test-password",
        )

    assert any(check["status"] == "error" for check in findings.check_results)
    assert any(check["label"] == "SQL error handling" and check["status"] == "passed" for check in findings.check_results)
    stored_xss = next(check for check in findings.check_results if check["label"] == "Stored XSS")
    assert stored_xss["status"] == "skipped"
    authenticated.close.assert_called_once()


def test_juice_shop_primary_session_closes_when_check_fails():
    primary = mock_context_session()

    with (
        patch.object(juice, "SafeSession", return_value=primary),
        patch.object(juice, "check_juice_shop_cors", return_value=[]),
        patch.object(juice, "check_juice_shop_search_errors", return_value=[]),
        patch.object(
            juice, "check_juice_shop_endpoint_errors",
            side_effect=RuntimeError("simulated failure"),
        ),
        patch.object(juice, "check_juice_shop_reflected_input", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_basket_access", return_value=[]),
        patch.object(juice, "check_juice_shop_anonymous_admin_access", return_value=[]),
    ):
        findings, account = juice.run_juice_shop_checks()

    assert findings == []
    assert account is None
    assert any(check["status"] == "error" for check in findings.check_results)
    primary.__exit__.assert_called_once()

def test_dvwa_stored_xss_is_disabled_by_default():
    public = mock_context_session()
    authenticated = MagicMock()

    with (
        patch.object(dvwa, "SafeSession", return_value=public),
        patch.object(dvwa, "check_wildcard_cors", return_value=[]),
        patch.object(dvwa, "check_cors_credentials_misconfig", return_value=[]),
        patch.object(dvwa, "check_unauthenticated_access", return_value=[]),
        patch.object(dvwa, "login_dvwa", return_value=authenticated),
        patch.object(dvwa, "get_dvwa_security_level", return_value="low"),
        patch.object(dvwa, "check_rate_limit", return_value=[]),
        patch.object(dvwa, "check_sql_injection_error_based", return_value=[]),
        patch.object(dvwa, "check_sql_injection_boolean", return_value=[]),
        patch.object(dvwa, "check_reflected_xss", return_value=[]),
        patch.object(dvwa, "check_verbose_error_handling", return_value=[]),
    ):
        findings, _account = dvwa.run_dvwa_checks(
            username="admin",
            password="test-password",
        )

    stored_xss_check = next(
        check for check in findings.check_results if check["label"] == "Stored XSS"
    )
    assert stored_xss_check["status"] == "skipped"
    assert "persistent test data" in stored_xss_check["detail"]
    authenticated.close.assert_called_once()


def test_dvwa_stored_xss_stays_skipped_when_opt_in_flag_is_enabled():
    public = mock_context_session()
    authenticated = MagicMock()

    with (
        patch.object(dvwa, "SafeSession", return_value=public),
        patch.object(dvwa, "check_wildcard_cors", return_value=[]),
        patch.object(dvwa, "check_cors_credentials_misconfig", return_value=[]),
        patch.object(dvwa, "check_unauthenticated_access", return_value=[]),
        patch.object(dvwa, "login_dvwa", return_value=authenticated),
        patch.object(dvwa, "get_dvwa_security_level", return_value="low"),
        patch.object(dvwa, "check_rate_limit", return_value=[]),
        patch.object(dvwa, "check_sql_injection_error_based", return_value=[]),
        patch.object(dvwa, "check_sql_injection_boolean", return_value=[]),
        patch.object(dvwa, "check_reflected_xss", return_value=[]),
        patch.object(dvwa, "check_verbose_error_handling", return_value=[]),
    ):
        findings, _account = dvwa.run_dvwa_checks(
            username="admin",
            password="test-password",
            include_intrusive_checks=True,
        )

    stored_xss_check = next(
        check for check in findings.check_results if check["label"] == "Stored XSS"
    )
    assert stored_xss_check["status"] == "skipped"
    assert "persistent test data" in stored_xss_check["detail"]
    authenticated.close.assert_called_once()
