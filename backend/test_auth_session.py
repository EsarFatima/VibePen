
from unittest.mock import MagicMock, patch

import pytest

from detector.dynamic import auth_session as auth


BASE_URL = "http://localhost:8080"
TOKEN = "abcdef123456"


def response(url, text=""):
    return MagicMock(url=url, text=text)


def login_page():
    return response(
        f"{BASE_URL}/login.php",
        f'<input type="hidden" name="user_token" value="{TOKEN}">',
    )


def home_page():
    return response(f"{BASE_URL}/index.php", "Welcome to DVWA")


def security_page():
    return response(
        f"{BASE_URL}/security.php",
        (
            f'<input type="hidden" name="user_token" value="{TOKEN}">'
            '<option value="high" selected="selected">High</option>'
        ),
    )


def test_login_dvwa_success_returns_authenticated_session():
    session = MagicMock()
    session.get.side_effect = [login_page(), home_page()]

    with patch.object(auth, "SafeSession", return_value=session):
        result = auth.login_dvwa(BASE_URL, "admin", "password")

    assert result is session
    session.post.assert_called_once_with(
        f"{BASE_URL}/login.php",
        data={
            "username": "admin",
            "password": "password",
            "Login": "Login",
            "user_token": TOKEN,
        },
        timeout=5,
    )
    session.close.assert_not_called()


def test_login_dvwa_missing_credentials_does_not_create_session():
    with patch.object(auth, "SafeSession") as safe_session:
        with pytest.raises(ValueError, match="username and password are required"):
            auth.login_dvwa(BASE_URL)

    safe_session.assert_not_called()


def test_login_dvwa_missing_csrf_token_closes_session():
    session = MagicMock()
    session.get.return_value = response(
        f"{BASE_URL}/login.php",
        "<html>Login page without token</html>",
    )

    with patch.object(auth, "SafeSession", return_value=session):
        with pytest.raises(RuntimeError, match="CSRF token"):
            auth.login_dvwa(BASE_URL, "admin", "password")

    session.close.assert_called_once()


def test_login_dvwa_rejected_credentials_close_session():
    session = MagicMock()
    session.get.side_effect = [
        login_page(),
        response(f"{BASE_URL}/login.php", "Login failed"),
    ]

    with patch.object(auth, "SafeSession", return_value=session):
        with pytest.raises(RuntimeError, match="login failed"):
            auth.login_dvwa(BASE_URL, "admin", "wrong-password")

    session.close.assert_called_once()


def test_verify_session_valid_accepts_authenticated_home_page():
    session = MagicMock()
    session.get.return_value = home_page()

    assert auth.verify_session_valid(session, BASE_URL) is True


def test_verify_session_valid_rejects_login_redirect():
    session = MagicMock()
    session.get.return_value = response(
        f"{BASE_URL}/login.php",
        "Welcome",
    )

    assert auth.verify_session_valid(session, BASE_URL) is False


def test_set_dvwa_security_posts_token_and_checks_cookie():
    session = MagicMock()
    session.get.return_value = security_page()
    session.cookies.get.return_value = "high"

    auth.set_dvwa_security(session, BASE_URL, "high")

    session.post.assert_called_once_with(
        f"{BASE_URL}/security.php",
        data={
            "security": "high",
            "seclev_submit": "Submit",
            "user_token": TOKEN,
        },
        timeout=5,
    )
    session.cookies.get.assert_called_once_with("security")


def test_set_dvwa_security_rejects_invalid_level_before_request():
    session = MagicMock()

    with pytest.raises(ValueError, match="security level"):
        auth.set_dvwa_security(session, BASE_URL, "invalid")

    session.get.assert_not_called()
    session.post.assert_not_called()


def test_set_dvwa_security_rejects_missing_csrf_token():
    session = MagicMock()
    session.get.return_value = response(
        f"{BASE_URL}/security.php",
        "<html>No token</html>",
    )

    with pytest.raises(Exception, match="CSRF token"):
        auth.set_dvwa_security(session, BASE_URL, "low")

    session.post.assert_not_called()


def test_set_dvwa_security_rejects_wrong_cookie_value():
    session = MagicMock()
    session.get.return_value = security_page()
    session.cookies.get.return_value = "low"

    with pytest.raises(RuntimeError, match="did not apply"):
        auth.set_dvwa_security(session, BASE_URL, "high")


def test_get_dvwa_security_level_returns_selected_level():
    session = MagicMock()
    session.get.return_value = security_page()

    assert auth.get_dvwa_security_level(session, BASE_URL) == "high"


def test_get_dvwa_security_level_rejects_missing_selection():
    session = MagicMock()
    session.get.return_value = response(
        f"{BASE_URL}/security.php",
        '<option value="low">Low</option>',
    )

    with pytest.raises(RuntimeError, match="selected DVWA security level"):
        auth.get_dvwa_security_level(session, BASE_URL)


def test_get_dvwa_security_level_rejects_login_redirect():
    session = MagicMock()
    session.get.return_value = response(
        f"{BASE_URL}/login.php",
        "Login",
    )

    with pytest.raises(RuntimeError, match="not authenticated"):
        auth.get_dvwa_security_level(session, BASE_URL)
