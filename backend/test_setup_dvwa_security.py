import pytest

import setup_dvwa


class FakeResponse:
    def __init__(self, status_code=200, text=""):
        self.status_code = status_code
        self.text = text


class FakeSession:
    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.get_calls = []
        self.post_calls = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def close(self):
        self.closed = True

    def get(self, url, **kwargs):
        self.get_calls.append((url, kwargs))
        return self.responses.pop(0)

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        return self.responses.pop(0)


def enable_local_sandbox(monkeypatch):
    monkeypatch.setenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", "true")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://example.com:8080",
        "http://192.168.1.10:8080",
        "http://localhost:3000",
        "https://localhost:8080",
        "http://localhost:8080/path",
        "http://user:pass@localhost:8080",
    ],
)
def test_setup_rejects_unsafe_urls_before_creating_session(
    monkeypatch, url
):
    enable_local_sandbox(monkeypatch)

    def unexpected_session():
        pytest.fail("A session must not be created for an unsafe URL")

    monkeypatch.setattr(setup_dvwa, "SafeSession", unexpected_session)

    assert setup_dvwa.setup_dvwa(url) is False


def test_setup_rejects_local_url_when_sandbox_flag_is_disabled(monkeypatch):
    monkeypatch.delenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", raising=False)

    def unexpected_session():
        pytest.fail("A session must not be created when sandbox is disabled")

    monkeypatch.setattr(setup_dvwa, "SafeSession", unexpected_session)

    assert setup_dvwa.setup_dvwa("http://localhost:8080") is False


def test_setup_succeeds_and_closes_session(monkeypatch):
    enable_local_sandbox(monkeypatch)

    session = FakeSession(
        [
            FakeResponse(
                200,
                '<form><input name="user_token" value="abc123"></form>',
            ),
            FakeResponse(200, "The database has been created."),
        ]
    )
    monkeypatch.setattr(setup_dvwa, "SafeSession", lambda: session)

    assert setup_dvwa.setup_dvwa("http://localhost:8080/") is True
    assert session.closed is True
    assert len(session.get_calls) == 1
    assert len(session.post_calls) == 1

    posted_data = session.post_calls[0][1]["data"]
    assert posted_data["user_token"] == "abc123"
    assert posted_data["create_db"] == "Create / Reset Database"


def test_setup_returns_false_for_unconfirmed_success(monkeypatch):
    enable_local_sandbox(monkeypatch)

    session = FakeSession(
        [
            FakeResponse(
                200,
                '<input name="user_token" value="abc123">',
            ),
            FakeResponse(200, "An unexpected response."),
        ]
    )
    monkeypatch.setattr(setup_dvwa, "SafeSession", lambda: session)

    assert setup_dvwa.setup_dvwa() is False
    assert session.closed is True


def test_setup_closes_session_when_request_fails(monkeypatch):
    enable_local_sandbox(monkeypatch)

    class FailingSession(FakeSession):
        def get(self, url, **kwargs):
            raise setup_dvwa.requests.ConnectionError("test connection failure")

    session = FailingSession()
    monkeypatch.setattr(setup_dvwa, "SafeSession", lambda: session)

    assert setup_dvwa.setup_dvwa() is False
    assert session.closed is True


def test_setup_returns_false_when_csrf_token_is_missing(monkeypatch):
    enable_local_sandbox(monkeypatch)

    session = FakeSession([FakeResponse(200, "<html>No token</html>")])
    monkeypatch.setattr(setup_dvwa, "SafeSession", lambda: session)

    assert setup_dvwa.setup_dvwa() is False
    assert session.closed is True
    assert session.post_calls == []
