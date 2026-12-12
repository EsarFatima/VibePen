import requests

from target_detection import detect_target


class FakeResponse:
    def __init__(self, status_code=404, text="", body=None):
        self.status_code = status_code
        self.text = text
        self._body = body or {}

    def json(self):
        return self._body


def test_target_detection_normalizes_bare_host_and_preserves_juice_shop(monkeypatch):
    seen = []

    class FakeSession:
        def __init__(self, allowed_origins):
            assert allowed_origins == {"http://localhost:3000"}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def get(self, url, **_kwargs):
            seen.append(url)
            return FakeResponse(200, body={"status": "success", "data": []})

    monkeypatch.setattr("target_detection.SafeSession", FakeSession)
    profile = detect_target("localhost:3000")

    assert profile.kind == "juice_shop"
    assert seen == ["http://localhost:3000/rest/products/search"]


def test_target_detection_preserves_dvwa_detection(monkeypatch):
    seen = []

    class FakeSession:
        def __init__(self, allowed_origins):
            assert allowed_origins == {"http://example.test:8080"}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def get(self, url, **_kwargs):
            seen.append(url)
            if url.endswith("/login.php"):
                return FakeResponse(200, text="Damn Vulnerable Web Application")
            return FakeResponse()

    monkeypatch.setattr("target_detection.SafeSession", FakeSession)
    profile = detect_target("example.test:8080")

    assert profile.kind == "dvwa"
    assert seen == [
        "http://example.test:8080/rest/products/search",
        "http://example.test:8080/login.php",
    ]


def test_target_detection_rejects_cross_origin_redirects(monkeypatch):
    calls = []

    class FakeSession:
        def __init__(self, allowed_origins):
            self.allowed_origins = allowed_origins

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def get(self, url, **_kwargs):
            calls.append(url)
            raise requests.ConnectionError("redirect rejected")

    monkeypatch.setattr("target_detection.SafeSession", FakeSession)
    profile = detect_target("https://example.test")

    assert profile.kind == "generic"
    assert calls == [
        "https://example.test/rest/products/search",
        "https://example.test/login.php",
    ]
