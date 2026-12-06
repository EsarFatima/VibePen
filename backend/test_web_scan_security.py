from scanners import web_scan


def test_secret_script_downloads_are_same_origin_and_scheme_normalized(monkeypatch):
    calls = []

    monkeypatch.setattr(web_scan, "crawl", lambda _url: {
        "scripts": [
            "http://example.test/app.js",
            "https://example.test/secure.js",
            "http://other.test/foreign.js",
        ],
        "pages": [],
    })

    class FakeSession:
        def __init__(self, allowed_origins):
            assert allowed_origins == {"http://example.test:80"}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def get(self, url, **_kwargs):
            calls.append(url)
            return type("Response", (), {"content": b"", "text": ""})()

    monkeypatch.setattr(web_scan, "SafeSession", FakeSession)
    findings, crawled = web_scan.scan_site_secrets("example.test")

    assert findings == []
    assert crawled["pages"] == []
    assert calls == ["http://example.test/app.js"]
