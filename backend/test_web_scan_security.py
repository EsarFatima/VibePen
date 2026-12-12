import requests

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


def test_secret_scan_reports_navigation_failures_as_incomplete(monkeypatch):
    monkeypatch.setattr(web_scan, "crawl", lambda _url: {
        "scripts": [],
        "pages": [{
            "url": "https://example.test/private?token=not-for-report",
            "status": "error",
            "error": "sensitive browser error",
        }],
    })

    findings, _crawled = web_scan.scan_site_secrets("https://example.test")

    assert findings == [{
        "error": "Some crawled pages or scripts could not be fully inspected.",
    }]


def test_secret_scan_reports_script_download_failures_as_incomplete(monkeypatch):
    monkeypatch.setattr(web_scan, "crawl", lambda _url: {
        "scripts": ["https://example.test/app.js"],
        "pages": [{"url": "https://example.test/", "status": "inspected"}],
    })

    class FakeSession:
        def __init__(self, _allowed_origins):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def get(self, _url, **_kwargs):
            raise requests.Timeout("private timeout detail")

    monkeypatch.setattr(web_scan, "SafeSession", FakeSession)

    findings, crawled = web_scan.scan_site_secrets("https://example.test")

    assert findings == [{
        "error": "Some crawled pages or scripts could not be fully inspected.",
    }]
    assert crawled["scripts_inspected"] == 0
    assert crawled["secret_scan_incomplete"] is True
