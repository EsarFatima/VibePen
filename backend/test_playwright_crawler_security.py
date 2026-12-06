import socket

import pytest

from scanners import playwright_crawler as crawler


def dns_answers(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (address, 0))]


class FakeRoute:
    def __init__(self, url, resource_type="document"):
        self.request = type(
            "Request",
            (),
            {"url": url, "resource_type": resource_type},
        )()
        self.aborted = False
        self.continued = False

    def abort(self):
        self.aborted = True

    def continue_(self):
        self.continued = True


def install_fake_browser(monkeypatch, websocket_support=True):
    state = {}

    class Page:
        url = ""

        def goto(self, url, **_kwargs):
            if state.get("fail_navigation"):
                raise RuntimeError("sensitive browser navigation detail")
            route = FakeRoute(url)
            state["handler"](route)
            state["initial_route"] = route
            self.url = url

        def wait_for_timeout(self, _timeout):
            pass

        def title(self):
            return "Fake"

        def on(self, _event, _callback):
            pass

        def evaluate(self, _script):
            if state.get("raise_evaluate"):
                raise RuntimeError("simulated page extraction failure")
            if "document.forms" in _script:
                return state.get("forms", [])
            if "querySelectorAll" in _script:
                return state.get("links", [])
            return []

    class Context:
        def route(self, _pattern, handler):
            state["handler"] = handler

        def route_web_socket(self, _pattern, handler):
            state["websocket_handler"] = handler

        def new_page(self):
            return Page()

        def close(self):
            state["context_closed"] = True

    if not websocket_support:
        del Context.route_web_socket

    class Browser:
        def new_context(self, **kwargs):
            state["context_options"] = kwargs
            return Context()

        def close(self):
            state["browser_closed"] = True

    class Playwright:
        class Chromium:
            def launch(self, **kwargs):
                state["launch_args"] = kwargs.get("args", [])
                return Browser()

        chromium = Chromium()

    class Manager:
        def __enter__(self):
            return Playwright()

        def __exit__(self, *_args):
            pass

    monkeypatch.setattr(crawler, "sync_playwright", Manager)
    return state


def test_playwright_blocks_cross_origin_subresources_and_allows_sandbox(monkeypatch):
    state = install_fake_browser(monkeypatch)
    monkeypatch.setenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", "true")
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("127.0.0.1"),
    )

    result = crawler.crawl("http://localhost:3000/")

    assert result["pages"][0].get("title") == "Fake"
    assert state["initial_route"].continued is True
    assert state["context_options"]["service_workers"] == "block"
    assert "--host-resolver-rules=MAP localhost 127.0.0.1" in state["launch_args"]

    cross_origin = FakeRoute("http://127.0.0.1:8080/private", "fetch")
    state["handler"](cross_origin)
    assert cross_origin.aborted is True

    websocket = type(
        "WebSocket",
        (),
        {
            "connect_to_server": lambda self: pytest.fail(
                "WebSocket connections must remain blocked."
            )
        },
    )()
    state["websocket_handler"](websocket)


def test_playwright_rechecks_dns_for_later_subresource(monkeypatch):
    state = install_fake_browser(monkeypatch)

    # Initial resolution and initial navigation are public.
    # A later subresource resolution changes to a private address.
    answers = iter(
        [
            dns_answers("93.184.216.34"),
            dns_answers("93.184.216.34"),
            dns_answers("169.254.169.254"),
        ]
    )
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: next(answers),
    )

    crawler.crawl("https://example.com/")

    subresource = FakeRoute(
        "https://example.com/static/app.js",
        "script",
    )
    state["handler"](subresource)

    assert subresource.aborted is True
    assert subresource.continued is False


def test_playwright_fails_closed_without_websocket_routing(monkeypatch):
    state = install_fake_browser(monkeypatch, websocket_support=False)
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("93.184.216.34"),
    )

    with pytest.raises(RuntimeError, match="WebSocket routing"):
        crawler.crawl("https://example.com/")

    assert state["context_closed"] is True
    assert state["browser_closed"] is True


def test_playwright_closes_context_and_browser_after_page_error(monkeypatch):
    state = install_fake_browser(monkeypatch)
    state["raise_evaluate"] = True
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("93.184.216.34"),
    )

    result = crawler.crawl("https://example.com/")

    assert result["pages"][0]["status"] == "error"
    assert result["pages"][0]["error"] == "Page content could not be inspected."
    assert "simulated page extraction failure" not in repr(result)
    assert state["context_closed"] is True
    assert state["browser_closed"] is True


def test_playwright_records_navigation_timeout_without_exception_details(monkeypatch):
    state = install_fake_browser(monkeypatch)
    state["fail_navigation"] = True
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("93.184.216.34"),
    )

    result = crawler.crawl("https://example.com/")

    assert result["pages"] == [{
        "url": "https://example.com",
        "status": "error",
        "error": "Page navigation could not complete.",
        "error_type": "RuntimeError",
    }]
    assert "sensitive browser navigation detail" not in repr(result)
    assert state["context_closed"] is True
    assert state["browser_closed"] is True


def test_playwright_records_in_scope_links_and_ignores_external_links(monkeypatch):
    state = install_fake_browser(monkeypatch)
    state["links"] = [
        "https://example.com/docs?token=private",
        "https://outside.example/private",
    ]
    state["forms"] = [
        {"action": "https://example.com/search", "method": "get", "inputs": ["q:text"]},
        {"action": "https://outside.example/submit", "method": "post", "inputs": ["x:text"]},
    ]
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("93.184.216.34"),
    )

    result = crawler.crawl("https://example.com/")

    assert result["links"] == [
        "https://example.com/docs?token=private",
    ]
    assert all("outside.example" not in url for url in result["links"])
    assert len(result["forms"]) == 1
    assert len(result["pages"]) == 2
    assert all(page["status"] == "inspected" for page in result["pages"])


def test_playwright_marks_page_limit_as_incomplete_coverage(monkeypatch):
    state = install_fake_browser(monkeypatch)
    state["links"] = [f"https://example.com/page-{index}" for index in range(12)]
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("93.184.216.34"),
    )

    result = crawler.crawl("https://example.com/")

    assert len(result["pages"]) == crawler.MAX_PAGES
    assert result["page_limit_reached"] is True


def test_playwright_aborts_request_on_unexpected_validation_error(monkeypatch):
    state = install_fake_browser(monkeypatch)
    monkeypatch.setenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", "true")
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("127.0.0.1"),
    )

    crawler.crawl("http://localhost:3000/")

    def unexpected_error(_url):
        raise RuntimeError("simulated validation failure")

    monkeypatch.setattr(crawler, "validate_url", unexpected_error)

    route = FakeRoute("http://localhost:3000/static/app.js", "script")
    state["handler"](route)

    assert route.aborted is True
    assert route.continued is False


@pytest.mark.parametrize("invalid_limit", [0, -1, 11, True, 1.5, "10"])
def test_playwright_rejects_invalid_page_limits(monkeypatch, invalid_limit):
    state = install_fake_browser(monkeypatch)

    with pytest.raises(ValueError, match="max_pages"):
        crawler.crawl("https://example.com/", max_pages=invalid_limit)

    # Invalid limits are rejected before launching a browser.
    assert "launch_args" not in state
