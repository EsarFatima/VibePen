import ipaddress
import sys
from urllib.parse import urldefrag, urlparse

from outbound_requests import (
    UnsafeTargetError,
    normalize_http_url,
    resolve_validated_url,
    url_origin,
    validate_url,
)

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

MAX_PAGES = 10
PAGE_TIMEOUT_MS = 15000


def clean(url):
    """Keep application hash routes while removing ordinary fragments."""
    base, fragment = urldefrag(url)
    base = base.rstrip("/")
    return f"{base}/#{fragment}" if fragment.startswith("/") else base


def _abort_route(route):
    """Best-effort abort; never allow a request after a validation failure."""
    try:
        route.abort()
    except Exception:
        pass


def crawl(start_url, max_pages=MAX_PAGES):
    """
    Crawl a site in a real browser without leaving its original origin.

    Browser connections to DNS hostnames are pinned to the initially
    validated address. Every intercepted HTTP request is validated again.
    WebSockets are blocked during crawling.
    """
    if sync_playwright is None:
        raise RuntimeError("Playwright is not installed.")

    if (
        isinstance(max_pages, bool)
        or not isinstance(max_pages, int)
        or not 1 <= max_pages <= MAX_PAGES
    ):
        raise ValueError(f"max_pages must be between 1 and {MAX_PAGES}.")

    start_url = normalize_http_url(start_url)
    site = url_origin(start_url)
    host, _port, pinned_address = resolve_validated_url(start_url)

    to_visit = [clean(start_url)]
    visited = set()
    result = {
        "pages": [],
        "forms": [],
        "scripts": set(),
        "api_calls": set(),
    }

    with sync_playwright() as p:
        browser = None
        context = None

        try:
            launch_args = ["--no-proxy-server"]

            try:
                ipaddress.ip_address(host)
            except ValueError:
                mapped_address = (
                    f"[{pinned_address}]"
                    if ":" in pinned_address
                    else pinned_address
                )
                launch_args.append(
                    f"--host-resolver-rules=MAP {host} {mapped_address}"
                )

            browser = p.chromium.launch(
                headless=True,
                args=launch_args,
            )

            context = browser.new_context(service_workers="block")

            def stay_on_site(route):
                request = route.request

                try:
                    request_origin = url_origin(request.url)

                    if request_origin != site:
                        route.abort()
                        return

                    validate_url(request.url)
                    route.continue_()

                except Exception:
                    # Unexpected validation or routing errors must fail closed.
                    _abort_route(route)

            context.route("**/*", stay_on_site)

            if not hasattr(context, "route_web_socket"):
                raise RuntimeError(
                    "Playwright must support WebSocket routing for safe crawling."
                )

            # WebSockets remain blocked because the handler never connects
            # them to a server. Avoid close() inside this sync API callback.
            context.route_web_socket(
                "**/*",
                lambda _websocket_route: None,
            )

            page = context.new_page()

            def on_response(response):
                try:
                    response_origin = url_origin(response.url)
                except UnsafeTargetError:
                    return

                if response_origin != site:
                    return

                request = response.request

                if request.resource_type == "script":
                    result["scripts"].add(response.url)
                elif request.resource_type in ("fetch", "xhr"):
                    result["api_calls"].add(
                        f"{request.method} {response.url} -> {response.status}"
                    )

            page.on("response", on_response)

            while to_visit and len(visited) < max_pages:
                url = to_visit.pop(0)

                if url in visited:
                    continue

                visited.add(url)

                try:
                    page.goto(
                        url,
                        wait_until="domcontentloaded",
                        timeout=PAGE_TIMEOUT_MS,
                    )
                    page.wait_for_timeout(1500)
                except Exception as error:
                    result["pages"].append(
                        {"url": url, "error": "skipped: " + str(error)[:60]}
                    )
                    continue

                try:
                    final_origin = url_origin(page.url)
                except UnsafeTargetError:
                    final_origin = None

                if final_origin != site:
                    result["pages"].append(
                        {
                            "url": url,
                            "error": "skipped: redirected to another website",
                        }
                    )
                    continue

                result["pages"].append(
                    {"url": url, "title": page.title()}
                )

                forms = page.evaluate(
                    """() => [...document.forms].map(f => ({
                        action: f.action,
                        method: f.method,
                        inputs: [...f.elements]
                            .filter(e => e.name)
                            .map(e => e.name + ':' + e.type)
                    }))"""
                )

                for form in forms:
                    form["page"] = url
                    result["forms"].append(form)

                links = page.evaluate(
                    "() => [...document.querySelectorAll('a[href]')].map(a => a.href)"
                )

                for link in links:
                    parsed = urlparse(link)
                    link = clean(link)

                    if parsed.scheme in ("http", "https"):
                        try:
                            if url_origin(link) == site and link not in visited:
                                to_visit.append(link)
                        except UnsafeTargetError:
                            continue

        finally:
            # Close both resources even if page creation or extraction fails.
            try:
                if context is not None:
                    context.close()
            finally:
                if browser is not None:
                    browser.close()

    result["scripts"] = sorted(result["scripts"])
    result["api_calls"] = sorted(result["api_calls"])
    return result


if __name__ == "__main__":
    target = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "https://example.com"
    )

    found = crawl(target)

    print(f"\nPages visited: {len(found['pages'])}")
    for item in found["pages"]:
        print("  -", item["url"], "|", item.get("title") or item.get("error"))

    print(f"\nForms found: {len(found['forms'])}")
    for form in found["forms"]:
        print("  -", form["method"].upper(), form["action"], form["inputs"])

    print(f"\nJavaScript files: {len(found['scripts'])}")
    for script in found["scripts"]:
        print("  -", script)

    print(f"\nBackground requests: {len(found['api_calls'])}")
    for call in found["api_calls"]:
        print("  -", call)
