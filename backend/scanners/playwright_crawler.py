import ipaddress
import sys
from urllib.parse import urldefrag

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
MAX_PAGE_REQUESTS = 300
MAX_LINKS = 200
MAX_FORMS = 100
MAX_SCRIPTS = 100
MAX_API_CALLS = 200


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
        "links": set(),
        "scripts": set(),
        "api_calls": set(),
        "requests_inspected": 0,
        "blocked_requests": 0,
        "out_of_scope_requests_blocked": 0,
        "resource_limit_reached": False,
        "link_limit_reached": False,
        "page_limit_reached": False,
    }
    form_signatures = set()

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
                    if result["requests_inspected"] >= MAX_PAGE_REQUESTS:
                        result["resource_limit_reached"] = True
                        _abort_route(route)
                        return
                    result["requests_inspected"] += 1
                    request_origin = url_origin(request.url)

                    if request_origin != site:
                        result["out_of_scope_requests_blocked"] += 1
                        route.abort()
                        return

                    validate_url(request.url)
                    route.continue_()

                except Exception:
                    # Unexpected validation or routing errors must fail closed.
                    result["blocked_requests"] += 1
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
                    if len(result["scripts"]) < MAX_SCRIPTS:
                        result["scripts"].add(response.url)
                    else:
                        result["resource_limit_reached"] = True
                elif request.resource_type in ("fetch", "xhr"):
                    if len(result["api_calls"]) < MAX_API_CALLS:
                        result["api_calls"].add(
                            (request.method, response.url, response.status)
                        )
                    else:
                        result["resource_limit_reached"] = True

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
                        {
                            "url": url,
                            "status": "error",
                            "error": "Page navigation could not complete.",
                            "error_type": type(error).__name__,
                        }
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
                            "status": "error",
                            "error": "Navigation was redirected outside the allowed origin.",
                        }
                    )
                    continue

                try:
                    title = page.title()
                    forms = page.evaluate(
                        f"""() => [...document.forms].slice(0, {MAX_FORMS}).map(f => ({{
                        action: f.action,
                        method: f.method,
                        inputs: [...f.elements].slice(0, 50)
                            .filter(e => e.name)
                            .map(e => e.name + ':' + e.type)
                        }}))"""
                    )

                    links = page.evaluate(
                        f"""() => [...document.querySelectorAll('a[href]')]
                            .slice(0, {MAX_LINKS})
                            .map(a => a.href)"""
                    )
                except Exception as error:
                    result["pages"].append({
                        "url": url,
                        "status": "error",
                        "error": "Page content could not be inspected.",
                        "error_type": type(error).__name__,
                    })
                    continue

                result["pages"].append({
                    "url": url,
                    "title": title,
                    "status": "inspected",
                })

                for form in forms:
                    if len(result["forms"]) >= MAX_FORMS:
                        result["resource_limit_reached"] = True
                        break
                    try:
                        if url_origin(form.get("action", url)) != site:
                            continue
                    except UnsafeTargetError:
                        continue
                    signature = (
                        form.get("action", ""),
                        form.get("method", ""),
                        tuple(form.get("inputs", [])),
                    )
                    if signature in form_signatures:
                        continue
                    form_signatures.add(signature)
                    form["page"] = url
                    result["forms"].append(form)

                for link in links:
                    link = clean(link)
                    try:
                        if url_origin(link) != site:
                            continue
                    except UnsafeTargetError:
                        continue

                    if link not in visited and link not in to_visit:
                        if len(result["links"]) >= MAX_LINKS:
                            result["link_limit_reached"] = True
                        else:
                            result["links"].add(link)
                            to_visit.append(link)

            if to_visit and len(visited) >= max_pages:
                result["page_limit_reached"] = True

        finally:
            # Close both resources even if page creation or extraction fails.
            try:
                if context is not None:
                    context.close()
            finally:
                if browser is not None:
                    browser.close()

    result["links"] = sorted(result["links"])
    result["scripts"] = sorted(result["scripts"])
    result["api_calls"] = [
        {"method": method, "url": url, "status": status}
        for method, url, status in sorted(result["api_calls"])
    ]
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
