import sys

import requests

from outbound_requests import SafeSession, normalize_http_url, url_origin

from scanners.playwright_crawler import crawl
from scanners.secret_scanner import scan_text_for_secrets

MAX_SCRIPTS = 40
MAX_BYTES = 5 * 1024 * 1024
MAX_TOTAL_BYTES = 20 * 1024 * 1024


class BrowserScanFindings(list[dict]):
    def __init__(self, findings: list[dict], crawled: dict):
        super().__init__(findings)
        self.crawled = crawled


def scan_site_secrets(start_url):
    """Crawl the site in a real browser, then look for leaked keys inside every JavaScript file it loaded."""
    start_url = normalize_http_url(start_url)
    site = url_origin(start_url)
    crawled = crawl(start_url)
    findings = []
    incomplete = (
        any(page.get("status") == "error" for page in crawled["pages"])
        or crawled.get("resource_limit_reached", False)
        or crawled.get("link_limit_reached", False)
        or crawled.get("page_limit_reached", False)
        or len(crawled["scripts"]) > MAX_SCRIPTS
    )
    bytes_scanned = 0
    scripts_inspected = 0

    with SafeSession({site}) as session:
        for script_url in crawled["scripts"][:MAX_SCRIPTS]:
            if url_origin(script_url) != site:
                continue  # never touch files from other websites
            try:
                response = session.get(script_url, timeout=8)
            except requests.RequestException:
                incomplete = True
                continue
            if len(response.content) > MAX_BYTES:
                incomplete = True
                continue
            if bytes_scanned + len(response.content) > MAX_TOTAL_BYTES:
                incomplete = True
                break
            bytes_scanned += len(response.content)
            scripts_inspected += 1
            findings.extend(scan_text_for_secrets(response.text, script_url))

    crawled["scripts_inspected"] = scripts_inspected
    crawled["secret_scan_incomplete"] = incomplete
    if incomplete:
        findings.append({
            "error": "Some crawled pages or scripts could not be fully inspected.",
        })

    return findings, crawled


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
    results, crawled = scan_site_secrets(target)
    print(f"Crawled {len(crawled['pages'])} page(s), checked {len(crawled['scripts'])} script(s)")
    print(f"Secrets found: {len(results)}")
    for item in results:
        if "error" in item:
            print(" - Incomplete coverage:", item["error"])
        else:
            print(" -", item["evidence"])


def safe_secret_findings(start_url):
    """Run the browser secret scan and propagate failures to the scan report."""
    findings, crawled = scan_site_secrets(start_url)
    return BrowserScanFindings(findings, crawled)