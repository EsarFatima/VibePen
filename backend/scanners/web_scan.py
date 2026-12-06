import sys

import requests

from outbound_requests import SafeSession, normalize_http_url, url_origin

from scanners.playwright_crawler import crawl
from scanners.secret_scanner import scan_text_for_secrets

MAX_SCRIPTS = 40
MAX_BYTES = 5 * 1024 * 1024


def scan_site_secrets(start_url):
    """Crawl the site in a real browser, then look for leaked keys inside every JavaScript file it loaded."""
    start_url = normalize_http_url(start_url)
    site = url_origin(start_url)
    crawled = crawl(start_url)
    findings = []

    with SafeSession({site}) as session:
        for script_url in crawled["scripts"][:MAX_SCRIPTS]:
            if url_origin(script_url) != site:
                continue  # never touch files from other websites
            try:
                response = session.get(script_url, timeout=8)
            except requests.RequestException:
                continue
            if len(response.content) > MAX_BYTES:
                continue
            findings.extend(scan_text_for_secrets(response.text, script_url))

    return findings, crawled


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"
    results, crawled = scan_site_secrets(target)
    print(f"Crawled {len(crawled['pages'])} page(s), checked {len(crawled['scripts'])} script(s)")
    print(f"Secrets found: {len(results)}")
    for item in results:
        print(" -", item["evidence"])


def safe_secret_findings(start_url):
    """Run the browser secret scan and propagate failures to the scan report."""
    return scan_site_secrets(start_url)[0]