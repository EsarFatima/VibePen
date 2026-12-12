#!/usr/bin/env python3
"""
Initialize the local DVWA sandbox database.

This operation can reset the DVWA database. It is deliberately restricted
to an explicitly enabled local sandbox on HTTP port 8080.
"""

import time
from urllib.parse import urlsplit

import requests
from bs4 import BeautifulSoup

from outbound_requests import (
    SANDBOX_HOSTS,
    is_local_sandbox_url,
    local_sandbox_enabled,
    SafeSession,
)


def _is_allowed_dvwa_setup_url(base_url: str) -> bool:
    """Accept only an explicitly enabled local DVWA endpoint on port 8080."""
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
    except (TypeError, ValueError):
        return False

    host = (parsed.hostname or "").lower().rstrip(".")

    return (
        local_sandbox_enabled()
        and parsed.scheme.lower() == "http"
        and host in SANDBOX_HOSTS
        and port == 8080
        and parsed.username is None
        and parsed.password is None
        and parsed.path in ("", "/")
        and not parsed.query
        and not parsed.fragment
        and is_local_sandbox_url(base_url)
    )


def setup_dvwa(base_url: str = "http://localhost:8080") -> bool:
    """
    Initialize the local DVWA database.

    Returns True only when the response explicitly confirms successful
    creation, reset, or prior existence of the database.
    """
    base_url = base_url.rstrip("/")

    # Validate before creating a session or making any network request.
    if not _is_allowed_dvwa_setup_url(base_url):
        print(
            "[!] Refusing DVWA setup: only an enabled local sandbox "
            "at localhost:8080 is permitted."
        )
        return False

    setup_url = f"{base_url}/setup.php"

    try:
        with SafeSession() as session:
            print(f"[*] Fetching local DVWA setup page from {setup_url}...")
            setup_page = session.get(setup_url, timeout=5)

            if setup_page.status_code != 200:
                print(
                    f"[!] Setup page returned status "
                    f"{setup_page.status_code}"
                )
                return False

            soup = BeautifulSoup(setup_page.text, "html.parser")
            token_input = soup.find("input", attrs={"name": "user_token"})
            csrf_token = token_input.get("value") if token_input else None

            if not csrf_token:
                print("[!] Could not find the DVWA CSRF token.")
                return False

            print("[*] Submitting the local database setup request...")
            response = session.post(
                setup_url,
                data={
                    "create_db": "Create / Reset Database",
                    "user_token": csrf_token,
                },
                timeout=5,
            )

            if response.status_code != 200:
                print(
                    f"[!] Setup request returned status "
                    f"{response.status_code}"
                )
                return False

            response_text = response.text.lower()

            if (
                "database has been created" in response_text
                or "database has been reset" in response_text
                or "database already exists" in response_text
                or "already exists" in response_text
            ):
                print("[+] DVWA database setup confirmed.")
                return True

            print("[!] DVWA did not explicitly confirm database setup.")
            return False

    except requests.RequestException as exc:
        print(f"[!] Could not complete local DVWA setup: {exc}")
        return False
    except Exception as exc:
        print(f"[!] DVWA setup error: {exc}")
        return False


if __name__ == "__main__":
    print("=" * 60)
    print("Local DVWA Database Initialization")
    print("=" * 60)
    print("\n[*] Waiting for the local DVWA container...")
    time.sleep(3)

    if setup_dvwa():
        print("\n[+] Setup complete.")
        raise SystemExit(0)

    print("\n[!] Setup failed. Check that the local DVWA container is running.")
    raise SystemExit(1)
