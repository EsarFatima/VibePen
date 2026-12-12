import os
from urllib.parse import urlsplit

from fastapi import HTTPException, Request


def _origin_key(value: str | None) -> tuple[str, str, int] | None:
    if (
        not value
        or any(character.isspace() or ord(character) < 32 for character in value)
        or "?" in value
        or "#" in value
    ):
        return None
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.path
            or parsed.netloc.endswith(":")
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return parsed.scheme.lower(), parsed.hostname.lower(), port


def _referer_origin_key(value: str | None) -> tuple[str, str, int] | None:
    if not value or any(character.isspace() or ord(character) < 32 for character in value):
        return None
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.netloc.endswith(":")
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return parsed.scheme.lower(), parsed.hostname.lower(), port

def _configured_origin_key(value: str | None) -> tuple[str, str, int] | None:
    # APP_URL may contain a frontend path, unlike an incoming Origin header.
    if not value or "?" in value or "#" in value:
        return None
    return _referer_origin_key(value)


def _is_allowed_local_development_origin(
    value: str | None,
    *,
    is_referer: bool = False,
) -> bool:
    if os.getenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", "").strip().lower() not in {
        "1",
        "true",
        "yes",
        "on",
    }:
        return False
    origin_key = _referer_origin_key(value) if is_referer else _origin_key(value)
    return origin_key in {
        ("http", "localhost", 8443),
        ("http", "127.0.0.1", 8443),
        ("https", "localhost", 8443),
        ("https", "127.0.0.1", 8443),
    }


def require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    source_origin = (
        _origin_key(origin)
        if origin is not None
        else _referer_origin_key(referer)
    )
    configured_origin = _configured_origin_key(
    os.getenv("APP_URL", "http://localhost:8443")
)
    allowed_origins = {
        configured_origin,
        _referer_origin_key(str(request.base_url)),
    }
    if source_origin is None or (
        source_origin not in allowed_origins
        and not _is_allowed_local_development_origin(
            origin if origin is not None else referer,
            is_referer=origin is None,
        )
    ):
        raise HTTPException(
            status_code=403,
            detail="Cross-origin scan request rejected.",
        )
