"""Shared SSRF protections for outbound HTTP requests."""

import ipaddress
import os
import socket
import threading
from urllib.parse import urlsplit

import requests
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError

SANDBOX_HOSTS = {"localhost", "127.0.0.1", "::1"}
SANDBOX_PORTS = {3000, 8080}
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_REQUEST_TIMEOUT_SECONDS = 30
DEFAULT_REQUEST_TIMEOUT_SECONDS = 10
RESPONSE_CHUNK_BYTES = 64 * 1024
ALLOW_LOCAL_SANDBOX_ENV = "VIBEPEN_ALLOW_LOCAL_SANDBOX"


def local_sandbox_enabled() -> bool:
    return os.environ.get(ALLOW_LOCAL_SANDBOX_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def is_local_sandbox_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    return (
        local_sandbox_enabled()
        and parsed.scheme.lower() == "http"
        and parsed.hostname is not None
        and parsed.hostname.lower().rstrip(".") in SANDBOX_HOSTS
        and port in SANDBOX_PORTS
        and parsed.username is None
        and parsed.password is None
    )


class UnsafeTargetError(requests.exceptions.ConnectionError):
    """Raised when an outbound request targets a disallowed address."""


class ResponseTooLargeError(requests.RequestException):
    """Raised when a scanner response exceeds the configured read limit."""


def _validated_verify_setting(verify: bool | str | os.PathLike) -> bool | str:
    if verify is True:
        return True
    if isinstance(verify, os.PathLike):
        verify = os.fspath(verify)
    if isinstance(verify, str) and verify and (os.path.isfile(verify) or os.path.isdir(verify)):
        return verify
    raise UnsafeTargetError("TLS certificate verification must remain enabled with a valid CA path.")


def _host_addresses(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        literal = ipaddress.ip_address(host.split("%", 1)[0])
        return [literal]
    except ValueError:
        pass

    try:
        results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise UnsafeTargetError(f"Could not resolve outbound host '{host}'.") from error

    addresses = []
    for result in results:
        try:
            addresses.append(ipaddress.ip_address(result[4][0].split("%", 1)[0]))
        except ValueError as error:
            raise UnsafeTargetError(f"Host '{host}' resolved to an invalid IP address.") from error
    if not addresses:
        raise UnsafeTargetError(f"Host '{host}' did not resolve to an IP address.")
    return list(dict.fromkeys(addresses))


def resolve_safe_host(host: str, port: int) -> list[str]:
    """Resolve a host and reject private, reserved, or otherwise non-global addresses."""
    if not isinstance(host, str):
        raise UnsafeTargetError("Outbound host or port is invalid.")
    host = host.strip().lower().rstrip(".")
    if not host or isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise UnsafeTargetError("Outbound host or port is invalid.")

    addresses = _host_addresses(host, port)
    is_sandbox_host = host in SANDBOX_HOSTS
    if is_sandbox_host:
        if (
            not local_sandbox_enabled()
            or port not in SANDBOX_PORTS
            or not all(address.is_loopback for address in addresses)
        ):
            raise UnsafeTargetError("Only localhost sandbox services on ports 3000 and 8080 are allowed.")
    elif not all(address.is_global for address in addresses):
        raise UnsafeTargetError("Outbound requests to private or non-global IP addresses are blocked.")
    return [str(address) for address in addresses]


def _parse_http_url(url: str) -> tuple[str, int]:
    if not isinstance(url, str) or not url or url != url.strip() or any(ord(char) < 32 for char in url):
        raise UnsafeTargetError("Outbound URL is invalid.")
    try:
        parsed = urlsplit(url)
        parsed_port = parsed.port
        port = parsed_port if parsed_port is not None else (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as error:
        raise UnsafeTargetError("Outbound URL is invalid.") from error
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise UnsafeTargetError("Only credential-free HTTP(S) URLs are allowed.")
    host = parsed.hostname.lower().rstrip(".")
    if "%" in host:
        raise UnsafeTargetError("Scoped IP addresses and percent-encoded hostnames are not allowed.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise UnsafeTargetError("Outbound hostname is invalid.") from error
    else:
        host = address.compressed
    return host, port


def normalize_http_url(url: str) -> str:
    """Add the default HTTP scheme when a caller supplies a bare host or URL."""
    if not isinstance(url, str) or not url or url != url.strip():
        raise UnsafeTargetError("Outbound URL is invalid.")
    if "://" not in url:
        try:
            address = ipaddress.ip_address(url)
        except ValueError:
            address = None
        if address is not None and address.version == 6:
            url = f"http://[{address.compressed}]"
    try:
        parsed = urlsplit(url)
    except ValueError as error:
        raise UnsafeTargetError("Outbound URL is invalid.") from error
    if "://" in url and parsed.scheme.lower() not in ("http", "https"):
        raise UnsafeTargetError("Only HTTP(S) URLs are allowed.")
    if parsed.scheme.lower() not in ("http", "https"):
        url = f"http://{url}"
    _parse_http_url(url)
    return url


def url_origin(url: str) -> str:
    """Return a normalized HTTP origin, including its effective port."""
    host, port = _parse_http_url(url)
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    display_host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{display_host}:{port}"


def _preferred_address(addresses: list[str]) -> str:
    return next(
        (address for address in addresses if ipaddress.ip_address(address).version == 4),
        addresses[0],
    )


def validate_url(url: str) -> tuple[str, int]:
    """Validate an HTTP(S) URL and its complete DNS answer set."""
    host, port = _parse_http_url(url)
    resolve_safe_host(host, port)
    return host, port


def resolve_validated_url(url: str) -> tuple[str, int, str]:
    """Validate an HTTP(S) URL and return one address suitable for connection pinning."""
    host, port = _parse_http_url(url)
    addresses = resolve_safe_host(host, port)
    return host, port, _preferred_address(addresses)


class SafeSession(requests.Session):
    """Requests session that validates each request, including every redirect hop."""

    def __init__(self, allowed_origins: set[str] | None = None) -> None:
        super().__init__()
        self.max_redirects = MAX_REDIRECTS
        self.trust_env = False
        self.allowed_origins = (
            {url_origin(origin if "://" in origin else f"http://{origin}") for origin in allowed_origins}
            if allowed_origins is not None
            else None
        )
        self._request_origin: str | None = None
        adapter = PinnedHTTPAdapter()
        self.mount("http://", adapter)
        self.mount("https://", adapter)

    def send(self, request, **kwargs):
        kwargs["verify"] = _validated_verify_setting(kwargs.get("verify"))
        timeout = kwargs.get("timeout")
        if timeout is None:
            kwargs["timeout"] = DEFAULT_REQUEST_TIMEOUT_SECONDS
        elif isinstance(timeout, tuple):
            kwargs["timeout"] = tuple(
                min(value, MAX_REQUEST_TIMEOUT_SECONDS)
                if isinstance(value, (int, float))
                else MAX_REQUEST_TIMEOUT_SECONDS
                for value in timeout
            )
        elif isinstance(timeout, (int, float)):
            kwargs["timeout"] = min(timeout, MAX_REQUEST_TIMEOUT_SECONDS)
        validate_url(request.url)
        if kwargs.get("proxies") and any(kwargs["proxies"].values()):
            raise UnsafeTargetError("Outbound proxy configuration is blocked.")
        origin = url_origin(request.url)
        if self.allowed_origins is not None:
            if origin not in self.allowed_origins:
                raise UnsafeTargetError("Redirects outside the requested site are blocked.")
        elif self._request_origin is None:
            self._request_origin = origin
        elif origin != self._request_origin:
            raise UnsafeTargetError("Redirects outside the requested origin are blocked.")
        caller_requested_stream = kwargs.get("stream", self.stream)
        kwargs["stream"] = True
        response = super().send(request, **kwargs)
        if caller_requested_stream:
            return response

        content_length = response.headers.get("Content-Length")
        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_BYTES:
                    response.close()
                    raise ResponseTooLargeError(
                        "Outbound response exceeds the configured size limit."
                    )
            except ValueError:
                pass

        try:
            if response._content is not False:
                body = bytes(response._content or b"")
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ResponseTooLargeError(
                        "Outbound response exceeds the configured size limit."
                    )
            else:
                chunks = bytearray()
                for chunk in response.iter_content(chunk_size=RESPONSE_CHUNK_BYTES):
                    if len(chunks) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise ResponseTooLargeError(
                            "Outbound response exceeds the configured size limit."
                        )
                    chunks.extend(chunk)
                body = bytes(chunks)
            response._content = body
            response._content_consumed = True
        except Exception:
            response.close()
            raise
        response.close()
        return response


def safe_get(url: str, **kwargs) -> requests.Response:
    """Perform a one-off GET through the shared SSRF-safe session."""
    session = SafeSession()
    try:
        response = session.get(url, **kwargs)
    except Exception:
        session.close()
        raise
    if kwargs.get("stream", False):
        response_close = response.close

        def close_response() -> None:
            try:
                response_close()
            finally:
                session.close()

        response.close = close_response
    else:
        session.close()
    return response


class PinnedHTTPAdapter(requests.adapters.HTTPAdapter):
    """Pin each connection to an IP from the validated DNS answer set."""

    def __init__(self) -> None:
        super().__init__()
        self._pools: dict[tuple[str, str, int, str], object] = {}
        self._pools_lock = threading.Lock()
        self._connection_classes: dict[tuple[str, str], type] = {}
        self._pool_classes: dict[tuple[str, str], type] = {}
        self._request_state = threading.local()

    def send(self, request, **kwargs):
        kwargs["verify"] = _validated_verify_setting(kwargs.get("verify"))
        if kwargs.get("proxies") and any(kwargs["proxies"].values()):
            raise UnsafeTargetError("Outbound proxy configuration is blocked.")
        host, port = validate_url(request.url)
        addresses = resolve_safe_host(host, port)
        self._request_state.destination = (
            urlsplit(request.url).scheme.lower(),
            host,
            port,
            _preferred_address(addresses),
        )
        try:
            return super().send(request, **kwargs)
        finally:
            self._request_state.destination = None

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        return self.get_connection(request.url, proxies)

    def get_connection(self, url, proxies=None):
        if proxies and any(proxies.values()):
            raise UnsafeTargetError("Outbound proxy configuration is blocked.")

        destination = getattr(self._request_state, "destination", None)
        if destination is None:
            host, port = validate_url(url)
            addresses = resolve_safe_host(host, port)
            destination = (urlsplit(url).scheme.lower(), host, port, _preferred_address(addresses))
        scheme, host, port, address = destination
        key = (scheme, host, port, address)
        with self._pools_lock:
            pool = self._pools.get(key)
            if pool is None:
                pool = self._create_pool(scheme, host, port, address)
                self._pools[key] = pool
        return pool

    def _create_pool(self, scheme: str, host: str, port: int, address: str):
        connection_key = (scheme, address)
        connection_class = self._connection_classes.get(connection_key)
        if connection_class is None:
            base_connection = HTTPSConnection if scheme == "https" else HTTPConnection

            def open_pinned_connection(connection):
                try:
                    return socket.create_connection(
                        (connection._vibepen_connect_ip, connection.port),
                        connection.timeout,
                        connection.source_address,
                    )
                except OSError as error:
                    raise NewConnectionError(connection, "Failed to connect to the validated IP.") from error

            connection_class = type(
                "PinnedConnection",
                (base_connection,),
                {"_vibepen_connect_ip": address, "_new_conn": open_pinned_connection},
            )
            self._connection_classes[connection_key] = connection_class

        pool_class = self._pool_classes.get(connection_key)
        if pool_class is None:
            base_pool = HTTPSConnectionPool if scheme == "https" else HTTPConnectionPool
            pool_class = type("PinnedConnectionPool", (base_pool,), {"ConnectionCls": connection_class})
            self._pool_classes[connection_key] = pool_class
        return pool_class(host=host, port=port, maxsize=10, block=True)

    def close(self) -> None:
        with self._pools_lock:
            for pool in self._pools.values():
                pool.close()
            self._pools.clear()
        super().close()
