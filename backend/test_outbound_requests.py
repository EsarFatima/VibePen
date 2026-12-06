import socket
from unittest import mock

import pytest
import requests
from requests.adapters import BaseAdapter

import outbound_requests
from outbound_requests import (
    PinnedHTTPAdapter,
    ResponseTooLargeError,
    SafeSession,
    UnsafeTargetError,
    normalize_http_url,
    resolve_safe_host,
    safe_get,
    validate_url,
    url_origin,
)


def dns_answers(*addresses):
    return [
        (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))
        for address in addresses
    ]


def test_public_host_resolves_only_to_global_addresses():
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        assert resolve_safe_host("example.com", 443) == ["93.184.216.34"]


def test_safe_get_uses_protected_session(monkeypatch):
    calls = []
    closed = []

    class FakeSession:
        def get(self, url, **kwargs):
            calls.append((url, kwargs))
            return type("Response", (), {"close": lambda _self: closed.append("response")})()

        def close(self):
            closed.append("session")

    monkeypatch.setattr("outbound_requests.SafeSession", FakeSession)
    response = safe_get("https://example.com/", timeout=3)
    assert calls == [("https://example.com/", {"timeout": 3})]
    assert closed == ["session"]

    streamed = safe_get("https://example.com/", stream=True)
    assert closed[-1] == "session"
    streamed.close()
    assert closed[-2:] == ["response", "session"]


def test_safe_get_closes_session_when_request_raises(monkeypatch):
    closed = []

    class FakeSession:
        def get(self, *_args, **_kwargs):
            raise RuntimeError("request failed")

        def close(self):
            closed.append("session")

    monkeypatch.setattr("outbound_requests.SafeSession", FakeSession)
    with pytest.raises(RuntimeError, match="request failed"):
        safe_get("https://example.com/")
    assert closed == ["session"]


def test_safe_get_closes_session_when_streaming_raises(monkeypatch):
    closed = []

    class FakeResponse(requests.Response):
        def iter_content(self, *_args, **_kwargs):
            yield b"partial"
            raise RuntimeError("stream failed")

        def close(self):
            pass

    class FakeSession:
        def get(self, *_args, **_kwargs):
            return FakeResponse()

        def close(self):
            closed.append("session")

    monkeypatch.setattr("outbound_requests.SafeSession", FakeSession)
    response = safe_get("https://example.com/", stream=True)
    with pytest.raises(RuntimeError, match="stream failed"):
        with response:
            list(response.iter_content())
    assert closed == ["session"]


def test_safe_get_closes_session_when_stream_close_raises(monkeypatch):
    closed = []

    class FakeResponse:
        def close(self):
            raise RuntimeError("response close failed")

    class FakeSession:
        def get(self, *_args, **_kwargs):
            return FakeResponse()

        def close(self):
            closed.append("session")

    monkeypatch.setattr("outbound_requests.SafeSession", FakeSession)
    response = safe_get("https://example.com/", stream=True)
    with pytest.raises(RuntimeError, match="response close failed"):
        response.close()
    assert closed == ["session"]


def test_safe_session_caps_timeouts_and_nonstreamed_response_size(monkeypatch):
    monkeypatch.setattr(
        "outbound_requests.socket.getaddrinfo",
        lambda *_args, **_kwargs: dns_answers("93.184.216.34"),
    )
    monkeypatch.setattr(outbound_requests, "MAX_RESPONSE_BYTES", 4)
    bodies = iter([b"safe", b"oversized"])
    calls = []

    def fake_send(_session, prepared_request, **kwargs):
        calls.append(kwargs)
        response = requests.Response()
        response.status_code = 200
        response.url = prepared_request.url
        response.request = prepared_request
        response._content = next(bodies)
        response._content_consumed = True
        return response

    session = SafeSession()
    with mock.patch.object(requests.Session, "send", fake_send):
        response = session.get("https://example.com/", timeout=999)
        assert response.content == b"safe"
        with pytest.raises(ResponseTooLargeError):
            session.get("https://example.com/", timeout=999)

    assert all(call["timeout"] == outbound_requests.MAX_REQUEST_TIMEOUT_SECONDS for call in calls)
    session.close()


@pytest.mark.parametrize("addresses", [
    ("127.0.0.1",),
    ("10.0.0.2",),
    ("93.184.216.34", "192.168.1.5"),
])
def test_private_or_mixed_dns_answers_are_rejected(addresses):
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers(*addresses)):
        with pytest.raises(UnsafeTargetError):
            resolve_safe_host("example.com", 443)


@pytest.mark.parametrize("port", [3000, 8080])
def test_local_sandbox_ports_remain_allowed(port):
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("127.0.0.1", "::1")):
        assert set(resolve_safe_host("localhost", port)) == {"127.0.0.1", "::1"}


def test_sandbox_is_disabled_by_default_and_enabled_only_for_allowed_ports(monkeypatch):
    monkeypatch.delenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", raising=False)
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("127.0.0.1")):
        with pytest.raises(UnsafeTargetError):
            resolve_safe_host("localhost", 3000)
    monkeypatch.setenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", "true")
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("127.0.0.1")):
        assert resolve_safe_host("localhost", 3000) == ["127.0.0.1"]
        with pytest.raises(UnsafeTargetError):
            resolve_safe_host("localhost", 8081)


def test_other_localhost_ports_and_loopback_aliases_are_rejected():
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("127.0.0.1")):
        with pytest.raises(UnsafeTargetError):
            resolve_safe_host("localhost", 9000)
        with pytest.raises(UnsafeTargetError):
            resolve_safe_host("internal.example.com", 3000)


@pytest.mark.parametrize("url", [
    "ftp://example.com/file",
    "http://user:pass@example.com/",
    "http://127.0.0.1/",
    "https://example.com:0/",
    "https://example.com:65536/",
    "https://example.com:-1/",
    "https://example.com:not-a-port/",
    "https://[::1",
    "https://example.com/\nheader",
    "https://[invalid-ip]/",
])
def test_invalid_or_private_urls_are_rejected(url):
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("127.0.0.1")):
        with pytest.raises(UnsafeTargetError):
            validate_url(url)


def test_safe_session_revalidates_redirect_destination():
    class RedirectAdapter(BaseAdapter):
        def __init__(self):
            self.calls = []

        def send(self, prepared_request, **_kwargs):
            self.calls.append(prepared_request.url)
            response = requests.Response()
            response.status_code = 302
            response.headers["Location"] = "http://127.0.0.1/"
            response.url = prepared_request.url
            response.request = prepared_request
            response._content = b""
            return response

        def close(self):
            pass

    adapter = RedirectAdapter()
    session = SafeSession()
    session.mount("https://", adapter)

    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        with pytest.raises(UnsafeTargetError):
            session.get("https://example.com/start")
    assert adapter.calls == ["https://example.com/start"]
    session.close()


def test_safe_session_restricts_redirects_to_original_site():
    class RedirectAdapter(BaseAdapter):
        def __init__(self):
            self.calls = []

        def send(self, prepared_request, **_kwargs):
            self.calls.append(prepared_request.url)
            response = requests.Response()
            response.status_code = 302
            response.headers["Location"] = "https://other.example/"
            response.url = prepared_request.url
            response.request = prepared_request
            response._content = b""
            return response

        def close(self):
            pass

    adapter = RedirectAdapter()
    session = SafeSession({"https://example.com"})
    session.mount("https://", adapter)

    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        with pytest.raises(UnsafeTargetError):
            session.get("https://example.com/start")
    assert adapter.calls == ["https://example.com/start"]
    session.close()


@pytest.mark.parametrize("redirect", [
    "http://127.0.0.1/private",
    "http://10.0.0.8/private",
    "https://other.example/",
    "http://example.com/",
    "https://example.com:8443/",
])
def test_safe_session_blocks_redirect_destinations(redirect):
    class RedirectAdapter(BaseAdapter):
        def send(self, prepared_request, **_kwargs):
            response = requests.Response()
            response.status_code = 302
            response.headers["Location"] = redirect
            response.url = prepared_request.url
            response.request = prepared_request
            response._content = b""
            return response

        def close(self):
            pass

    session = SafeSession({"https://example.com"})
    session.mount("https://", RedirectAdapter())
    with mock.patch(
        "outbound_requests.socket.getaddrinfo",
        side_effect=lambda host, *_args, **_kwargs: dns_answers(
            "93.184.216.34" if host in {"example.com", "other.example"} else "10.0.0.8"
        ),
    ):
        with pytest.raises(UnsafeTargetError):
            session.get("https://example.com/start")
    session.close()


def test_proxy_settings_cannot_bypass_validation():
    session = SafeSession()
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        with mock.patch("outbound_requests.socket.create_connection") as connect:
            with pytest.raises(UnsafeTargetError):
                session.get(
                    "https://example.com/",
                    proxies={"https": "http://127.0.0.1:8888"},
                )
    connect.assert_not_called()
    session.close()


@pytest.mark.parametrize("verify", [False, "", None])
def test_tls_verification_cannot_be_disabled_or_weakened(verify):
    session = SafeSession()
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        if verify is None:
            request = requests.Request("GET", "https://example.com/").prepare()
            with pytest.raises(UnsafeTargetError):
                session.get_adapter(request.url).send(
                    request, stream=False, timeout=None, verify=verify, cert=None, proxies={}
                )
        else:
            with pytest.raises(UnsafeTargetError):
                session.get("https://example.com/", verify=verify)
    session.close()


def test_custom_ca_bundle_is_passed_to_tls_verification(tmp_path):
    ca_bundle = tmp_path / "custom-ca.pem"
    ca_bundle.write_text("test CA bundle", encoding="ascii")
    verified = {}

    def fake_adapter_send(adapter, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        connection = type("Connection", (), {})()
        connection.ca_cert_dir = None
        adapter.cert_verify(connection, request.url, verify, cert)
        verified.update(
            cert_reqs=connection.cert_reqs,
            ca_certs=connection.ca_certs,
            ca_cert_dir=connection.ca_cert_dir,
        )
        response = requests.Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        response._content = b"ok"
        return response

    session = SafeSession()
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        with mock.patch.object(requests.adapters.HTTPAdapter, "send", fake_adapter_send):
            response = session.get("https://example.com/", verify=ca_bundle)

    assert response.status_code == 200
    assert verified == {
        "cert_reqs": "CERT_REQUIRED",
        "ca_certs": str(ca_bundle),
        "ca_cert_dir": None,
    }
    session.close()


def test_safe_session_does_not_use_environment_proxies():
    session = SafeSession()
    assert session.trust_env is False
    session.close()


def test_default_safe_session_blocks_cross_origin_redirects():
    class RedirectAdapter(BaseAdapter):
        def send(self, prepared_request, **_kwargs):
            response = requests.Response()
            response.status_code = 302
            response.headers["Location"] = "https://other.example/"
            response.url = prepared_request.url
            response.request = prepared_request
            response._content = b""
            return response

        def close(self):
            pass

    session = SafeSession()
    session.mount("https://", RedirectAdapter())
    with mock.patch(
        "outbound_requests.socket.getaddrinfo",
        return_value=dns_answers("93.184.216.34"),
    ):
        with pytest.raises(UnsafeTargetError):
            session.get("https://example.com/")
    session.close()


def test_normalization_accepts_bare_hosts_and_rejects_bad_schemes():
    assert normalize_http_url("example.com/path") == "http://example.com/path"
    assert normalize_http_url("localhost:3000") == "http://localhost:3000"
    assert normalize_http_url("2606:4700:4700::1111") == "http://[2606:4700:4700::1111]"
    with pytest.raises(UnsafeTargetError):
        normalize_http_url("ftp://example.com/")
    assert url_origin("https://example.com") == "https://example.com:443"


def test_http_connection_uses_validated_ip_but_preserves_original_host():
    adapter = PinnedHTTPAdapter()
    pool = adapter._create_pool("https", "example.com", 443, "93.184.216.34")
    connection = pool._new_conn()
    connected_socket = object()

    with mock.patch("outbound_requests.socket.create_connection", return_value=connected_socket) as connect:
        assert connection._new_conn() is connected_socket

    assert connection.host == "example.com"
    assert pool.host == "example.com"
    connect.assert_called_once_with(
        ("93.184.216.34", 443),
        connection.timeout,
        connection.source_address,
    )
    adapter.close()


def test_redirect_chain_revalidates_each_location():
    class RedirectAdapter(BaseAdapter):
        def __init__(self):
            self.calls = []

        def send(self, prepared_request, **_kwargs):
            self.calls.append(prepared_request.url)
            response = requests.Response()
            response.status_code = 302
            response.headers["Location"] = (
                "/next" if prepared_request.url.endswith("/start") else "http://127.0.0.1/private"
            )
            response.url = prepared_request.url
            response.request = prepared_request
            response._content = b""
            return response

        def close(self):
            pass

    adapter = RedirectAdapter()
    session = SafeSession({"https://example.com"})
    session.mount("https://", adapter)
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        with pytest.raises(UnsafeTargetError):
            session.get("https://example.com/start")
    assert adapter.calls == ["https://example.com/start", "https://example.com/next"]
    session.close()


def test_https_connection_uses_original_hostname_for_sni_and_verification(monkeypatch):
    from types import SimpleNamespace
    import urllib3.connection

    adapter = PinnedHTTPAdapter()
    pool = adapter._create_pool("https", "example.com", 443, "93.184.216.34")
    connection = pool._new_conn()
    raw_socket = object()
    monkeypatch.setattr("outbound_requests.socket.create_connection", lambda *_args, **_kwargs: raw_socket)
    monkeypatch.setattr(urllib3.connection.http2_probe, "acquire_and_get", lambda **_kwargs: False)
    tls_options = {}

    def fake_tls_wrap(**kwargs):
        tls_options.update(kwargs)
        return SimpleNamespace(socket=raw_socket, is_verified=True)

    monkeypatch.setattr(urllib3.connection, "_ssl_wrap_socket_and_match_hostname", fake_tls_wrap)
    connection.connect()

    assert connection.host == "example.com"
    assert tls_options["server_hostname"] == "example.com"
    assert connection.is_verified is True
    adapter.close()


def test_dns_rebinding_after_validation_cannot_change_pinned_destination():
    adapter = PinnedHTTPAdapter()
    request = requests.Request("GET", "https://example.com/").prepare()
    connected = []
    class OpenSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def settimeout(self, _timeout):
            pass

        def connect_ex(self, address):
            connected.append(address)
            return 0

    answers = iter([dns_answers("93.184.216.34"), dns_answers("93.184.216.34")])

    def fake_http_adapter_send(_adapter, prepared_request, **kwargs):
        connection_pool = _adapter.get_connection_with_tls_context(
            prepared_request,
            kwargs["verify"],
            kwargs.get("proxies"),
            kwargs.get("cert"),
        )
        connection = connection_pool._new_conn()
        return connection._new_conn()

    with mock.patch("outbound_requests.socket.getaddrinfo", side_effect=lambda *_args, **_kwargs: next(answers)):
        with mock.patch("outbound_requests.socket.create_connection", side_effect=lambda address, *_args: connected.append(address) or OpenSocket()):
            with mock.patch.object(requests.adapters.HTTPAdapter, "send", fake_http_adapter_send):
                adapter.send(request, stream=False, timeout=1, verify=True, cert=None, proxies={})

    assert connected == [("93.184.216.34", 443)]
    adapter.close()


def test_dns_change_to_private_during_request_is_rejected_before_connection():
    adapter = PinnedHTTPAdapter()
    request = requests.Request("GET", "https://example.com/").prepare()
    answers = iter([dns_answers("93.184.216.34"), dns_answers("10.0.0.8")])
    with mock.patch("outbound_requests.socket.getaddrinfo", side_effect=lambda *_args, **_kwargs: next(answers)):
        with mock.patch("outbound_requests.socket.create_connection") as connect:
            with pytest.raises(UnsafeTargetError):
                adapter.send(request, stream=False, timeout=1, verify=True, cert=None, proxies={})
    connect.assert_not_called()
    adapter.close()


def test_ipv4_and_ipv6_literals_are_validated_without_dns():
    with mock.patch("outbound_requests.socket.getaddrinfo") as getaddrinfo:
        assert validate_url("https://93.184.216.34/")[0] == "93.184.216.34"
        assert validate_url("https://[2606:4700:4700::1111]/")[0] == "2606:4700:4700::1111"
        getaddrinfo.assert_not_called()


def test_ipv6_connection_uses_validated_address_for_socket_connect(monkeypatch):
    validated_ip = "2606:4700:4700::1111"
    connected = []
    created = []

    class FakeSocket:
        def __init__(self, family, socktype, proto):
            self.family = family
            created.append(self)

        def settimeout(self, _timeout):
            pass

        def connect(self, address):
            connected.append(address)

        def close(self):
            pass

    def fake_getaddrinfo(host, port, *_args, **_kwargs):
        if host == "example.com":
            return dns_answers(validated_ip)
        return [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (host, port, 0, 0))]

    def fake_http_adapter_send(adapter, request, **kwargs):
        pool = adapter.get_connection_with_tls_context(
            request, kwargs["verify"], kwargs.get("proxies"), kwargs.get("cert")
        )
        return pool._new_conn()._new_conn()

    monkeypatch.setattr("outbound_requests.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("outbound_requests.socket.socket", FakeSocket)
    adapter = PinnedHTTPAdapter()
    request = requests.Request("GET", "https://example.com/").prepare()
    with mock.patch.object(requests.adapters.HTTPAdapter, "send", fake_http_adapter_send):
        adapter.send(request, stream=False, timeout=1, verify=True, cert=None, proxies={})
    assert created[0].family == socket.AF_INET6
    assert connected == [(validated_ip, 443, 0, 0)]
    adapter.close()


def test_safe_session_pools_are_isolated_by_origin_and_address():
    adapter = PinnedHTTPAdapter()
    first = adapter._create_pool("https", "a.example", 443, "93.184.216.34")
    same_ip_different_host = adapter._create_pool("https", "b.example", 443, "93.184.216.34")
    changed_ip = adapter._create_pool("https", "a.example", 443, "93.184.216.35")
    assert first is not same_ip_different_host
    assert first is not changed_ip
    adapter.close()
