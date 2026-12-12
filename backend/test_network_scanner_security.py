import socket
from unittest import mock

import pytest

from outbound_requests import UnsafeTargetError
from scanners import network_scanner as scanner


def dns_answers(*addresses):
    return [
        (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))
        for address in addresses
    ]


@pytest.mark.parametrize("port", [3000, 8080])
def test_local_sandbox_target_scans_only_requested_port(port):
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("127.0.0.1")):
        with mock.patch.object(scanner, "run_nmap_scan", return_value={
            "status": "success", "scanner": "test", "open_ports": [], "ports_scanned_count": 1,
        }) as run_scan:
            result = scanner.scan_target_network(f"http://localhost:{port}")

    assert result["status"] == "success"
    run_scan.assert_called_once_with("127.0.0.1", [port])


def test_private_dns_target_is_rejected_before_port_scan():
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("10.0.0.8")):
        with mock.patch.object(scanner, "run_nmap_scan") as run_scan:
            result = scanner.scan_target_network("https://example.com")

    assert result["status"] == "error"
    run_scan.assert_not_called()


def test_mixed_public_and_private_dns_answers_are_rejected():
    with mock.patch(
        "outbound_requests.socket.getaddrinfo",
        return_value=dns_answers("93.184.216.34", "fe80::1"),
    ):
        with mock.patch.object(scanner, "run_nmap_scan") as run_scan:
            result = scanner.scan_target_network("https://example.com")
    assert result["status"] == "error"
    run_scan.assert_not_called()


def test_network_scanner_rejects_port_zero_before_scanning():
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("93.184.216.34")):
        with mock.patch.object(scanner, "run_nmap_scan") as run_scan:
            result = scanner.scan_target_network("https://example.com:0")
    assert result["status"] == "error"
    run_scan.assert_not_called()


def test_direct_socket_scan_rejects_private_target_before_connecting():
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("192.168.1.2")):
        with mock.patch.object(scanner.socket, "socket") as create_socket:
            with pytest.raises(UnsafeTargetError):
                scanner.fallback_socket_scan("192.168.1.2", [80])
    create_socket.assert_not_called()


def test_ipv6_socket_fallback_uses_ipv6_family_and_address():
    class FakeSocket:
        def __init__(self):
            self.connected_to = None

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def settimeout(self, _timeout):
            pass

        def connect_ex(self, address):
            self.connected_to = address
            return 0

    sock = FakeSocket()
    with mock.patch.object(scanner.socket, "socket", return_value=sock) as create_socket:
        result = scanner.fallback_socket_scan("2606:4700:4700::1111", [443])

    create_socket.assert_called_once_with(scanner.socket.AF_INET6, scanner.socket.SOCK_STREAM)
    assert sock.connected_to == ("2606:4700:4700::1111", 443)
    assert result["open_ports"][0]["port"] == 443


def test_ipv4_socket_fallback_uses_ipv4_family_and_address():
    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def settimeout(self, _timeout):
            pass

        def connect_ex(self, address):
            self.connected_to = address
            return 0

    sock = FakeSocket()
    with mock.patch.object(scanner.socket, "socket", return_value=sock) as create_socket:
        result = scanner.fallback_socket_scan("93.184.216.34", [443])

    create_socket.assert_called_once_with(scanner.socket.AF_INET, scanner.socket.SOCK_STREAM)
    assert sock.connected_to == ("93.184.216.34", 443)
    assert result["open_ports"][0]["port"] == 443


def test_nmap_uses_validated_ipv6_literal_with_ipv6_flag():
    completed = type("Completed", (), {
        "returncode": 0,
        "stdout": "<nmaprun><host /></nmaprun>",
    })()
    with mock.patch.object(scanner, "find_nmap_binary", return_value="nmap"):
        with mock.patch.object(scanner.subprocess, "run", return_value=completed) as run:
            scanner.run_nmap_scan("2606:4700:4700::1111", [443])

    command = run.call_args.args[0]
    assert "-6" in command
    assert command[-1] == "2606:4700:4700::1111"


def test_nmap_rejects_invalid_port_before_invocation():
    with mock.patch.object(scanner, "find_nmap_binary") as find_nmap:
        with pytest.raises(UnsafeTargetError):
            scanner.run_nmap_scan("93.184.216.34", [80, 0])
    find_nmap.assert_not_called()


def test_nmap_receives_validated_ip_for_hostname():
    with mock.patch(
        "outbound_requests.socket.getaddrinfo",
        return_value=dns_answers("93.184.216.34"),
    ):
        with mock.patch.object(scanner, "find_nmap_binary", return_value="nmap"):
            with mock.patch.object(scanner.subprocess, "run", return_value=type("Completed", (), {
                "returncode": 0,
                "stdout": "<nmaprun><host /></nmaprun>",
            })()) as run:
                scanner.run_nmap_scan("example.com", [443])

    assert run.call_args.args[0][-1] == "93.184.216.34"


def test_local_sandbox_ports_are_blocked_when_opt_in_is_disabled(monkeypatch):
    monkeypatch.delenv("VIBEPEN_ALLOW_LOCAL_SANDBOX", raising=False)
    with mock.patch("outbound_requests.socket.getaddrinfo", return_value=dns_answers("127.0.0.1")):
        with mock.patch.object(scanner, "run_nmap_scan") as run:
            result = scanner.scan_target_network("http://localhost:3000")
    assert result["status"] == "error"
    run.assert_not_called()
