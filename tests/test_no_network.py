"""The guard of the test suite: nothing reaches an address that is not this machine."""

from __future__ import annotations

import importlib
import socket
import urllib.request

import pytest
import requests

from conftest import blocked_requests

# 192.0.2.1 is an address for documentation (RFC 5737): no host answers there.
OUTSIDE = "192.0.2.1"


def test_requests_is_stopped():
    with pytest.raises(requests.exceptions.ConnectionError):
        requests.get(f"http://{OUTSIDE}/x", timeout=1)
    assert blocked_requests == [f"GET http://{OUTSIDE}/x"]


def test_urllib_is_stopped_at_the_socket():
    with pytest.raises(OSError):
        urllib.request.urlopen(f"http://{OUTSIDE}/x", timeout=1)
    assert len(blocked_requests) == 1 and OUTSIDE in blocked_requests[0]


def test_the_client_of_fastmcp_is_stopped_at_the_socket():
    """The HTTP client that FastMCP and Starlette's test client use, under the name that is installed."""
    client = None
    for name in ("httpx2", "httpx"):
        try:
            client = importlib.import_module(name)
            break
        except ImportError:
            continue
    assert client is not None, "FastMCP installs httpx or httpx2"
    with pytest.raises(client.HTTPError):
        client.get(f"http://{OUTSIDE}/x", timeout=1)
    assert len(blocked_requests) == 1 and OUTSIDE in blocked_requests[0]


def test_a_name_lookup_and_a_datagram_are_stopped():
    with pytest.raises(socket.gaierror):
        socket.getaddrinfo("lumoauth.invalid", 443)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        with pytest.raises(OSError):
            sock.sendto(b"x", (OUTSIDE, 53))
        with pytest.raises(OSError):
            sock.connect((OUTSIDE, 53))
    assert len(blocked_requests) == 3


def test_this_machine_stays_reachable():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with socket.create_connection(("127.0.0.1", server.getsockname()[1]), timeout=1):
            pass
    assert socket.getaddrinfo("localhost", 80)
    assert blocked_requests == []
