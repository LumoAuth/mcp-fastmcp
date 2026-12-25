"""The stop check: how fast a stopped token loses access, and what an outage does.

The times are shown with a clock that moves only when the test says so.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

import pytest
from fastmcp import FastMCP
from lumoauth.errors import LumoAuthConfigError
from starlette.testclient import TestClient

from conftest import (
    INITIALIZE,
    ORIGIN,
    RUNTIME_BASE,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_provider,
    make_token,
    rpc,
    tool_names,
    tool_result,
)
from lumoauth_fastmcp import LumoAuthProvider
from lumoauth_fastmcp._asgi import PEEK_LIMIT, parse_rpc
from lumoauth_fastmcp._runtime import RuntimeRefused, RuntimeUnreachable
from lumoauth_fastmcp._stop import ACTIVE, INACTIVE, NOT_CONFIGURED, UNREACHABLE, StopChecks

UNREACHABLE_TEXT = "LumoAuth cannot be reached, so this tool is refused. Try again shortly."


def bearer(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ── The cache on its own ─────────────────────────────────────────────


class Asker:
    def __init__(self) -> None:
        self.asked: List[str] = []
        self.inactive: Dict[str, str] = {}
        self.error: Any = None

    def __call__(self, token: str) -> Dict[str, Any]:
        self.asked.append(token)
        if self.error is not None:
            raise self.error
        if token in self.inactive:
            return {"active": False, "reason": self.inactive[token]}
        return {"active": True, "exp": 0}


def checks(asker: Asker, clock: FakeClock, **options: Any) -> StopChecks:
    return StopChecks(asker, clock=clock, ttls=lambda: (5.0, 60.0), **options)


def test_a_positive_answer_is_used_again_for_5_seconds_strict_and_60_relaxed():
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock)
    assert stop.check("t", strict=True).verdict == ACTIVE
    clock.advance(5)
    assert stop.check("t", strict=True).allowed and len(asker.asked) == 1
    clock.advance(0.1)
    assert stop.check("t", strict=True).allowed and len(asker.asked) == 2

    clock.advance(60)
    assert stop.check("t", strict=False).allowed and len(asker.asked) == 2
    clock.advance(0.1)
    assert stop.check("t", strict=False).allowed and len(asker.asked) == 3


def test_a_negative_answer_is_final_for_the_token():
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock)
    asker.inactive["t"] = "subject_inactive"
    result = stop.check("t", strict=False, token_exp=clock.time() + 600)
    assert (result.verdict, result.reason) == (INACTIVE, "subject_inactive")
    del asker.inactive["t"]  # even if LumoAuth changed its mind
    clock.advance(3600)
    assert stop.check("t", strict=True).verdict == INACTIVE
    assert stop.check("t", strict=False).verdict == INACTIVE
    assert len(asker.asked) == 1
    assert stop.check("other", strict=True).allowed


def test_an_outage_strict_passes_only_within_the_grace_period_of_the_last_positive_answer():
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock, outage_grace=30)
    assert stop.check("t", strict=True).allowed  # the last positive answer, at 0 s
    asker.error = RuntimeUnreachable("down")
    clock.advance(30)
    result = stop.check("t", strict=True)
    assert result.allowed and result.confirmed is False
    clock.advance(1)  # 31 s after the last positive answer
    assert stop.check("t", strict=True).verdict == UNREACHABLE
    # A token that LumoAuth never confirmed gets no grace.
    assert stop.check("never-seen", strict=True).verdict == UNREACHABLE


def test_an_outage_relaxed_passes_on_the_local_verification(caplog):
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock)
    asker.error = RuntimeUnreachable("down")
    with caplog.at_level(logging.WARNING):
        for _ in range(3):
            clock.advance(2)
            result = stop.check("never-seen", strict=False)
            assert result.allowed and result.confirmed is False
    # One log line per outage.
    assert len([r for r in caplog.records if "cannot be reached" in r.getMessage()]) == 1


def test_a_grace_of_zero_refuses_at_once():
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock, outage_grace=0)
    assert stop.check("t", strict=True).allowed
    asker.error = RuntimeUnreachable("down")
    clock.advance(5.1)
    assert stop.check("t", strict=True).verdict == UNREACHABLE


def test_a_refused_server_key_refuses_every_request():
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock)
    asker.error = RuntimeRefused("no", status=401, error="invalid_server_key")
    assert stop.check("t", strict=False).verdict == NOT_CONFIGURED
    assert stop.check("t", strict=True).verdict == NOT_CONFIGURED


def test_a_negative_answer_stays_final_during_an_outage():
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock)
    asker.inactive["t"] = "invalid"
    assert stop.check("t", strict=True).verdict == INACTIVE
    asker.error = RuntimeUnreachable("down")
    assert stop.check("t", strict=False).verdict == INACTIVE


def test_the_cache_is_bounded_and_holds_no_token():
    asker, clock = Asker(), FakeClock()
    stop = checks(asker, clock, max_entries=100)
    asker.inactive["stopped"] = "invalid"
    stop.check("stopped", strict=True)
    for index in range(500):
        stop.check(f"token-{index}", strict=True)
    assert len(stop) == 100
    # The stopped token outlives the positive entries around it.
    assert stop.check("stopped", strict=True).verdict == INACTIVE and asker.asked.count("stopped") == 1
    assert all(isinstance(key, bytes) and len(key) == 32 for key in stop._entries)


# ── Reading the JSON-RPC method ──────────────────────────────────────


def test_the_body_says_which_tools_a_request_calls():
    call = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{}}}'
    peek = parse_rpc(call)
    assert peek.known and peek.tool_calls == ("refund",) and peek.single_tool_call
    assert parse_rpc(b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}').tool_calls == ()
    assert parse_rpc(b'{"jsonrpc":"2.0","id":1,"result":{}}').tool_calls == ()
    batch = parse_rpc(b'[{"method":"ping"},' + call + b"]")
    assert batch.tool_calls == ("refund",) and not batch.single_tool_call
    assert parse_rpc(b'{"method":"tools/call","params":{}}').tool_calls == (None,)


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"",
        b'{"method":"tools/list","method":"tools/call"}',
        b'{"method":"tools/call","params":{"name":"ping","name":"refund"}}',
        b'{"method":7}',
        b"[1]",
        b"\xff\xfe",
        b"[" * 100_000,
    ],
)
def test_a_body_that_cannot_be_read_counts_as_a_tool_call(body):
    assert parse_rpc(body).known is False


# ── Through the real HTTP app ────────────────────────────────────────


def server(provider: LumoAuthProvider, **options: Any) -> FastMCP:
    """The three-line set-up: no middleware is named."""
    mcp = FastMCP("stop", auth=provider, **options)

    @mcp.tool(annotations={"readOnlyHint": True})
    def lookup(invoice_id: str) -> str:
        return f"invoice {invoice_id}"

    @mcp.tool
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

    return mcp


@pytest.fixture
def running():
    clients: List[TestClient] = []

    def start(provider: LumoAuthProvider, *, stateless: bool = True, **options: Any) -> TestClient:
        app = server(provider, **options).http_app(path="/mcp", json_response=True, stateless_http=stateless)
        client = TestClient(app, base_url=ORIGIN)
        client.__enter__()
        clients.append(client)
        return client

    yield start
    for client in clients:
        client.__exit__(None, None, None)


def refund(client: TestClient, token: str) -> Any:
    return call_tool(client, "refund", {"invoice_id": "inv_1"}, bearer(token))


def lookup(client: TestClient, token: str) -> Any:
    return call_tool(client, "lookup", {"invoice_id": "inv_1"}, bearer(token))


def status_checks(lumo: FakeLumoAuth) -> int:
    return len(lumo.paths("/runtime/token-status"))


def test_the_three_lines_get_the_checks_and_the_token_goes_to_lumoauth_only(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert tool_result(refund(client, token)) == {"ok": True, "text": "refunded inv_1"}
    asked = lumo.paths("/runtime/token-status")
    assert asked == [("POST", "/runtime/token-status", {"token": token})]
    # No other call to LumoAuth carries the caller's token.
    for method, path, body in lumo.calls:
        if path != "/runtime/token-status":
            assert token not in repr(body)
    assert all(url.startswith(RUNTIME_BASE + "/") for url in lumo.urls)


def test_a_revoked_token_a_state_changing_call_passes_at_most_5_seconds(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert tool_result(refund(client, token))["ok"]  # the last positive answer, at 0 s

    lumo.inactive[token] = "subject_inactive"  # the kill switch, right after it
    clock.advance(5)
    assert tool_result(refund(client, token))["ok"]  # 5 s later: still the cached answer
    clock.advance(0.1)
    refused = refund(client, token)  # 5.1 s later: LumoAuth is asked and says no
    assert refused.status_code == 401
    challenge = refused.headers["www-authenticate"]
    assert 'error="invalid_token"' in challenge
    assert 'error_description="The access token is no longer active"' in challenge
    # Final for the token: nothing passes any more, and LumoAuth is not asked again.
    asked = status_checks(lumo)
    assert lookup(client, token).status_code == 401
    assert rpc(client, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, bearer(token)).status_code == 401
    assert status_checks(lumo) == asked


def test_a_revoked_token_a_read_only_call_and_a_list_pass_at_most_60_seconds(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert tool_result(lookup(client, token))["ok"]  # the last positive answer, at 0 s
    assert status_checks(lumo) == 1

    lumo.inactive[token] = "invalid"
    clock.advance(60)
    assert tool_result(lookup(client, token))["ok"]  # 60 s later: read-only, relaxed
    assert tool_names(client, token) == ["lookup", "refund"]
    assert status_checks(lumo) == 1
    # In the same minute a state-changing call is already refused: it asks after 5 s.
    assert refund(client, token).status_code == 401

    other = make_token({"sub": "user-456"})
    assert tool_result(lookup(client, other))["ok"]
    lumo.inactive[other] = "invalid"
    clock.advance(60.1)
    assert lookup(client, other).status_code == 401  # 60.1 s later


@pytest.mark.parametrize("kind", ["write", "execute", "external", "destructive", "admin", "payment"])
def test_a_read_only_hint_with_another_kind_than_read_gets_the_5_second_check(running, kind):
    """LumoAuth's kind for the tool decides with the hint; 'payment' is a kind of a later LumoAuth."""
    lumo, clock = FakeLumoAuth(), FakeClock()
    lumo.tiers = {"lookup": kind}
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert tool_result(lookup(client, token))["ok"]  # the last positive answer, at 0 s

    lumo.inactive[token] = "invalid"
    clock.advance(5)
    assert tool_result(lookup(client, token))["ok"]  # 5 s later: still the cached answer
    clock.advance(0.1)
    assert lookup(client, token).status_code == 401  # 5.1 s later, not 60 s


def test_an_outage_strict_is_refused_after_the_grace_period_and_relaxed_passes(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock, outage_grace=30))
    token = make_token()
    assert tool_result(refund(client, token))["ok"]  # the last positive answer, at 0 s

    lumo.down = "network"
    clock.advance(30)
    assert tool_result(refund(client, token))["ok"]  # 30 s: inside the grace period
    clock.advance(1)
    refused = tool_result(refund(client, token))  # 31 s: refused, as a tool error
    assert refused == {"ok": False, "text": UNREACHABLE_TEXT}
    # Read-only work continues on the local verification of the token.
    assert tool_result(lookup(client, token))["ok"]
    assert tool_names(client, token) == ["lookup", "refund"]
    fresh = make_token({"sub": "user-789"})
    assert tool_result(lookup(client, fresh))["ok"]
    assert tool_result(refund(client, fresh)) == {"ok": False, "text": UNREACHABLE_TEXT}

    lumo.down = None
    clock.advance(2)
    assert tool_result(refund(client, token))["ok"]


@pytest.mark.parametrize("failure", [500, 503, 429])
def test_a_server_error_and_a_rate_limit_count_as_an_outage(running, failure):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock, outage_grace=0))
    token = make_token()
    assert tool_result(refund(client, token))["ok"]
    lumo.down = failure
    clock.advance(6)
    assert tool_result(refund(client, token)) == {"ok": False, "text": UNREACHABLE_TEXT}
    assert tool_result(lookup(client, token))["ok"]


def test_a_post_whose_method_cannot_be_read_gets_the_strict_check(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock, outage_grace=0))
    token = make_token()
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", **bearer(token)}
    assert tool_names(client, token) == ["lookup", "refund"]
    lumo.down = "network"
    clock.advance(6)
    # A list still passes (relaxed) …
    assert tool_names(client, token) == ["lookup", "refund"]
    # … a body with two 'method' members does not: it may hide a tool call.
    twice = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"refund"}}'
    answer = client.post("/mcp", content=twice, headers=headers)
    assert answer.status_code == 503
    assert answer.json() == {"error": "temporarily_unavailable", "error_description": UNREACHABLE_TEXT}
    assert "www-authenticate" not in answer.headers
    # … and neither does a body that is too large to hold.
    large = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"' + b"x" * PEEK_LIMIT + b'"}}'
    assert client.post("/mcp", content=large, headers=headers).status_code == 503


def test_the_body_reaches_the_server_unchanged_after_it_was_read(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    long_id = "inv_" + "9" * 200_000
    answer = call_tool(client, "refund", {"invoice_id": long_id}, bearer(token))
    assert tool_result(answer) == {"ok": True, "text": f"refunded {long_id}"}


def test_a_request_without_a_valid_token_is_refused_before_lumoauth_is_asked(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    assert refund(client, make_token({"exp": 1})).status_code == 401
    assert refund(client, "not-a-token").status_code == 401
    assert rpc(client, INITIALIZE, {}).status_code == 401
    assert status_checks(lumo) == 0


def test_a_stateful_session_is_checked_on_every_request(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock), stateless=False)
    token = make_token()
    opened = rpc(client, INITIALIZE, bearer(token))
    assert opened.status_code == 200
    session = {**bearer(token), "Mcp-Session-Id": opened.headers["mcp-session-id"]}
    rpc(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, session))["ok"]
    lumo.inactive[token] = "client_inactive"
    clock.advance(5.1)
    assert call_tool(client, "refund", {"invoice_id": "1"}, session).status_code == 401


def test_stop_checks_can_be_switched_off_with_a_warning(running, caplog):
    lumo, clock = FakeLumoAuth(), FakeClock()
    with caplog.at_level(logging.WARNING):
        provider = keyed_provider(lumo, clock, stop_checks=False)
    assert any("keeps access" in record.getMessage() for record in caplog.records)
    client = running(provider)
    token = make_token()
    lumo.inactive[token] = "invalid"
    assert tool_result(refund(client, token))["ok"]
    assert status_checks(lumo) == 0


def test_without_a_server_key_nothing_is_asked(running):
    client = running(make_provider())
    assert tool_result(refund(client, make_token()))["ok"]


def test_the_grace_period_comes_from_the_option_or_the_environment(monkeypatch, no_lumoauth_env):
    assert keyed_provider()._stop.outage_grace == 30
    assert keyed_provider(outage_grace=0)._stop.outage_grace == 0
    monkeypatch.setenv("LUMOAUTH_MCP_OUTAGE_GRACE", "12")
    assert keyed_provider()._stop.outage_grace == 12
    assert keyed_provider(outage_grace=45)._stop.outage_grace == 45
    for bad in ("-1", "301", "soon"):
        monkeypatch.setenv("LUMOAUTH_MCP_OUTAGE_GRACE", bad)
        with pytest.raises(LumoAuthConfigError, match="LUMOAUTH_MCP_OUTAGE_GRACE"):
            keyed_provider()


def test_stop_checks_need_a_server_key(no_lumoauth_env):
    with pytest.raises(LumoAuthConfigError, match="LUMOAUTH_MCP_SERVER_KEY"):
        make_provider(stop_checks=True)
