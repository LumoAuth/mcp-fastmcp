"""Trace context on the calls to LumoAuth that an MCP request causes."""

from __future__ import annotations

import re
from typing import Any, Dict, List

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from conftest import (
    ORIGIN,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_jit_token,
    make_token,
    rpc,
    tool_result,
)
from lumoauth_fastmcp import LumoAuthProvider, require_jit
from lumoauth_fastmcp._asgi import child_traceparent, parse_traceparent

SHAPE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
SPAN_ID = "00f067aa0ba902b7"
DELEGATED = {"sub": "user-1", "act": {"sub": "agent_agt_42"}}


def test_a_valid_value_gives_a_child_span_with_the_same_flags():
    for flags in ("01", "00", "03"):
        child = child_traceparent(f"00-{TRACE_ID}-{SPAN_ID}-{flags}")
        trace_id, span_id, kept = SHAPE.match(child).groups()
        assert (trace_id, kept) == (TRACE_ID, flags)
        assert span_id != SPAN_ID and span_id != "0" * 16
    one, two = child_traceparent(f"00-{TRACE_ID}-{SPAN_ID}-01"), child_traceparent(f"00-{TRACE_ID}-{SPAN_ID}-01")
    assert one != two  # the span id is random


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "garbage",
        f"01-{TRACE_ID}-{SPAN_ID}-01",
        f"ff-{TRACE_ID}-{SPAN_ID}-01",
        f"00-{'0' * 32}-{SPAN_ID}-01",
        f"00-{TRACE_ID}-{'0' * 16}-01",
        f"00-{TRACE_ID}-{SPAN_ID}",
        f"00-{TRACE_ID[:-1]}-{SPAN_ID}-01",
        f"00-{TRACE_ID}-{SPAN_ID}-01-extra",
    ],
)
def test_without_a_valid_value_a_trace_starts_here(value):
    started = child_traceparent(value)
    trace_id, span_id, flags = SHAPE.match(started).groups()
    assert flags == "01"
    assert trace_id not in (TRACE_ID, "0" * 32) and span_id not in (SPAN_ID, "0" * 16)
    assert parse_traceparent(started) == (started, trace_id)
    assert child_traceparent(value) != started


# ── In a server ──────────────────────────────────────────────────────


def server(provider: LumoAuthProvider) -> FastMCP:
    mcp = FastMCP("trace", auth=provider)

    @mcp.tool
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

    @mcp.tool(auth=require_jit("payment", actions=["pay"]))
    def pay(invoice_id: str) -> str:
        return f"paid {invoice_id}"

    return mcp


@pytest.fixture
def running():
    clients: List[TestClient] = []

    def start(mcp: FastMCP) -> TestClient:
        client = TestClient(
            mcp.http_app(path="/mcp", json_response=True, stateless_http=True), base_url=ORIGIN
        )
        client.__enter__()
        clients.append(client)
        return client

    yield start
    for client in clients:
        client.__exit__(None, None, None)


def lumoauth() -> FakeLumoAuth:
    lumo = FakeLumoAuth()
    lumo.policy_enabled = True
    lumo.tiers = {"refund": "write", "pay": "write"}
    lumo.grants = {
        ("user", "user-123", "refund"),
        ("user", "user-123", "pay"),
        ("agent", "agent_agt_42", "pay"),
    }
    return lumo


def sent(lumo: FakeLumoAuth, since: int = 0) -> Dict[str, List[Any]]:
    """``path -> traceparent of each call`` for the calls from index *since* on."""
    seen: Dict[str, List[Any]] = {}
    for (_method, path, _body), headers in list(zip(lumo.calls, lumo.headers))[since:]:
        seen.setdefault(path, []).append(headers.get("traceparent"))
    return seen


def test_every_call_of_one_request_carries_the_same_child_span(running):
    lumo = lumoauth()
    client = running(server(keyed_provider(lumo, FakeClock())))
    before = len(lumo.calls)
    incoming = f"00-{TRACE_ID}-{SPAN_ID}-00"
    jit = make_jit_token(permissions={"authorization_details": [{"type": "payment", "actions": ["pay"]}]})
    answer = tool_result(
        call_tool(
            client,
            "pay",
            {"invoice_id": "inv_1"},
            {
                "Authorization": f"Bearer {make_token({'sub': 'agent_agt_42', 'is_agent': True})}",
                "X-LumoAuth-Jit-Token": jit,
                "traceparent": incoming,
            },
        )
    )
    assert answer == {"ok": True, "text": "paid inv_1"}
    seen = sent(lumo, before)
    assert set(seen) == {"/runtime/token-status", "/tools/authorize"}
    values = {value for values in seen.values() for value in values}
    values.add(lumo.redeems[0]["headers"]["traceparent"])
    assert len(values) == 1  # the token status, the decision and the redeem: one value
    (value,) = values
    trace_id, span_id, flags = SHAPE.match(value).groups()
    assert (trace_id, flags) == (TRACE_ID, "00") and span_id != SPAN_ID


def test_a_request_without_trace_context_starts_a_trace(running):
    lumo = lumoauth()
    client = running(server(keyed_provider(lumo, FakeClock())))
    token = make_token()
    traces = []
    for _ in range(2):
        before = len(lumo.calls)
        assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, {"Authorization": f"Bearer {token}"}))["ok"]
        seen = sent(lumo, before)
        values = {value for values in seen.values() for value in values}
        assert len(values) == 1
        (value,) = values
        assert SHAPE.match(value).group(3) == "01"
        traces.append(SHAPE.match(value).group(1))
        lumo.max_age["refund"] = 0  # the second call asks again
        token = make_token({"jti": "another"})
    assert traces[0] != traces[1]  # one trace for each incoming request


def test_an_invalid_value_is_not_passed_on(running):
    lumo = lumoauth()
    client = running(server(keyed_provider(lumo, FakeClock())))
    before = len(lumo.calls)
    bad = f"00-{'0' * 32}-{SPAN_ID}-01"
    headers = {"Authorization": f"Bearer {make_token()}", "traceparent": bad}
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, headers))["ok"]
    values = {value for values in sent(lumo, before).values() for value in values}
    assert len(values) == 1 and bad not in values and SHAPE.match(values.pop())


def test_the_question_for_a_tool_list_carries_it_too(running):
    lumo = lumoauth()
    client = running(server(keyed_provider(lumo, FakeClock())))
    before = len(lumo.calls)
    incoming = f"00-{TRACE_ID}-{SPAN_ID}-01"
    response = rpc(
        client,
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {"Authorization": f"Bearer {make_token()}", "traceparent": incoming},
    )
    assert [tool["name"] for tool in response.json()["result"]["tools"]] == ["refund"]
    seen = sent(lumo, before)
    batches = [body for (_m, path, body) in lumo.calls[before:] if path == "/tools/authorize"]
    assert len(batches) == 1 and "tools" in batches[0]
    for value in seen["/tools/authorize"] + seen["/runtime/token-status"]:
        assert SHAPE.match(value).group(1) == TRACE_ID and value != incoming


def test_background_calls_carry_no_trace_context(running):
    lumo, clock = lumoauth(), FakeClock()
    provider = keyed_provider(lumo, clock)
    client = running(server(provider))
    headers = {"Authorization": f"Bearer {make_token()}", "traceparent": f"00-{TRACE_ID}-{SPAN_ID}-01"}
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, headers))["ok"]
    call_tool(client, "refund", {"invoice_id": "1"}, {})  # a refusal: an events call
    clock.advance(120)  # the configuration is due again, and the outcomes too
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, headers))["ok"]
    seen = sent(lumo)
    assert len(seen["/runtime/config"]) >= 2 and len(seen["/runtime/tools"]) >= 1
    assert len(seen["/runtime/events"]) >= 1
    for path in ("/runtime/config", "/runtime/tools", "/runtime/events"):
        assert set(seen[path]) == {None}, path
