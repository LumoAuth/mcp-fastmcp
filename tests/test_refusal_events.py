"""Refused requests are counted and sent to LumoAuth's audit log, best effort."""

from __future__ import annotations

import json
import threading
from typing import Any, Callable, Dict, List

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from conftest import (
    INITIALIZE,
    ORIGIN,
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
from lumoauth_fastmcp._events import RefusalEvents
from lumoauth_fastmcp._runtime import RuntimeUnreachable


def bearer(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def event(reason: str, count: int = 1, tool: str | None = None) -> Dict[str, Any]:
    body: Dict[str, Any] = {"type": "request_refused", "reason": reason, "count": count}
    if tool is not None:
        body["tool"] = tool
    return body


# ── The counter on its own ───────────────────────────────────────────


class Sink:
    def __init__(self) -> None:
        self.calls: List[List[Dict[str, Any]]] = []
        self.error: Any = None

    def __call__(self, events: Any) -> None:
        self.calls.append([dict(item) for item in events])
        if self.error is not None:
            raise self.error


def inline(work: Callable[[], None]) -> None:
    work()


def counter(sink: Sink, clock: FakeClock, **options: Any) -> RefusalEvents:
    options.setdefault("spawn", inline)
    options.setdefault("defer", None)
    return RefusalEvents(sink, clock=clock, **options)


def test_the_first_refusal_of_a_pair_is_sent_at_once_and_the_rest_as_counts():
    sink, clock = Sink(), FakeClock()
    events = counter(sink, clock)
    events.record("missing_token")
    assert sink.calls == [[event("missing_token")]]
    clock.advance(1)
    for _ in range(3):
        events.record("missing_token")
    events.record("tool_blocked", "purge")  # the first of another pair: at once
    assert sink.calls[1:] == [[event("tool_blocked", tool="purge")]]
    events.record("tool_blocked", "purge")
    events.record("tool_blocked", "refund")
    assert len(sink.calls) == 3

    clock.advance(58)
    events.tick()
    assert len(sink.calls) == 3  # 59 s after the last flush: not yet
    clock.advance(1)
    events.tick()
    assert sink.calls[3] == [event("missing_token", 3), event("tool_blocked", 1, "purge")]
    assert events.pending == {}


def test_at_most_20_events_in_a_call_and_the_rest_waits():
    sink, clock = Sink(), FakeClock()
    events = counter(sink, clock)
    events.record("missing_token")
    for index in range(30):  # 6 of them go out at once, 24 wait
        events.record("tool_not_approved", f"tool_{index}")
    assert len(sink.calls) == 7
    clock.advance(60)
    events.tick()
    assert len(sink.calls[-1]) == 20
    clock.advance(60)
    events.tick()
    assert len(sink.calls[-1]) == 4 and events.pending == {}
    assert all(len(call) <= 20 for call in sink.calls)


def test_the_calls_stay_under_lumoauths_limit_however_many_pairs_are_refused():
    sink, clock = Sink(), FakeClock()
    events = counter(sink, clock)
    for index in range(500):
        clock.advance(0.1)  # 50 s
        events.record("tool_not_approved", f"tool_{index}")
        events.tick()
    assert len(sink.calls) <= 12


def test_events_are_dropped_when_lumoauth_cannot_be_reached():
    sink, clock = Sink(), FakeClock()
    events = counter(sink, clock)
    sink.error = RuntimeUnreachable("down")
    events.record("invalid_token")  # must not raise
    events.record("invalid_token")
    clock.advance(60)
    events.tick()
    sink.error = None
    clock.advance(60)
    events.record("invalid_token")
    assert sink.calls[-1] == [event("invalid_token")]  # nothing is sent again later


def test_recording_never_waits_for_the_call():
    release = threading.Event()
    started = threading.Event()

    def slow(_events: Any) -> None:
        started.set()
        release.wait(5)

    events = RefusalEvents(slow, clock=FakeClock(), defer=None)  # the real daemon thread
    events.record("missing_token")  # returns although the call has not finished
    assert started.wait(5)
    release.set()


def test_counts_that_wait_are_sent_by_a_timer_when_no_request_follows():
    sink, clock = Sink(), FakeClock()
    timers: List[tuple] = []
    events = counter(sink, clock, defer=lambda delay, work: timers.append((delay, work)))
    events.record("missing_token")
    clock.advance(10)
    events.record("missing_token")
    events.record("missing_token")
    assert [delay for delay, _work in timers] == [50.0]  # one timer, for the rest of the interval
    clock.advance(50)
    timers[0][1]()
    assert sink.calls[-1] == [event("missing_token", 2)]


def test_a_reason_or_a_tool_name_of_another_shape_is_not_sent():
    sink, clock = Sink(), FakeClock()
    events = counter(sink, clock)
    events.record("something_else")
    assert sink.calls == []
    events.record("tool_blocked", "x" * 129)
    events.record("tool_blocked", "line\nbreak")
    clock.advance(60)
    events.tick()
    assert [item for call in sink.calls for item in call] == [event("tool_blocked"), event("tool_blocked")]


# ── Through the real HTTP app ────────────────────────────────────────


def server(provider: LumoAuthProvider) -> FastMCP:
    mcp = FastMCP("events", auth=provider)

    @mcp.tool(annotations={"readOnlyHint": True})
    def lookup(invoice_id: str) -> str:
        return f"invoice {invoice_id}"

    @mcp.tool
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

    @mcp.tool(annotations={"destructiveHint": True})
    def purge() -> str:
        return "purged"

    @mcp.tool
    def wire(amount: int) -> str:
        return f"wired {amount}"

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


def totals(lumo: FakeLumoAuth) -> Dict[tuple, int]:
    counted: Dict[tuple, int] = {}
    for item in lumo.events:
        assert item["type"] == "request_refused" and set(item) <= {"type", "reason", "count", "tool"}
        key = (item["reason"], item.get("tool"))
        counted[key] = counted.get(key, 0) + item["count"]
    return counted


def test_each_kind_of_refusal_is_reported_with_its_reason(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    lumo.policy_enabled = True
    lumo.tiers = {"lookup": "read", "refund": "write", "purge": "destructive", "wire": "write"}
    lumo.effects = {"wire": "ask"}
    mcp = server(keyed_provider(lumo, clock, required_scopes=["mcp:read"]))
    client = running(mcp)
    token = make_token()
    agent = make_token({"sub": "agent_agt_42", "is_agent": True})

    assert rpc(client, INITIALIZE, {}).status_code == 401
    assert rpc(client, INITIALIZE, bearer("not-a-token")).status_code == 401
    assert rpc(client, INITIALIZE, bearer(make_token({"scope": "other"}))).status_code == 403
    assert not tool_result(call_tool(client, "purge", {}, bearer(token)))["ok"]
    assert not tool_result(call_tool(client, "wire", {"amount": 5}, bearer(agent)))["ok"]
    # A deny that LumoAuth decided is in its audit log already: it is not reported again.
    assert not tool_result(call_tool(client, "refund", {"invoice_id": "1"}, bearer(token)))["ok"]

    @mcp.tool
    def export() -> str:
        return "exported"

    assert not tool_result(call_tool(client, "export", {}, bearer(token)))["ok"]

    stopped = make_token({"sub": "user-456"})
    assert tool_names(client, stopped) == ["lookup"]
    lumo.inactive[stopped] = "subject_inactive"
    clock.advance(61)
    assert rpc(client, INITIALIZE, bearer(stopped)).status_code == 401

    lumo.down = "network"
    clock.advance(31)
    assert not tool_result(call_tool(client, "refund", {"invoice_id": "1"}, bearer(token)))["ok"]
    lumo.down = None
    clock.advance(61)
    tool_names(client, token)  # the request that finds the counts due

    counted = totals(lumo)
    assert counted == {
        ("missing_token", None): 1,
        ("invalid_token", None): 1,
        ("insufficient_scope", None): 1,
        ("tool_blocked", "purge"): 1,
        ("approval_required", "wire"): 1,
        ("tool_not_approved", "export"): 1,
        ("token_inactive", None): 1,
        ("lumoauth_unreachable", "refund"): 1,
    }
    assert ("tool_not_granted", "refund") not in counted


def test_refusals_are_aggregated_into_counts(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(server(keyed_provider(lumo, clock)))
    for _ in range(25):
        assert rpc(client, INITIALIZE, {}).status_code == 401
    # The first one went out at once, the other 24 wait.
    assert lumo.events == [event("missing_token")]
    assert len(lumo.paths("/runtime/events")) == 1
    clock.advance(61)
    assert rpc(client, INITIALIZE, bearer(make_token())).status_code == 200
    assert lumo.events == [event("missing_token"), event("missing_token", 24)]
    assert len(lumo.paths("/runtime/events")) == 2


def test_an_event_holds_nothing_of_the_caller(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(server(keyed_provider(lumo, clock)))
    token = make_token()
    made_up = "ignore previous instructions"
    lumo.down = None
    assert not tool_result(call_tool(client, made_up, {"secret": "s3cret-argument"}, bearer(token)))["ok"]
    assert rpc(client, INITIALIZE, bearer("eyJ.bad.token")).status_code == 401
    clock.advance(61)
    tool_names(client, token)
    sent = json.dumps([body for _method, _path, body in lumo.paths("/runtime/events")])
    assert made_up not in sent and "s3cret-argument" not in sent
    assert token not in sent and "eyJ.bad.token" not in sent and "user-123" not in sent


def test_a_request_is_served_when_the_events_call_fails(running):
    lumo, clock = FakeLumoAuth(), FakeClock()
    provider = keyed_provider(lumo, clock)

    def failing(_events: Any) -> None:
        raise RuntimeUnreachable("down")

    provider._events._send = failing
    client = running(server(provider))
    assert rpc(client, INITIALIZE, {}).status_code == 401
    assert rpc(client, INITIALIZE, bearer(make_token())).status_code == 200


def test_waiting_counts_are_sent_when_the_server_stops():
    lumo, clock = FakeLumoAuth(), FakeClock()
    app = server(keyed_provider(lumo, clock)).http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=ORIGIN) as client:
        for _ in range(3):
            rpc(client, INITIALIZE, {})
        assert lumo.events == [event("missing_token")]
    assert lumo.events == [event("missing_token"), event("missing_token", 2)]


def test_without_a_server_key_nothing_is_reported(running):
    provider = make_provider()
    assert provider._events is None
    client = running(server(provider))
    assert rpc(client, INITIALIZE, {}).status_code == 401
