"""Outcome reports: what became of a tool call that LumoAuth allowed."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Dict, List

import pytest
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.tools.base import ToolResult
from lumoauth.errors import LumoAuthConfigError
from starlette.testclient import TestClient

from conftest import (
    ORIGIN,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_provider,
    make_token,
    tool_result,
)
from lumoauth_fastmcp import LumoAuthProvider, require_scopes
from lumoauth_fastmcp._events import (
    MAX_EVENTS_PER_CALL,
    MAX_QUEUED_OUTCOMES,
    MAX_REFUSALS_PER_CALL,
    OUTCOME_FLUSH_INTERVAL,
    Events,
)
from lumoauth_fastmcp._runtime import RuntimeUnreachable

DELEGATED = {"sub": "user-1", "act": {"sub": "agent_agt_42"}}
TRACEPARENT = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


def action(number: int) -> str:
    return "act_" + format(number, "024x")


# ── The queue on its own ─────────────────────────────────────────────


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


def reporter(sink: Sink, clock: FakeClock, **options: Any) -> Events:
    options.setdefault("spawn", inline)
    options.setdefault("defer", None)
    return Events(sink, clock=clock, **options)


def test_an_outcome_waits_and_goes_out_after_5_seconds():
    sink, clock = Sink(), FakeClock()
    events = reporter(sink, clock)
    events.outcome(action(1), "refund", "succeeded", duration_ms=12.7, traceparent="00-" + "a" * 32 + "-" + "b" * 16 + "-01")
    events.tick()
    assert sink.calls == [] and events.waiting_outcomes == 1
    clock.advance(OUTCOME_FLUSH_INTERVAL - 0.1)
    events.tick()
    assert sink.calls == []
    clock.advance(0.2)
    events.tick()
    assert sink.calls == [
        [
            {
                "type": "tool_outcome",
                "action_id": action(1),
                "tool": "refund",
                "outcome": "succeeded",
                "duration_ms": 12,
                "traceparent": "00-" + "a" * 32 + "-" + "b" * 16 + "-01",
            }
        ]
    ]
    assert events.waiting_outcomes == 0


def test_100_outcomes_go_out_at_once():
    sink, clock = Sink(), FakeClock()
    events = reporter(sink, clock)
    for number in range(99):
        events.outcome(action(number), "refund", "succeeded")
    assert sink.calls == []
    events.outcome(action(99), "refund", "succeeded")
    assert [len(call) for call in sink.calls] == [100]
    assert events.waiting_outcomes == 0


def test_a_timer_sends_outcomes_when_no_request_follows():
    sink, clock = Sink(), FakeClock()
    timers: List[Any] = []
    events = reporter(sink, clock, defer=lambda delay, work: timers.append((delay, work)))
    events.outcome(action(1), "refund", "succeeded")
    events.outcome(action(2), "refund", "succeeded")
    assert [delay for delay, _work in timers] == [OUTCOME_FLUSH_INTERVAL]  # one timer for both
    timers.pop()[1]()
    assert [len(call) for call in sink.calls] == [2]
    assert timers == []  # nothing waits, so no further timer


def test_at_most_1000_outcomes_wait_and_the_oldest_are_dropped(caplog):
    clock = FakeClock()
    # A queue that cannot empty: nothing is taken from it.
    events = reporter(Sink(), clock)
    events._take_outcomes = lambda limit: []  # type: ignore[method-assign]
    with caplog.at_level(logging.DEBUG, logger="lumoauth.fastmcp"):
        for number in range(MAX_QUEUED_OUTCOMES + 3):
            events.outcome(action(number), "refund", "succeeded")
    assert events.waiting_outcomes == MAX_QUEUED_OUTCOMES
    assert events._outcomes[0]["action_id"] == action(3)  # the three oldest went
    assert "dropped 3 tool outcome(s)" in caplog.text


def test_a_call_holds_at_most_100_events_of_which_20_are_refusals():
    sink, clock = Sink(), FakeClock()
    events = reporter(sink, clock)
    events.record("missing_token")  # the first refusal of a pair goes at once
    sink.calls.clear()
    for number in range(30):
        events.record("tool_blocked", f"tool_{number}")
    sink.calls.clear()  # the first six pairs went out one by one
    for number in range(95):
        events.outcome(action(number), "refund", "succeeded")
    clock.advance(61)
    events.tick()
    batch = sink.calls[-1]
    refusals = [item for item in batch if item["type"] == "request_refused"]
    outcomes = [item for item in batch if item["type"] == "tool_outcome"]
    assert len(batch) == MAX_EVENTS_PER_CALL == 100
    assert len(refusals) == MAX_REFUSALS_PER_CALL == 20 and len(outcomes) == 80
    assert events.waiting_outcomes == 15


def test_a_batch_that_lumoauth_does_not_take_is_tried_once_more_and_then_dropped(caplog):
    sink, clock = Sink(), FakeClock()
    events = reporter(sink, clock)
    sink.error = RuntimeUnreachable("LumoAuth answered HTTP 429")
    events.outcome(action(1), "refund", "succeeded")
    clock.advance(6)
    with caplog.at_level(logging.INFO, logger="lumoauth.fastmcp"):
        events.tick()
    assert len(sink.calls) == 1 and "sent once more" in caplog.text
    events.tick()
    assert len(sink.calls) == 1  # not before the next interval
    clock.advance(6)
    events.tick()
    assert len(sink.calls) == 2 and sink.calls[1] == sink.calls[0]
    clock.advance(60)
    events.tick()
    assert len(sink.calls) == 2  # dropped after the second failure


def test_the_second_try_can_succeed():
    sink, clock = Sink(), FakeClock()
    events = reporter(sink, clock)
    sink.error = RuntimeUnreachable("down")
    events.outcome(action(1), "refund", "succeeded")
    clock.advance(6)
    events.tick()
    sink.error = None
    clock.advance(6)
    events.tick()
    assert [len(call) for call in sink.calls] == [1, 1]


def test_reporting_never_raises_and_never_waits():
    clock = FakeClock()
    held: List[Callable[[], None]] = []
    events = reporter(Sink(), clock, spawn=held.append)
    for number in range(100):
        events.outcome(action(number), "refund", "succeeded")
    assert len(held) == 1  # the call is handed to the sender: nothing ran on this thread

    def broken(_work: Any) -> None:
        raise RuntimeError("no thread")

    events = reporter(Sink(), clock, spawn=broken)
    for number in range(100):
        events.outcome(action(number), "refund", "succeeded")
    events.flush()


@pytest.mark.parametrize(
    "arguments",
    [
        (None, "refund", "succeeded"),
        ("", "refund", "succeeded"),
        ("act_short", "refund", "succeeded"),
        ("ACT_" + "0" * 24, "refund", "succeeded"),
        (action(1), "", "succeeded"),
        (action(1), "x" * 200, "succeeded"),
        (action(1), "refund", "done"),
    ],
)
def test_nothing_is_queued_without_an_action_id_a_tool_and_an_outcome(arguments):
    events = reporter(Sink(), FakeClock())
    events.outcome(*arguments)
    assert events.waiting_outcomes == 0


def test_an_outcome_holds_only_the_members_of_the_contract():
    sink, clock = Sink(), FakeClock()
    events = reporter(sink, clock)
    events.outcome(action(1), "refund", "not_run", duration_ms=5, error_code="approval_used", traceparent="not-a-traceparent")
    events.outcome(action(2), "refund", "failed", duration_ms=3, error_code="The card 4111 was declined!")
    events.outcome(action(3), "refund", "succeeded", duration_ms=-1, error_code="tool_error")
    events.outcome(action(4), "refund", "failed", duration_ms=True, error_code="timeout")
    events.flush()
    assert sink.calls == [
        [
            # No duration for a tool that did not run, and no traceparent of another shape.
            {"type": "tool_outcome", "action_id": action(1), "tool": "refund", "outcome": "not_run", "error_code": "approval_used"},
            # An error code is a short class: a message never passes.
            {"type": "tool_outcome", "action_id": action(2), "tool": "refund", "outcome": "failed", "duration_ms": 3},
            {"type": "tool_outcome", "action_id": action(3), "tool": "refund", "outcome": "succeeded"},
            {"type": "tool_outcome", "action_id": action(4), "tool": "refund", "outcome": "failed", "error_code": "timeout"},
        ]
    ]


def test_a_shutdown_sends_what_waits_and_stops_at_the_first_failure():
    sink, clock = Sink(), FakeClock()
    held: List[Callable[[], None]] = []
    events = reporter(sink, clock, spawn=held.append)
    for number in range(60):
        events.outcome(action(number), "refund", "succeeded")
    events.record("lumoauth_unreachable", "refund")
    events.flush(inline=True)
    assert held == []  # sent on the calling thread
    assert [len(call) for call in sink.calls] == [61]

    sink = Sink()
    sink.error = RuntimeUnreachable("down")
    events = reporter(sink, clock, spawn=held.append)
    for number in range(99):
        events.outcome(action(number), "refund", "succeeded")
    for number in range(40):
        events.record("lumoauth_unreachable", f"tool_{number}")
    events.flush(inline=True)
    assert len(sink.calls) == 1  # the shutdown does not wait for each batch in turn
    assert events.waiting_outcomes == 0 and events.pending == {}


# ── In a server ──────────────────────────────────────────────────────


def server(provider: LumoAuthProvider, **options: Any) -> FastMCP:
    mcp = FastMCP("outcomes", auth=provider, **options)

    @mcp.tool
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

    @mcp.tool
    def crash(invoice_id: str) -> str:
        raise RuntimeError(f"the card of {invoice_id} was declined: 4111-secret")

    @mcp.tool
    def soft_fail(invoice_id: str) -> ToolResult:
        return ToolResult(content=f"could not refund {invoice_id}: 4111-secret", is_error=True)

    @mcp.tool
    def tool_error(invoice_id: str) -> str:
        raise ToolError("no such invoice 4111-secret")

    @mcp.tool
    def slow(invoice_id: str) -> str:
        raise TimeoutError("the bank did not answer")

    @mcp.tool(annotations={"readOnlyHint": True})
    def lookup(invoice_id: str) -> str:
        return f"invoice {invoice_id}"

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


TOOLS = ("refund", "crash", "soft_fail", "tool_error", "slow")


def lumoauth() -> FakeLumoAuth:
    lumo = FakeLumoAuth()
    lumo.policy_enabled = True
    lumo.tiers = {name: "write" for name in TOOLS} | {"lookup": "read"}
    lumo.grants = {("user", "user-123", name) for name in TOOLS}
    return lumo


def call(client: TestClient, name: str, claims: Dict[str, Any] | None = None, **headers: str) -> Dict[str, Any]:
    token = make_token(claims)
    return tool_result(
        call_tool(client, name, {"invoice_id": "inv_1"}, {"Authorization": f"Bearer {token}", **headers})
    )


def test_a_tool_that_ran_is_reported_as_succeeded(running):
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    assert call(client, "refund")["ok"]
    assert lumo.outcomes() == []  # it waits for the next send
    provider._events.flush()
    (outcome,) = lumo.outcomes()
    assert set(outcome) == {"type", "action_id", "tool", "outcome", "duration_ms", "traceparent"}
    assert outcome["action_id"] == lumo.action_ids[0] == action(1)
    assert (outcome["tool"], outcome["outcome"]) == ("refund", "succeeded")
    assert isinstance(outcome["duration_ms"], int) and 0 <= outcome["duration_ms"] < 5000
    # The trace context is the one that went to LumoAuth with the decision.
    assert outcome["traceparent"] == lumo.header_of("/tools/authorize", "traceparent")[-1]
    assert TRACEPARENT.match(outcome["traceparent"])


@pytest.mark.parametrize(
    "tool, code",
    [("crash", "exception"), ("soft_fail", "tool_error"), ("tool_error", "exception"), ("slow", "timeout")],
)
def test_a_tool_that_failed_is_reported_with_a_short_class_and_no_message(running, tool, code):
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    assert not call(client, tool)["ok"]
    provider._events.flush()
    (outcome,) = lumo.outcomes()
    assert (outcome["tool"], outcome["outcome"], outcome["error_code"]) == (tool, "failed", code)
    assert "duration_ms" in outcome
    sent = json.dumps(lumo.events)
    assert "4111" not in sent and "inv_1" not in sent and "declined" not in sent and "bank" not in sent


def test_a_call_that_lumoauth_allowed_and_a_local_rule_refused_is_reported_as_not_run(running):
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    policy = provider.tool_policy(jit={"refund": {"type": "payment", "actions": ["refund"]}})
    client = running(server(provider, middleware=[policy]))
    answer = call(client, "refund")
    assert not answer["ok"] and "insufficient_authorization_details" in answer["text"]
    provider._events.flush()
    assert lumo.outcomes() == [
        {
            "type": "tool_outcome",
            "action_id": action(1),
            "tool": "refund",
            "outcome": "not_run",
            "error_code": "approval_required",
            "traceparent": lumo.header_of("/tools/authorize", "traceparent")[-1],
        }
    ]


def test_a_call_that_a_check_of_the_tool_refused_after_lumoauths_yes_is_not_run(running):
    """Arguments that the tool does not take: LumoAuth said yes, and the tool never started."""
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    token = make_token()
    answer = tool_result(call_tool(client, "refund", {"wrong": 1}, {"Authorization": f"Bearer {token}"}))
    assert not answer["ok"]
    provider._events.flush()
    (outcome,) = lumo.outcomes()
    assert (outcome["outcome"], outcome["error_code"]) == ("not_run", "invalid_arguments")
    assert "duration_ms" not in outcome


def test_a_call_that_lumoauth_refused_is_not_reported(running):
    lumo = lumoauth()
    lumo.grants.clear()
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    assert not call(client, "refund")["ok"]
    provider._events.flush()
    assert lumo.outcomes() == []


def test_a_call_that_needed_no_decision_is_not_reported(running):
    """A tool for everyone is not asked about, so there is no action id and no report."""
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    assert call(client, "lookup")["ok"]
    provider._events.flush()
    assert lumo.authorize_calls() == [] and lumo.outcomes() == []


def test_without_an_action_id_nothing_is_reported(running):
    lumo = lumoauth()
    lumo.send_action_id = False
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    assert call(client, "refund")["ok"]
    provider._events.flush()
    assert lumo.outcomes() == []


def test_a_kept_answer_keeps_its_action_id(running):
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    assert call(client, "refund")["ok"] and call(client, "refund")["ok"]
    provider._events.flush()
    assert len(lumo.authorize_calls()) == 1
    assert [outcome["action_id"] for outcome in lumo.outcomes()] == [action(1), action(1)]


def test_with_both_the_report_names_the_agents_answer(running):
    lumo = lumoauth()
    lumo.grants |= {("user", "user-1", "refund"), ("agent", "agent_agt_42", "refund")}
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider, middleware=[provider.tool_policy(delegated_calls="both")]))
    assert call(client, "refund", DELEGATED)["ok"]
    provider._events.flush()
    assert lumo.action_ids == [action(1), action(2)]  # the user's, then the agent's
    assert [outcome["action_id"] for outcome in lumo.outcomes()] == [action(2)]


def test_outcomes_wait_for_the_next_send_and_go_out_with_a_later_request(running):
    lumo, clock = lumoauth(), FakeClock()
    provider = keyed_provider(lumo, clock)
    client = running(server(provider))
    assert call(client, "refund")["ok"]
    assert lumo.outcomes() == []
    clock.advance(OUTCOME_FLUSH_INTERVAL + 1)
    assert call(client, "lookup")["ok"]  # any request: the timers that are due run
    assert [outcome["tool"] for outcome in lumo.outcomes()] == ["refund"]


def test_outcomes_that_wait_are_sent_when_the_server_stops():
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    app = server(provider).http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=ORIGIN) as client:
        assert call(client, "refund")["ok"]
        assert lumo.outcomes() == []
    assert [outcome["outcome"] for outcome in lumo.outcomes()] == ["succeeded"]


def test_a_report_that_fails_changes_no_tool_call(running):
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())

    def failing(_events: Any) -> None:
        raise RuntimeUnreachable("down")

    provider._events._send = failing
    client = running(server(provider))
    for _ in range(120):
        assert call(client, "refund") == {"ok": True, "text": "refunded inv_1"}


# ── The switch ───────────────────────────────────────────────────────


def test_report_outcomes_false_sends_no_outcome_and_keeps_the_refusal_counts(running):
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock(), report_outcomes=False)
    client = running(server(provider))
    assert call(client, "refund")["ok"] and not call(client, "crash")["ok"]
    assert call_tool(client, "refund", {"invoice_id": "inv_1"}, {}).status_code == 401
    provider._events.flush()
    assert lumo.outcomes() == []
    assert provider._outcomes is None
    assert {"type": "request_refused", "reason": "missing_token", "count": 1} in lumo.events


@pytest.mark.parametrize("value", ["0", "false", "FALSE", "no", "off", " 0 "])
def test_the_environment_switches_the_reports_off(running, monkeypatch, no_lumoauth_env, value):
    monkeypatch.setenv("LUMOAUTH_MCP_REPORT_OUTCOMES", value)
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    client = running(server(provider))
    assert call(client, "refund")["ok"]
    provider._events.flush()
    assert provider._outcomes is None and lumo.outcomes() == []


@pytest.mark.parametrize("value", ["1", "true", "", "yes"])
def test_any_other_value_leaves_the_reports_on(monkeypatch, no_lumoauth_env, value):
    monkeypatch.setenv("LUMOAUTH_MCP_REPORT_OUTCOMES", value)
    assert keyed_provider(lumoauth(), FakeClock())._outcomes is not None


def test_the_option_wins_over_the_environment(monkeypatch, no_lumoauth_env):
    monkeypatch.setenv("LUMOAUTH_MCP_REPORT_OUTCOMES", "0")
    assert keyed_provider(lumoauth(), FakeClock(), report_outcomes=True)._outcomes is not None


def test_without_a_server_key_there_are_no_reports(no_lumoauth_env):
    assert make_provider()._outcomes is None
    with pytest.raises(LumoAuthConfigError) as caught:
        make_provider(report_outcomes=True)
    assert "report_outcomes=True needs the MCP server's key" in str(caught.value)


def test_a_check_of_the_tool_that_says_no_hides_the_tool_before_lumoauth_is_asked(running):
    """Scopes are checked when FastMCP resolves the tool, so LumoAuth is not asked and nothing is reported."""
    lumo = lumoauth()
    provider = keyed_provider(lumo, FakeClock())
    mcp = FastMCP("outcomes", auth=provider)

    @mcp.tool(auth=require_scopes("invoices:write"))
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

    client = running(mcp)
    assert not call(client, "refund")["ok"]
    provider._events.flush()
    assert lumo.outcomes() == []
