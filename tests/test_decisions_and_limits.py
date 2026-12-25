"""The decision for one tool call: who is asked, how long a yes is kept, and limits."""

from __future__ import annotations

import time
from typing import Any, Dict, List

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from conftest import (
    ISSUER,
    ORIGIN,
    SERVER_ID,
    SERVER_KEY,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_token,
    tool_names,
    tool_result,
)
from lumoauth_fastmcp import LumoAuthProvider
from lumoauth_fastmcp._runtime import Decision, RuntimeClient, RuntimeRefused, RuntimeUnreachable
from lumoauth_fastmcp._server_key import ServerAssertions, ServerKey

AGENT = {"sub": "agent_agt_42", "is_agent": True}
DELEGATED = {"sub": "user-1", "act": {"sub": "agent_agt_42"}}
BY_A_CLIENT = {"sub": "user-1", "act": {"sub": "client_abc"}}
LIMIT = {
    "message": "The limit of 3 refunds per hour is reached.",
    "limit": {"limit_id": "lim_0123456789abcdef", "kind": "count", "window": "hour"},
    "retry_after": 42,
}


def server(provider: LumoAuthProvider, **options: Any) -> FastMCP:
    mcp = FastMCP("decisions", auth=provider, **options)

    @mcp.tool
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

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
    lumo.tiers = {"refund": "write"}
    return lumo


def refund(client: TestClient, claims: Dict[str, Any] | None = None, invoice: str = "inv_1") -> Dict[str, Any]:
    token = make_token(claims)
    return tool_result(call_tool(client, "refund", {"invoice_id": invoice}, {"Authorization": f"Bearer {token}"}))


def start(running, lumo: FakeLumoAuth, **policy: Any) -> TestClient:
    provider = keyed_provider(lumo, FakeClock())
    options = {"middleware": [provider.tool_policy(**policy)]} if policy else {}
    return running(server(provider, **options))


# ── Who is asked ─────────────────────────────────────────────────────


def test_an_agent_that_acts_for_a_user_is_the_subject_and_the_user_is_named(running):
    lumo = lumoauth()
    lumo.grants.add(("agent", "agent_agt_42", "refund"))
    client = start(running, lumo)
    assert refund(client, DELEGATED)["ok"]
    assert lumo.authorize_calls() == [
        {"subject": {"type": "agent", "id": "agent_agt_42"}, "tool": "refund", "on_behalf_of": "user-1"}
    ]


def test_with_subject_the_user_is_asked_about_and_the_agent_is_named(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-1", "refund"))
    client = start(running, lumo, delegated_calls="subject")
    assert refund(client, DELEGATED)["ok"]
    assert lumo.authorize_calls() == [
        {
            "subject": {"type": "user", "id": "user-1"},
            "tool": "refund",
            "actor": {"type": "agent", "id": "agent_agt_42"},
        }
    ]


def test_with_both_the_user_is_asked_first_and_the_agent_last(running):
    lumo = lumoauth()
    lumo.grants |= {("user", "user-1", "refund"), ("agent", "agent_agt_42", "refund")}
    client = start(running, lumo, delegated_calls="both")
    assert refund(client, DELEGATED)["ok"]
    assert lumo.authorize_calls() == [
        # The question about the user names no actor.
        {"subject": {"type": "user", "id": "user-1"}, "tool": "refund"},
        {"subject": {"type": "agent", "id": "agent_agt_42"}, "tool": "refund", "on_behalf_of": "user-1"},
    ]


def test_with_both_a_no_for_the_user_ends_the_questions(running):
    lumo = lumoauth()
    lumo.grants.add(("agent", "agent_agt_42", "refund"))
    client = start(running, lumo, delegated_calls="both")
    assert not refund(client, DELEGATED)["ok"]
    assert [body["subject"]["type"] for body in lumo.authorize_calls()] == ["user"]


@pytest.mark.parametrize(
    "claims, subject",
    [
        (None, {"type": "user", "id": "user-123"}),
        (AGENT, {"type": "agent", "id": "agent_agt_42"}),
        # An actor that is no agent leaves the subject in charge, and is not named.
        (BY_A_CLIENT, {"type": "user", "id": "user-1"}),
    ],
)
@pytest.mark.parametrize("mode", ["agent", "both", "subject"])
def test_a_caller_without_an_acting_agent_is_asked_about_alone(running, claims, subject, mode):
    lumo = lumoauth()
    lumo.grants.add((subject["type"], subject["id"], "refund"))
    client = start(running, lumo, delegated_calls=mode)
    assert refund(client, claims)["ok"]
    assert lumo.authorize_calls() == [{"subject": subject, "tool": "refund"}]


def test_no_amount_currency_or_task_goes_to_lumoauth(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    client = start(running, lumo)
    assert refund(client)["ok"]
    assert set(lumo.authorize_calls()[0]) == {"subject", "tool"}


# ── How long a yes is kept ───────────────────────────────────────────


def test_max_age_0_asks_for_every_call_whatever_cache_ttl_says(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.max_age["refund"] = 0
    client = start(running, lumo, cache_ttl=3600)
    for _ in range(3):
        assert refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 3


def test_a_yes_is_kept_for_max_age_when_that_is_shorter_than_cache_ttl(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.max_age["refund"] = 0.2
    client = start(running, lumo, cache_ttl=3600)
    assert refund(client)["ok"] and refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 1
    time.sleep(0.25)
    assert refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 2


def test_a_yes_is_kept_for_cache_ttl_when_that_is_shorter_than_max_age(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.max_age["refund"] = 60
    client = start(running, lumo, cache_ttl=0.2)
    assert refund(client)["ok"] and refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 1
    time.sleep(0.25)
    assert refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 2


def test_without_max_age_a_yes_is_kept_for_cache_ttl(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.max_age["refund"] = "absent"
    client = start(running, lumo)
    assert refund(client)["ok"] and refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 1


def test_cache_ttl_0_keeps_nothing(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    client = start(running, lumo, cache_ttl=0)
    assert refund(client)["ok"] and refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 2


def test_a_no_is_kept_as_before(running):
    lumo = lumoauth()
    client = start(running, lumo)
    assert not refund(client)["ok"] and not refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 1


def test_a_yes_for_one_user_is_not_a_yes_for_the_agents_next_user(running):
    """The kept answer of an agent belongs to the user for whom it acted."""
    lumo = lumoauth()
    lumo.grants.add(("agent", "agent_agt_42", "refund"))
    client = start(running, lumo)
    assert refund(client, DELEGATED)["ok"]
    assert refund(client, {"sub": "user-2", "act": {"sub": "agent_agt_42"}})["ok"]
    assert [body["on_behalf_of"] for body in lumo.authorize_calls()] == ["user-1", "user-2"]


# ── Limits ───────────────────────────────────────────────────────────


def test_a_limit_refuses_the_call_with_lumoauths_sentence_and_the_wait(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.limits[(None, "refund")] = dict(LIMIT)
    client = start(running, lumo)
    answer = refund(client)
    assert answer == {
        "ok": False,
        "text": "The limit of 3 refunds per hour is reached. Try again in 42 seconds.",
    }


def test_a_limit_answer_is_never_kept(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.limits[(None, "refund")] = dict(LIMIT)
    client = start(running, lumo, cache_ttl=3600)
    assert not refund(client)["ok"] and not refund(client)["ok"]
    assert len(lumo.authorize_calls()) == 2
    # The limit frees up: the next call runs at once.
    del lumo.limits[(None, "refund")]
    assert refund(client) == {"ok": True, "text": "refunded inv_1"}
    assert len(lumo.authorize_calls()) == 3


def test_a_limit_is_counted_as_its_own_refusal_reason(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.limits[(None, "refund")] = dict(LIMIT)
    client = start(running, lumo)
    refund(client)
    assert {"type": "request_refused", "reason": "limit_exceeded", "tool": "refund", "count": 1} in lumo.events


def test_a_tool_that_a_limit_refuses_stays_in_the_list(running):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.limits[(None, "refund")] = dict(LIMIT)
    client = start(running, lumo)
    refund(client)
    assert tool_names(client, make_token()) == ["refund"]


@pytest.mark.parametrize(
    "limit, text",
    [
        ({"message": "The daily limit is reached.", "retry_after": None}, "The daily limit is reached."),
        ({"message": "The daily limit is reached."}, "The daily limit is reached."),
        ({"message": "The limit is reached.", "retry_after": 1}, "The limit is reached. Try again in 1 second."),
        (
            {"message": "Above the limit; an administrator can approve it.", "needs_approval": True, "retry_after": None},
            "Above the limit; an administrator can approve it.",
        ),
        ({"retry_after": 7}, "A limit in LumoAuth does not allow this call now. Try again in 7 seconds."),
        # Only what is one line of text reaches the client, and no more than 500 characters.
        ({"message": "The limit\r\nis\treached.\x00\x1b[31m"}, "The limit is reached. [31m"),
        ({"message": "x" * 900}, "x" * 500),
        ({"message": {"not": "text"}, "retry_after": "soon"}, "A limit in LumoAuth does not allow this call now."),
    ],
)
def test_the_text_of_a_limit(running, limit, text):
    lumo = lumoauth()
    lumo.grants.add(("user", "user-123", "refund"))
    lumo.limits[(None, "refund")] = limit
    client = start(running, lumo)
    assert refund(client) == {"ok": False, "text": text}


def test_with_both_a_limit_on_the_user_refuses_before_the_agent_is_asked(running):
    lumo = lumoauth()
    lumo.grants |= {("user", "user-1", "refund"), ("agent", "agent_agt_42", "refund")}
    lumo.limits[("user-1", "refund")] = dict(LIMIT)
    client = start(running, lumo, delegated_calls="both")
    assert "Try again in 42 seconds." in refund(client, DELEGATED)["text"]
    assert [body["subject"]["type"] for body in lumo.authorize_calls()] == ["user"]


# ── The client for the single form ───────────────────────────────────


def client_for(transport) -> RuntimeClient:
    assertions = ServerAssertions(ServerKey.parse(SERVER_KEY), server_id=SERVER_ID, issuer=ISSUER)
    return RuntimeClient(RuntimeClient.base_for(ISSUER, SERVER_ID), assertions, transport=transport)


def test_an_allowed_answer_carries_the_action_id_and_max_age():
    answer = (200, {"lumo-action-id": "act_" + "ab" * 12}, {"allowed": True, "reason": "granted", "max_age": 0})
    decision = client_for(lambda *a: answer).authorize("user", "u1", "refund")
    assert decision == Decision(allowed=True, reason="granted", action_id="act_" + "ab" * 12, max_age=0.0)


@pytest.mark.parametrize("header", [{}, {"Lumo-Action-Id": "act_short"}, {"Lumo-Action-Id": "x" * 28}, {"Lumo-Action-Id": 7}])
def test_an_action_id_of_another_shape_is_not_kept(header):
    decision = client_for(lambda *a: (200, header, {"allowed": True})).authorize("user", "u1", "refund")
    assert decision.allowed and decision.action_id is None


@pytest.mark.parametrize("max_age", [None, -1, True, "60", [60]])
def test_a_max_age_that_is_no_number_of_seconds_counts_as_absent(max_age):
    decision = client_for(lambda *a: (200, {}, {"allowed": True, "max_age": max_age})).authorize("user", "u1", "refund")
    assert decision.allowed and decision.max_age is None


def test_a_limit_answer_is_read_from_the_body_and_the_retry_after_header():
    body = {"allowed": False, "reason": "limit_exceeded", "message": "Reached.", "limit": {"limit_id": "lim_1"}}
    decision = client_for(lambda *a: (403, {"Retry-After": "9"}, body)).authorize("user", "u1", "refund")
    assert decision == Decision(
        allowed=False, reason="limit_exceeded", message="Reached.", retry_after=9, limit_id="lim_1"
    )


@pytest.mark.parametrize(
    "answer, error",
    [
        ((200, {}, {"allowed": "yes"}), RuntimeUnreachable),
        ((200, {}, None), RuntimeUnreachable),
        ((403, {}, {"error": "forbidden"}), RuntimeRefused),
        ((401, {}, {"error": "assertion_used"}), RuntimeRefused),
        ((429, {}, {"error": "rate_limit_exceeded"}), RuntimeUnreachable),
        ((500, {}, {"allowed": True}), RuntimeUnreachable),
        # A yes is HTTP 200 only.
        ((403, {}, {"allowed": True}), RuntimeRefused),
    ],
)
def test_anything_else_is_no_decision(answer, error):
    with pytest.raises(error):
        client_for(lambda *a: answer).authorize("user", "u1", "refund")


def test_the_members_of_the_question():
    seen: List[Any] = []

    def transport(method, url, headers, body, timeout):
        seen.append((body, headers.get("traceparent")))
        return 200, {}, {"allowed": True}

    client = client_for(transport)
    client.authorize("agent", "agent_1", "refund", on_behalf_of="user-1", traceparent="00-" + "a" * 32 + "-" + "b" * 16 + "-01")
    client.authorize("user", "user-1", "refund", actor={"type": "agent", "id": "agent_1"}, approval="verified")
    assert seen == [
        (
            {"subject": {"type": "agent", "id": "agent_1"}, "tool": "refund", "on_behalf_of": "user-1"},
            "00-" + "a" * 32 + "-" + "b" * 16 + "-01",
        ),
        (
            {
                "subject": {"type": "user", "id": "user-1"},
                "tool": "refund",
                "approval": "verified",
                "actor": {"type": "agent", "id": "agent_1"},
            },
            None,
        ),
    ]
