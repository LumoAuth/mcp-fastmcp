"""The per-tool policy follows one switch on the registration (with a server key)."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from conftest import (
    ORIGIN,
    RESOURCE,
    SERVER_ID,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_jit_token,
    make_provider,
    make_token,
    tool_names,
    tool_result,
)
from lumoauth_fastmcp import LumoAuthProvider, LumoToolPolicy

AGENT = {"sub": "agent_agt_42", "is_agent": True}
DELEGATED = {"sub": "user-1", "act": {"sub": "agent_agt_42"}}
DENIED = "LumoAuth policy does not allow this caller"


def bearer(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def server(provider: LumoAuthProvider, **options: Any) -> FastMCP:
    mcp = FastMCP("policy", auth=provider, **options)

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


def lumoauth(**settings: Any) -> FakeLumoAuth:
    """A LumoAuth that classified the four tools: read, write, destructive, and 'wire' asks."""
    lumo = FakeLumoAuth()
    lumo.tiers = {"lookup": "read", "refund": "write", "purge": "destructive", "wire": "write"}
    lumo.effects = {"wire": "ask"}
    lumo.approvals = {"wire": {"type": "mcp_tool", "actions": ["wire"], "locations": [RESOURCE]}}
    for name, value in settings.items():
        setattr(lumo, name, value)
    return lumo


def call(client: TestClient, name: str, token: str, headers: Dict[str, str] | None = None, **arguments: Any) -> Dict[str, Any]:
    return tool_result(call_tool(client, name, arguments, {**bearer(token), **(headers or {})}))


def authorize_calls(lumo: FakeLumoAuth) -> List[Dict[str, Any]]:
    return [body for _method, _path, body in lumo.paths("/tools/authorize")]


def test_switch_off_no_tool_is_filtered_and_lumoauth_is_not_asked(running):
    lumo, clock = lumoauth(policy_enabled=False), FakeClock()
    client = running(server(keyed_provider(lumo, clock)))
    token = make_token()
    assert tool_names(client, token) == ["lookup", "purge", "refund", "wire"]
    assert call(client, "refund", token, invoice_id="1")["ok"]
    assert call(client, "purge", token)["ok"]
    assert call(client, "wire", make_token(AGENT), amount=5)["ok"]
    assert authorize_calls(lumo) == []


def test_switch_on_each_tool_follows_its_effect(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    lumo.grants.add(("user", "user-123", "refund"))
    client = running(server(keyed_provider(lumo, clock)))
    granted, other = make_token(), make_token({"sub": "user-456"})

    # everyone: allowed without a question.
    assert call(client, "lookup", other, invoice_id="1")["ok"]
    assert authorize_calls(lumo) == []

    # block: refused without a question.
    refused = call(client, "purge", granted)
    assert refused == {"ok": False, "text": "Authorization failed for tool 'purge': blocked by policy"}
    assert authorize_calls(lumo) == []

    # grant: LumoAuth is asked, one audited decision per caller and tool (cached 30 s).
    assert call(client, "refund", granted, invoice_id="1")["ok"]
    assert call(client, "refund", granted, invoice_id="2")["ok"]
    denied = call(client, "refund", other, invoice_id="1")
    assert not denied["ok"] and DENIED in denied["text"]
    assert authorize_calls(lumo) == [
        {"subject": {"type": "user", "id": "user-123"}, "tool": "refund"},
        {"subject": {"type": "user", "id": "user-456"}, "tool": "refund"},
    ]


def test_ask_an_agent_needs_an_approval_and_learns_what_to_request(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    client = running(server(keyed_provider(lumo, clock)))
    agent = make_token(AGENT)

    refused = call(client, "wire", agent, amount=5)
    assert not refused["ok"] and "insufficient_authorization_details" in refused["text"]
    hint = json.loads(refused["text"].split("authorization_details_hint=")[1].split(")")[0])
    assert hint == {"type": "mcp_tool", "actions": ["wire"], "locations": [RESOURCE]}
    assert authorize_calls(lumo) == []

    approval = make_jit_token(permissions={"authorization_details": [hint]})
    allowed = call(client, "wire", agent, {"X-LumoAuth-Jit-Token": approval}, amount=5)
    assert allowed == {"ok": True, "text": "wired 5"}
    # The approved call is one audited decision, asked again for every call.
    call(client, "wire", agent, {"X-LumoAuth-Jit-Token": approval}, amount=6)
    assert authorize_calls(lumo) == [
        {"subject": {"type": "agent", "id": "agent_agt_42"}, "tool": "wire", "approval": "verified"}
    ] * 2

    # An approval for another action does not cover the tool.
    other = make_jit_token(permissions={"authorization_details": [{"type": "mcp_tool", "actions": ["refund"]}]})
    assert not call(client, "wire", agent, {"X-LumoAuth-Jit-Token": other}, amount=5)["ok"]


def test_ask_an_agent_that_acts_for_a_person_needs_the_approval_too(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    client = running(server(keyed_provider(lumo, clock)))
    refused = call(client, "wire", make_token(DELEGATED), amount=5)
    assert not refused["ok"] and "insufficient_authorization_details" in refused["text"]


def test_ask_a_person_who_calls_directly_needs_a_grant(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    lumo.grants.add(("user", "user-123", "wire"))
    client = running(server(keyed_provider(lumo, clock)))
    assert call(client, "wire", make_token(), amount=5)["ok"]
    assert not call(client, "wire", make_token({"sub": "user-456"}), amount=5)["ok"]
    assert all("approval" not in body for body in authorize_calls(lumo))


def test_a_kind_or_an_effect_that_this_release_does_not_know_is_no_permission(running):
    """A later LumoAuth may send a new kind or a new effect: neither lets a call through."""
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    # 'lookup' has a new kind and a new effect. 'refund' has a new kind and no effect.
    lumo.tiers = {"lookup": "payment", "refund": "payment", "purge": "admin", "wire": "external"}
    lumo.effects = {"lookup": "limit", "refund": "absent", "purge": "block", "wire": "ask"}
    lumo.grants.add(("user", "user-123", "refund"))
    client = running(server(keyed_provider(lumo, clock)))
    granted, other = make_token(), make_token({"sub": "user-456"})

    # A new effect is read as 'block': refused without a question.
    refused = call(client, "lookup", granted, invoice_id="1")
    assert refused == {"ok": False, "text": "Authorization failed for tool 'lookup': blocked by policy"}
    assert authorize_calls(lumo) == []

    # No effect is read as 'grant': LumoAuth is asked, and its answer decides.
    assert call(client, "refund", granted, invoice_id="1")["ok"]
    denied = call(client, "refund", other, invoice_id="1")
    assert not denied["ok"] and DENIED in denied["text"]
    assert authorize_calls(lumo) == [
        {"subject": {"type": "user", "id": "user-123"}, "tool": "refund"},
        {"subject": {"type": "user", "id": "user-456"}, "tool": "refund"},
    ]

    # The list follows the same reading.
    assert tool_names(client, granted) == ["refund"]
    assert tool_names(client, other) == []


def test_a_tool_that_the_registration_does_not_list_needs_a_grant(running):
    lumo, clock = lumoauth(policy_enabled=True, mode="record"), FakeClock()
    mcp = server(keyed_provider(lumo, clock))
    client = running(mcp)

    @mcp.tool
    def export() -> str:
        return "exported"

    # Hashed and seen at once; the registration lists it only after the next report.
    assert "export" not in lumo.approved
    assert not call(client, "export", make_token())["ok"]
    assert authorize_calls(lumo)[-1] == {"subject": {"type": "user", "id": "user-123"}, "tool": "export"}


def test_the_list_is_filtered_with_one_batch_question(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    lumo.grants.add(("user", "user-123", "refund"))
    client = running(server(keyed_provider(lumo, clock)))
    token = make_token()
    # block is dropped, everyone is kept, grant and (for a person) ask are asked about.
    assert tool_names(client, token) == ["lookup", "refund"]
    assert authorize_calls(lumo) == [
        {"subject": {"type": "user", "id": "user-123"}, "tools": ["refund", "wire"]}
    ]
    # Cached for 30 seconds.
    assert tool_names(client, token) == ["lookup", "refund"]
    assert len(authorize_calls(lumo)) == 1
    # An agent keeps the 'ask' tool in its list, so that it can ask for the approval.
    assert tool_names(client, make_token(AGENT)) == ["lookup", "wire"]
    assert authorize_calls(lumo)[-1] == {
        "subject": {"type": "agent", "id": "agent_agt_42"},
        "tools": ["refund"],
    }


def test_a_batch_answer_is_never_used_for_a_call(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    lumo.grants.add(("user", "user-123", "refund"))
    client = running(server(keyed_provider(lumo, clock)))
    token = make_token()
    tool_names(client, token)
    assert call(client, "refund", token, invoice_id="1")["ok"]
    # The call asked the single form, which LumoAuth audits.
    assert authorize_calls(lumo)[-1] == {"subject": {"type": "user", "id": "user-123"}, "tool": "refund"}


def test_the_switch_applies_at_the_next_read_of_the_registration(running):
    lumo, clock = lumoauth(policy_enabled=False), FakeClock()
    client = running(server(keyed_provider(lumo, clock)))
    token = make_token()
    assert call(client, "refund", token, invoice_id="1")["ok"]

    lumo.policy_enabled = True  # an administrator switches per-tool grants on
    clock.advance(59)
    assert call(client, "refund", token, invoice_id="1")["ok"]
    clock.advance(2)  # 61 s: the registration was read again, no restart
    assert not call(client, "refund", token, invoice_id="1")["ok"]
    assert tool_names(client, token) == ["lookup"]

    lumo.policy_enabled = False
    clock.advance(61)
    assert call(client, "refund", token, invoice_id="1")["ok"]


def test_decisions_fail_closed_when_lumoauth_cannot_be_asked(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    lumo.grants.add(("user", "user-123", "refund"))
    client = running(server(keyed_provider(lumo, clock, stop_checks=False)))
    token = make_token()
    lumo.down = 503
    assert tool_names(client, token) == ["lookup"]
    assert not call(client, "refund", token, invoice_id="1")["ok"]
    assert call(client, "lookup", token, invoice_id="1")["ok"]  # 'everyone' needs no question
    lumo.down = None
    assert call(client, "refund", token, invoice_id="1")["ok"]  # a failure is not remembered


def test_force_keeps_the_policy_on_whatever_the_switch_says(running):
    lumo, clock = lumoauth(policy_enabled=False), FakeClock()
    lumo.grants.add(("user", "user-123", "refund"))
    provider = keyed_provider(lumo, clock)
    client = running(server(provider, middleware=[provider.tool_policy(force=True)]))
    token = make_token()
    # LumoAuth is asked about every tool, as with the policy in earlier releases,
    # and its answer decides.
    lumo.rules = {kind: "grant" for kind in lumo.rules}
    lumo.effects = {}
    assert tool_names(client, token) == ["refund"]
    assert authorize_calls(lumo) == [
        {"subject": {"type": "user", "id": "user-123"}, "tools": ["lookup", "refund", "purge", "wire"]}
    ]
    assert call(client, "refund", token, invoice_id="1")["ok"]
    assert not call(client, "lookup", token, invoice_id="1")["ok"]
    assert [body.get("tool") for body in authorize_calls(lumo)[1:]] == ["refund", "lookup"]


def test_delegated_calls_ask_about_the_acting_agent_in_the_batch_too(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    lumo.grants.add(("agent", "agent_agt_42", "refund"))
    provider = keyed_provider(lumo, clock)
    client = running(server(provider, middleware=[provider.tool_policy(delegated_calls="both")]))
    assert tool_names(client, make_token(DELEGATED)) == ["lookup", "wire"]
    lumo.grants.add(("user", "user-1", "refund"))
    assert tool_names(client, make_token({**DELEGATED, "jti": "second"})) == ["lookup", "wire"]  # cached 30 s


def test_the_redeem_step_runs_last_with_the_caller_the_tool_and_the_arguments(running):
    lumo, clock = lumoauth(policy_enabled=True), FakeClock()
    lumo.grants.add(("user", "user-123", "refund"))
    provider = keyed_provider(lumo, clock)
    seen: List[Any] = []

    class Recording(LumoToolPolicy):
        async def _redeem(self, caller, tool, arguments, **_rules):
            seen.append((caller.sub, tool, dict(arguments), len(authorize_calls(lumo))))

    client = running(server(provider, middleware=[Recording(provider=provider)]))
    assert call(client, "refund", make_token(), invoice_id="inv_7")["ok"]
    assert seen == [("user-123", "refund", {"invoice_id": "inv_7"}, 1)]
    # A refused call never reaches the step.
    call(client, "purge", make_token())
    call(client, "refund", make_token({"sub": "user-456"}), invoice_id="1")
    assert len(seen) == 1


# ── Without a server key: the earlier behaviour ──────────────────────


class FakeMcp:
    def __init__(self, allowed: set) -> None:
        self.allowed = allowed
        self.calls: List[tuple] = []

    def authorize_tool(self, server_id: str, subject_type: str, subject_id: str, tool: str):
        self.calls.append((server_id, subject_type, subject_id, tool))
        return SimpleNamespace(allowed=tool in self.allowed)


def test_client_credentials_alone_work_as_before(running, monkeypatch, no_lumoauth_env):
    """No server key: the policy is on because it is in the middleware, and every tool needs a grant."""
    requests_seen: List[tuple] = []

    class Answer:
        def __init__(self, status: int, body: Dict[str, Any]) -> None:
            self.status_code = status
            self._body = body
            self.headers: Dict[str, str] = {"Content-Type": "application/json"}
            self.content = json.dumps(body).encode()
            self.text = json.dumps(body)
            self.ok = status < 400

        def json(self) -> Dict[str, Any]:
            return self._body

    def fake_request(self, method, url, **options):
        requests_seen.append((method, url, options))
        if url.endswith("/oauth/token"):
            return Answer(200, {"access_token": "server-token", "expires_in": 600, "token_type": "Bearer"})
        tool = options["json"]["tool"]
        allowed = tool == "lookup"
        return Answer(200 if allowed else 403, {"allowed": allowed, "subject": options["json"]["subject"]})

    import requests

    monkeypatch.setattr(requests.Session, "request", fake_request)
    provider = make_provider(client_id="client_abc", client_secret="s3cret", org_id="acme")
    assert provider._runtime_client is None
    policy = provider.tool_policy()
    assert policy._runtime is None and policy._client is not None
    client = running(server(provider, middleware=[policy]))
    token = make_token()
    assert tool_names(client, token) == ["lookup"]
    refused = call(client, "refund", token, invoice_id="1")
    assert refused == {
        "ok": False,
        "text": "Authorization failed for tool 'refund': LumoAuth policy does not allow this caller",
    }
    assert call(client, "lookup", token, invoice_id="1")["ok"]

    token_calls = [r for r in requests_seen if r[1].endswith("/oauth/token")]
    decisions = [r for r in requests_seen if r[1].endswith("/tools/authorize")]
    assert len(token_calls) == 1
    # One question per tool, each with the server's own token; no batch, no runtime endpoint.
    assert sorted(r[2]["json"]["tool"] for r in decisions) == ["lookup", "purge", "refund", "wire"]
    assert all(set(r[2]["json"]) == {"subject", "tool"} for r in decisions)
    assert all(r[1] == f"https://app.lumoauth.dev/orgs/acme/api/v1/mcp/servers/{SERVER_ID}/tools/authorize" for r in decisions)
    assert all(r[2]["headers"]["Authorization"] == "Bearer server-token" for r in decisions)
    assert not any("/runtime/" in r[1] for r in requests_seen)
    # The caller's token is never forwarded.
    assert token not in repr(requests_seen)


def test_without_a_key_the_provider_adds_no_middleware(running):
    mcp = server(make_provider())
    client = running(mcp)
    assert not any(isinstance(item, LumoToolPolicy) for item in mcp.middleware)
    assert tool_names(client, make_token()) == ["lookup", "purge", "refund", "wire"]


def test_the_message_for_missing_credentials_names_the_key_and_the_moved_setting(no_lumoauth_env):
    with pytest.raises(Exception) as caught:
        LumoToolPolicy(provider=make_provider(), org_id="acme")
    message = str(caught.value)
    assert "LUMOAUTH_MCP_SERVER_KEY" in message and "LUMOAUTH_MCP_CLIENT_ID" in message
    assert "Who may connect and how" in message
    assert "on the MCP server's page." not in message


def test_an_explicit_client_keeps_the_earlier_path_even_with_a_key(running):
    lumo, clock = lumoauth(policy_enabled=False), FakeClock()
    provider = keyed_provider(lumo, clock)
    fake = FakeMcp({"lookup"})
    policy = LumoToolPolicy(provider=provider, client=SimpleNamespace(mcp=fake))
    client = running(server(provider, middleware=[policy]))
    assert tool_names(client, make_token()) == ["lookup"]
    assert authorize_calls(lumo) == []
    assert {call[3] for call in fake.calls} == {"lookup", "purge", "refund", "wire"}
