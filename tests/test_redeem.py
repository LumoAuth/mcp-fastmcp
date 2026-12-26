"""Redeem: LumoAuth confirms an approval for the exact call before the tool runs."""

from __future__ import annotations

import json
import logging
from decimal import Decimal
from typing import Any, Dict, List

import pytest
from fastmcp import FastMCP
from starlette.testclient import TestClient

from conftest import (
    ISSUER,
    ORIGIN,
    RESOURCE,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_jit_token,
    make_provider,
    make_token,
    rpc,
    tool_result,
)
from lumoauth_fastmcp import (
    InsufficientAuthorizationDetailsError,
    LumoAuthProvider,
    LumoToolPolicy,
    ToolRefusedError,
    __version__,
    call_digest,
    ensure_jit,
    ensure_jit_async,
    require_jit,
)
from lumoauth_fastmcp._redeem import MESSAGES, RedeemAnswer, Redeemer, format_amount, read_amount
from lumoauth_fastmcp.checks import redeem_refusal
from lumoauth_fastmcp.policy import ApprovalRedeemer

AGENT = {"sub": "agent_agt_42", "is_agent": True}
PAYMENT = {"type": "payment", "actions": ["refund"]}
HINT = 'authorization_details_hint={"type":"payment","actions":["refund"]}'


def approval(details: Any = None) -> str:
    """A JIT token of the agent agt_42 with an approval for a refund."""
    return make_jit_token(permissions={"authorization_details": [details or PAYMENT]})


def headers(jit: str | None = None, claims: Dict[str, Any] | None = None) -> Dict[str, str]:
    result = {"Authorization": f"Bearer {make_token(claims or AGENT)}"}
    if jit is not None:
        result["X-LumoAuth-Jit-Token"] = jit
    return result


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


def refund_server(provider: LumoAuthProvider, runs: List[Any], *, amount_of: Any = None, **options: Any) -> FastMCP:
    mcp = FastMCP("redeem", auth=provider, **options)

    @mcp.tool(auth=require_jit("payment", actions=["refund"], amount_of=amount_of))
    def refund(invoice_id: str, amount: Any = None) -> str:
        runs.append(invoice_id)
        return f"refunded {invoice_id}"

    @mcp.tool
    def whoami() -> str:
        return "someone"

    return mcp


def refund(client: TestClient, jit: str | None, **arguments: Any) -> Dict[str, Any]:
    arguments.setdefault("invoice_id", "inv_7")
    return tool_result(call_tool(client, "refund", arguments, headers(jit)))


# ── When an approval is redeemed ─────────────────────────────────────


def test_the_approval_is_redeemed_with_its_token_and_the_digest_of_the_call(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    jit = approval()
    assert refund(client, jit) == {"ok": True, "text": "refunded inv_7"}
    assert runs == ["inv_7"]
    (redeem,) = lumo.redeems
    assert redeem["token"] == jit  # the token that carries the approval is the bearer
    # The body holds the digest of the call and nothing else: no grant id.
    assert redeem["body"] == {"call_sha256": call_digest("refund", {"invoice_id": "inv_7"})}
    assert redeem["headers"]["User-Agent"] == f"lumoauth-fastmcp/{__version__}"
    assert redeem["headers"]["traceparent"].startswith("00-")


def test_the_redeem_goes_to_the_organizations_api_and_needs_no_server_key(no_lumoauth_env):
    seen: List[Any] = []

    def transport(method, url, headers, body, timeout):
        seen.append((method, url, timeout))
        return 200, {}, {"redeemed": True}

    provider = make_provider(runtime_transport=transport)
    assert provider._runtime_client is None
    assert provider._redeemer.redeem("a-token", "0" * 64).redeemed
    assert seen == [("POST", f"{ISSUER}/jit/redeem", 5.0)]


def test_every_call_is_redeemed_and_a_changed_argument_changes_the_digest(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    jit = approval()
    assert refund(client, jit, invoice_id="inv_7")["ok"]
    assert refund(client, jit, invoice_id="inv_7")["ok"]
    assert refund(client, jit, invoice_id="inv_8")["ok"]
    digests = [item["body"]["call_sha256"] for item in lumo.redeems]
    assert len(digests) == 3 and digests[0] == digests[1] != digests[2]


def test_a_tool_without_an_approval_rule_is_never_redeemed(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    answer = tool_result(call_tool(client, "whoami", {}, headers(approval())))
    assert answer == {"ok": True, "text": "someone"}
    assert lumo.redeems == []


def test_a_tool_list_redeems_nothing(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    response = rpc(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers(approval()))
    assert sorted(tool["name"] for tool in response.json()["result"]["tools"]) == ["refund", "whoami"]
    assert lumo.redeems == []


def test_a_call_without_the_approval_is_refused_before_any_redeem(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    assert not refund(client, None)["ok"]
    assert lumo.redeems == [] and runs == []


def test_details_of_the_access_token_itself_are_no_approval(running):
    """They are a standing consent from the sign-in: the answer is that of a caller without an approval."""
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    token = make_token({**AGENT, "authorization_details": [PAYMENT]})
    answer = tool_result(call_tool(client, "refund", {"invoice_id": "inv_7"}, {"Authorization": f"Bearer {token}"}))
    without = refund(client, None)
    assert not answer["ok"] and answer == without  # the same refusal as without any approval
    assert lumo.redeems == [] and runs == []
    # The tool is not listed either, as for a caller without the approval.
    response = rpc(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {"Authorization": f"Bearer {token}"})
    assert [tool["name"] for tool in response.json()["result"]["tools"]] == ["whoami"]


def test_ensure_jit_does_not_accept_details_of_the_access_token(running):
    lumo, runs = FakeLumoAuth(), []
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("redeem", auth=provider)

    @mcp.tool
    def refund(invoice_id: str) -> str:
        ensure_jit("payment", actions=["refund"])
        runs.append(invoice_id)
        return "refunded"

    client = running(mcp)
    token = make_token({**AGENT, "authorization_details": [PAYMENT]})
    answer = tool_result(call_tool(client, "refund", {"invoice_id": "inv_7"}, {"Authorization": f"Bearer {token}"}))
    assert not answer["ok"] and "insufficient_authorization_details" in answer["text"] and HINT in answer["text"]
    assert lumo.redeems == [] and runs == []


def test_with_a_matching_header_token_the_jit_token_is_the_bearer_and_never_the_access_token(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    jit = approval()
    token = make_token({**AGENT, "authorization_details": [PAYMENT]})
    answer = tool_result(
        call_tool(client, "refund", {"invoice_id": "inv_7"}, {"Authorization": f"Bearer {token}", "X-LumoAuth-Jit-Token": jit})
    )
    assert answer["ok"] and runs == ["inv_7"]
    assert [item["token"] for item in lumo.redeems] == [jit]  # one redeem, with the JIT token
    assert token not in json.dumps(lumo.redeems)


def test_a_rule_with_two_entries_needs_both_in_the_header_token(running):
    lumo, runs = FakeLumoAuth(), []
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("redeem", auth=provider)
    both = [{"type": "payment", "actions": ["refund"]}, {"type": "ledger", "actions": ["write"]}]

    @mcp.tool
    def refund(invoice_id: str) -> str:
        ensure_jit(both)
        runs.append(invoice_id)
        return "refunded"

    client = running(mcp)
    # One entry in the access token and one in the header: the first is no approval.
    token = make_token({**AGENT, "authorization_details": [PAYMENT]})
    split = {"Authorization": f"Bearer {token}", "X-LumoAuth-Jit-Token": approval({"type": "ledger", "actions": ["write"]})}
    answer = tool_result(call_tool(client, "refund", {"invoice_id": "inv_7"}, split))
    assert not answer["ok"] and HINT in answer["text"]
    assert lumo.redeems == [] and runs == []
    # Both entries in the JIT token: one redeem.
    jit = make_jit_token(permissions={"authorization_details": both})
    assert tool_result(call_tool(client, "refund", {"invoice_id": "inv_7"}, headers(jit)))["ok"]
    assert [item["token"] for item in lumo.redeems] == [jit]


def test_a_claim_in_the_access_token_cannot_pose_as_the_header_token(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    token = make_token({**AGENT, "_jit_authorization_details": [PAYMENT], "jit": True, "authorization_details": [PAYMENT]})
    answer = tool_result(call_tool(client, "refund", {"invoice_id": "inv_7"}, {"Authorization": f"Bearer {token}"}))
    assert not answer["ok"] and lumo.redeems == [] and runs == []


def test_the_callers_access_token_never_goes_to_the_redeem_endpoint(running):
    """Whatever the tokens carry, the bearer of a redeem is the header JIT token."""
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    access_tokens = []
    for claims, jit in (
        (AGENT, approval()),
        ({**AGENT, "authorization_details": [PAYMENT]}, approval()),
        ({**AGENT, "authorization_details": [PAYMENT]}, None),
        ({**AGENT, "authorization_details": [PAYMENT]}, approval({"type": "ledger", "actions": ["write"]})),
        (AGENT, None),
    ):
        token = make_token(claims)
        access_tokens.append(token)
        request_headers = {"Authorization": f"Bearer {token}"}
        if jit is not None:
            request_headers["X-LumoAuth-Jit-Token"] = jit
        call_tool(client, "refund", {"invoice_id": "inv_7"}, request_headers)
    assert len(lumo.redeems) == 2
    sent = json.dumps(lumo.redeems)
    assert not any(token in sent for token in access_tokens)


# ── A token is redeemed once for a call ──────────────────────────────


def test_require_jit_and_ensure_jit_on_one_tool_redeem_once(running):
    lumo = FakeLumoAuth()
    lumo.single_use = True  # a second redeem of the same token would be refused
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("redeem", auth=provider)

    @mcp.tool(auth=require_jit("payment", actions=["refund"]))
    def refund(invoice_id: str) -> str:
        ensure_jit("payment", actions=["refund"])
        ensure_jit("payment", actions=["refund"])
        return f"refunded {invoice_id}"

    client = running(mcp)
    assert refund_call(client, approval()) == {"ok": True, "text": "refunded inv_7"}
    assert len(lumo.redeems) == 1


def refund_call(client: TestClient, jit: str | None, claims: Dict[str, Any] | None = None, **arguments: Any) -> Dict[str, Any]:
    arguments.setdefault("invoice_id", "inv_7")
    return tool_result(call_tool(client, "refund", arguments, headers(jit, claims)))


def test_ensure_jit_alone_redeems_before_the_tool_goes_on(running):
    lumo, runs = FakeLumoAuth(), []
    lumo.single_use = True
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("redeem", auth=provider)

    @mcp.tool
    def refund(invoice_id: str) -> str:
        ensure_jit("payment", actions=["refund"])
        runs.append(invoice_id)
        return f"refunded {invoice_id}"

    client = running(mcp)
    jit = approval()
    assert refund_call(client, jit)["ok"]
    again = refund_call(client, jit)
    assert not again["ok"] and "This approval was used already." in again["text"]
    assert runs == ["inv_7"] and len(lumo.redeems) == 2


def test_ensure_jit_async_redeems_in_an_async_tool(running):
    lumo, runs = FakeLumoAuth(), []
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("redeem", auth=provider)

    @mcp.tool
    async def refund(invoice_id: str, amount: str) -> str:
        await ensure_jit_async("payment", actions=["refund"], amount_of={"amount": amount, "currency": "eur"})
        runs.append(invoice_id)
        return f"refunded {invoice_id}"

    client = running(mcp)
    assert refund_call(client, approval(), amount="12.50")["ok"]
    assert lumo.redeems[0]["body"] == {
        "call_sha256": call_digest("refund", {"invoice_id": "inv_7", "amount": "12.50"}),
        "amount": "12.50",
        "currency": "EUR",
    }
    lumo.redeem_down = (409, {"redeemed": False, "error": "amount_mismatch"})
    assert not refund_call(client, approval(), amount="99.00")["ok"]
    assert runs == ["inv_7"]


def test_the_provider_adds_the_redeem_middleware_by_itself(running, no_lumoauth_env):
    provider = make_provider(runtime_transport=FakeLumoAuth())
    mcp = refund_server(provider, [])
    running(mcp)
    assert [type(item) for item in mcp.middleware if isinstance(item, (ApprovalRedeemer, LumoToolPolicy))] == [ApprovalRedeemer]
    assert isinstance(provider.approval_redeemer(), ApprovalRedeemer)
    # With a server key the tool policy does the work, and no second middleware is added.
    keyed = keyed_provider(FakeLumoAuth(), FakeClock())
    mcp = refund_server(keyed, [])
    running(mcp)
    assert [type(item) for item in mcp.middleware if isinstance(item, (ApprovalRedeemer, LumoToolPolicy))] == [LumoToolPolicy]


def test_a_redeemer_outside_a_tool_policy_does_not_redeem_twice(running):
    lumo, runs = FakeLumoAuth(), []
    lumo.single_use = True
    lumo.policy_enabled = True
    lumo.tiers = {"refund": "write"}
    lumo.grants.add(("agent", "agent_agt_42", "refund"))
    provider = keyed_provider(lumo, FakeClock())
    mcp = refund_server(provider, runs, middleware=[provider.approval_redeemer(), provider.tool_policy()])
    client = running(mcp)
    assert refund(client, approval())["ok"]
    assert len(lumo.redeems) == 1 and runs == ["inv_7"]


def test_ensure_jit_refuses_when_the_package_did_not_see_the_call(running, caplog, no_lumoauth_env):
    """Without the middleware the call and its arguments are unknown: no redeem, so no tool."""
    lumo, runs = FakeLumoAuth(), []
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("redeem", auth=provider)

    @mcp.tool
    def refund(invoice_id: str) -> str:
        ensure_jit("payment", actions=["refund"])
        runs.append(invoice_id)
        return "refunded"

    client = running(mcp)
    mcp.middleware[:] = [item for item in mcp.middleware if not isinstance(item, ApprovalRedeemer)]
    with caplog.at_level(logging.ERROR, logger="lumoauth.fastmcp"):
        answer = refund_call(client, approval())
    assert answer == {"ok": False, "text": MESSAGES["approval_not_confirmed"]}
    assert runs == [] and lumo.redeems == []
    assert "Put auth.approval_redeemer() or auth.tool_policy() first" in caplog.text


def test_require_jit_refuses_when_the_package_did_not_see_the_call(running, caplog, no_lumoauth_env):
    """The check passes on the approval, and nobody would redeem it: the tool must not run."""
    lumo, runs = FakeLumoAuth(), []
    mcp = refund_server(make_provider(runtime_transport=lumo), runs)
    client = running(mcp)
    mcp.middleware[:] = [item for item in mcp.middleware if not isinstance(item, ApprovalRedeemer)]
    jit = approval()
    with caplog.at_level(logging.ERROR, logger="lumoauth.fastmcp"):
        answer = refund(client, jit)
    assert not answer["ok"] and runs == [] and lumo.redeems == []
    assert "require_jit() cannot redeem the approval" in caplog.text
    # A tool list is no call: the tool is still listed for a caller with the approval.
    response = rpc(client, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers(jit))
    assert "refund" in [tool["name"] for tool in response.json()["result"]["tools"]]


def test_require_jit_in_fastmcps_own_middleware_is_redeemed_too(running, no_lumoauth_env):
    """A require_jit check outside the tool's own checks redeems when it passes for a call."""
    from fastmcp.server.middleware import AuthMiddleware

    lumo, runs = FakeLumoAuth(), []
    lumo.single_use = True
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("redeem", auth=provider, middleware=[AuthMiddleware(auth=require_jit("payment", actions=["refund"]))])

    @mcp.tool
    def refund(invoice_id: str) -> str:
        runs.append(invoice_id)
        return f"refunded {invoice_id}"

    client = running(mcp)
    assert isinstance(mcp.middleware[0], ApprovalRedeemer)  # the provider put its own first
    jit = approval()
    assert refund_call(client, jit) == {"ok": True, "text": "refunded inv_7"}
    assert len(lumo.redeems) == 1
    assert lumo.redeems[0]["body"] == {"call_sha256": call_digest("refund", {"invoice_id": "inv_7"})}
    again = refund_call(client, jit)
    assert not again["ok"] and runs == ["inv_7"]


def test_ensure_jit_outside_a_request_checks_the_approval_only():
    """A unit test of a tool body has no call to redeem."""
    from lumoauth_fastmcp.caller import claims_from_payload

    caller = claims_from_payload({"sub": "agent_agt_42", "is_agent": True, "authorization_details": [PAYMENT]})
    # Details of the access token itself are no approval, here as in a request.
    with pytest.raises(InsufficientAuthorizationDetailsError):
        ensure_jit("payment", actions=["refund"], caller=caller)
    # The provider keeps the approvals of an accepted header JIT token in this member.
    caller.claims["_jit_authorization_details"] = [PAYMENT]
    ensure_jit("payment", actions=["refund"], caller=caller)
    with pytest.raises(InsufficientAuthorizationDetailsError):
        ensure_jit("payment", actions=["wire"], caller=caller)


# ── What LumoAuth answers ────────────────────────────────────────────


@pytest.mark.parametrize(
    "status, error, text, hint",
    [
        (409, "call_mismatch", "The approval is for another call: the arguments differ from the approved ones. Ask for a new approval for this call.", True),
        (409, "grant_used", "This approval was used already. Ask for a new approval.", True),
        (410, "grant_not_active", "This approval is no longer active. Ask for a new approval.", True),
        (409, "amount_mismatch", MESSAGES["approval_amount_mismatch"], False),
        (400, "amount_required", MESSAGES["approval_amount_required"], False),
    ],
)
def test_a_refusal_of_lumoauth_reaches_the_client_as_a_sentence(running, status, error, text, hint):
    lumo, runs = FakeLumoAuth(), []
    lumo.redeem_down = (status, {"redeemed": False, "error": error, "error_description": "internal text"})
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    answer = refund(client, approval())
    assert not answer["ok"] and runs == []
    assert answer["text"] == (f"{text} ({HINT})" if hint else text)
    assert "internal text" not in answer["text"]
    assert len(lumo.redeems) == 1  # one attempt


def test_the_sentence_for_a_missing_amount_names_the_option():
    assert "amount_of=" in MESSAGES["approval_amount_required"]
    assert MESSAGES["approval_not_confirmed"] == "LumoAuth did not confirm the approval, so the tool was not run."


@pytest.mark.parametrize(
    "down",
    [
        "network",
        "text",
        (200, {"redeemed": False}),
        (200, {"redeemed": "true"}),
        (200, {"redeemed": 1}),
        (200, {}),
        (200, ["redeemed"]),
        (201, {"redeemed": True}),
        (202, {"redeemed": True}),
        (302, {"redeemed": True}),
        (401, {"redeemed": False, "error": "invalid_token"}),
        (403, {"redeemed": False, "error": "access_denied"}),
        (404, {"error": "not_found"}),
        (409, {"redeemed": False, "error": "something_new"}),
        (429, {"redeemed": False, "error": "rate_limit_exceeded"}),
        (500, {"error": "server_error"}),
        (503, {"redeemed": False, "error": "temporarily_unavailable"}),
        # The pair of status and error must be the one of the contract.
        (400, {"redeemed": False, "error": "grant_used"}),
        (409, {"redeemed": True, "error": "grant_used"}),
    ],
)
def test_anything_but_a_recorded_yes_refuses_the_call(running, down):
    lumo, runs = FakeLumoAuth(), []
    lumo.redeem_down = down
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    answer = refund(client, approval())
    if down == (409, {"redeemed": True, "error": "grant_used"}):
        assert "This approval was used already." in answer["text"]
    else:
        assert answer == {"ok": False, "text": "LumoAuth did not confirm the approval, so the tool was not run."}
    assert runs == []
    assert len(lumo.redeems) == 1  # one attempt, no retry and no grace period


def test_a_limit_at_redeem_reaches_the_client_with_lumoauths_sentence_and_the_wait(running):
    lumo, runs = FakeLumoAuth(), []
    lumo.redeem_down = (
        429,
        {
            "redeemed": False,
            "error": "limit_exceeded",
            "error_description": "The limit of 500.00 USD per day is reached.",
            "limit": {"limit_id": "lim_0123456789abcdef"},
            "retry_after": 3600,
        },
    )
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    assert refund(client, approval()) == {
        "ok": False,
        "text": "The limit of 500.00 USD per day is reached. Try again in 3600 seconds.",
    }
    assert runs == []
    lumo.redeem_down = (429, {"error": "limit_exceeded"}, {"Retry-After": "5"})
    assert refund(client, approval())["text"] == "A limit in LumoAuth does not allow this call now. Try again in 5 seconds."


def test_the_errors_carry_the_reason_as_data():
    limit = redeem_refusal(RedeemAnswer(False, "limit_exceeded", message="Reached.", retry_after=9, limit_id="lim_1"), [PAYMENT])
    assert isinstance(limit, ToolRefusedError)
    assert (limit.reason, limit.retry_after, limit.limit_id, str(limit)) == (
        "limit_exceeded", 9, "lim_1", "Reached. Try again in 9 seconds.",
    )
    used = redeem_refusal(RedeemAnswer(False, "approval_used"), [PAYMENT])
    assert isinstance(used, InsufficientAuthorizationDetailsError)
    assert used.reason == "approval_used" and used.hint == PAYMENT
    plain = redeem_refusal(RedeemAnswer(False, None), [PAYMENT])
    assert isinstance(plain, ToolRefusedError) and plain.reason == "approval_not_confirmed"


def test_a_single_use_approval_runs_the_tool_once(running):
    lumo, runs = FakeLumoAuth(), []
    lumo.single_use = True
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    jit = approval()
    assert refund(client, jit)["ok"]
    again = refund(client, jit)
    assert again == {"ok": False, "text": f"This approval was used already. Ask for a new approval. ({HINT})"}
    assert runs == ["inv_7"]


def test_neither_token_reaches_a_log_line(running, caplog):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    jit, access = approval(), make_token(AGENT)
    with caplog.at_level(logging.DEBUG):
        for down in ("network", (409, {"redeemed": False, "error": "grant_used"}), None):
            lumo.redeem_down = down
            tool_result(
                call_tool(client, "refund", {"invoice_id": "inv_7"}, {"Authorization": f"Bearer {access}", "X-LumoAuth-Jit-Token": jit})
            )
    assert len(lumo.redeems) == 3
    for secret in (jit, access, jit.split(".")[2], access.split(".")[2]):
        assert secret not in caplog.text


def test_the_default_sender_follows_no_redirect(monkeypatch):
    import requests

    seen: List[Any] = []

    class Answer:
        status_code = 302
        headers = {"Location": "https://elsewhere.example/jit/redeem"}

        def json(self) -> Any:
            return {"redeemed": True}

    def fake_request(self: Any, method: str, url: str, **options: Any) -> Answer:
        seen.append((method, url, options))
        return Answer()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    answer = Redeemer(lambda: ISSUER).redeem("a-token", "0" * 64)
    assert not answer.redeemed and answer.reason == "approval_not_confirmed"
    (method, url, options) = seen[0]
    assert (method, url) == ("POST", f"{ISSUER}/jit/redeem")
    assert options["allow_redirects"] is False and options["timeout"] == 5.0 and options["verify"] is True


# ── The amount of a call ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "value, text",
    [
        ("50.00", "50.00"),
        (" 7 ", "7"),
        (50, "50"),
        (0, "0"),
        (12.5, "12.5"),
        (0.1, "0.1"),
        (1e-7, "0.0000001"),
        (1e21, "1000000000000000000000"),
        (Decimal("19.990"), "19.990"),
        (Decimal("1E+3"), "1000"),
    ],
)
def test_an_amount_is_written_as_a_decimal_string_without_an_exponent(value, text):
    assert format_amount(value) == text


@pytest.mark.parametrize(
    "value",
    [None, True, "", "abc", "1e3", "-5", "+5", "5.", ".5", "1,000", "50 USD", -1, -0.5, float("nan"), float("inf"), Decimal("NaN"), Decimal("-1"), [50], {"amount": 50}],
)
def test_a_value_that_is_no_amount_is_refused(value):
    with pytest.raises(ValueError):
        format_amount(value)


def test_the_amount_source_gives_an_amount_and_a_currency():
    assert read_amount(lambda a: {"amount": a["total"], "currency": "usd"}, {"total": 50}) == ("50", "USD")
    assert read_amount(lambda a: None, {}) is None
    for bad in (
        lambda a: "50.00",
        lambda a: {"amount": "50.00"},
        lambda a: {"amount": "50.00", "currency": "dollars"},
        lambda a: {"amount": "fifty", "currency": "USD"},
        lambda a: a["missing"],
    ):
        with pytest.raises(ValueError):
            read_amount(bad, {})


def test_amount_of_on_require_jit_sends_the_amount_of_the_call(running):
    lumo, runs = FakeLumoAuth(), []
    source = lambda arguments: {"amount": arguments["amount"], "currency": "USD"}  # noqa: E731
    client = running(refund_server(make_provider(runtime_transport=lumo), runs, amount_of=source))
    assert refund(client, approval(), amount=50)["ok"]
    assert lumo.redeems[0]["body"] == {
        "call_sha256": call_digest("refund", {"invoice_id": "inv_7", "amount": 50}),
        "amount": "50",
        "currency": "USD",
    }
    assert refund(client, approval(), amount="19.90")["ok"]
    assert lumo.redeems[1]["body"]["amount"] == "19.90"


def test_without_amount_of_no_amount_is_sent(running):
    lumo, runs = FakeLumoAuth(), []
    client = running(refund_server(make_provider(runtime_transport=lumo), runs))
    assert refund(client, approval(), amount=50)["ok"]
    assert set(lumo.redeems[0]["body"]) == {"call_sha256"}


@pytest.mark.parametrize("amount", ["fifty", -5, None, {"value": 5}])
def test_an_amount_that_cannot_be_written_exactly_refuses_without_a_redeem(running, amount, caplog):
    lumo, runs = FakeLumoAuth(), []
    source = lambda arguments: {"amount": arguments.get("amount"), "currency": "USD"}  # noqa: E731
    client = running(refund_server(make_provider(runtime_transport=lumo), runs, amount_of=source))
    with caplog.at_level(logging.WARNING, logger="lumoauth.fastmcp"):
        answer = refund(client, approval(), amount=amount)
    assert not answer["ok"] and "amount_of=" in answer["text"]
    assert lumo.redeems == [] and runs == []
    assert "amount_of= gave no usable amount" in caplog.text


def test_require_jit_takes_a_function_for_amount_of():
    with pytest.raises(ValueError):
        require_jit("payment", amount_of={"amount": "5", "currency": "USD"})  # type: ignore[arg-type]


# ── With a server key: the policy, then the redeem ───────────────────


def keyed(lumo: FakeLumoAuth, runs: List[Any], **policy: Any):
    lumo.policy_enabled = True
    lumo.tiers = {"wire": "write", "refund": "write"}
    lumo.effects = {"wire": "ask"}
    lumo.approvals = {"wire": {"type": "mcp_tool", "actions": ["wire"], "locations": [RESOURCE]}}
    provider = keyed_provider(lumo, FakeClock())
    mcp = FastMCP("redeem", auth=provider, middleware=[provider.tool_policy(**policy)])

    @mcp.tool
    def wire(amount: int) -> str:
        runs.append(("wire", amount))
        return f"wired {amount}"

    @mcp.tool
    def refund(invoice_id: str) -> str:
        runs.append(("refund", invoice_id))
        return f"refunded {invoice_id}"

    return provider, mcp


WIRE = {"type": "mcp_tool", "actions": ["wire"], "locations": [RESOURCE]}


def test_a_tool_that_lumoauth_marks_ask_is_redeemed_after_the_decision(running):
    lumo, runs = FakeLumoAuth(), []
    provider, mcp = keyed(lumo, runs)
    client = running(mcp)
    order: List[str] = []
    inner = provider._redeemer._transport

    def recording(method, url, headers, body, timeout):
        order.append(url.rsplit("/", 1)[-1])
        return inner(method, url, headers, body, timeout)

    provider._redeemer._transport = recording
    provider._runtime_client._transport = recording
    jit = approval(WIRE)
    answer = tool_result(call_tool(client, "wire", {"amount": 5}, headers(jit)))
    assert answer == {"ok": True, "text": "wired 5"} and runs == [("wire", 5)]
    assert order[-2:] == ["authorize", "redeem"]
    assert lumo.redeems[0]["token"] == jit
    assert lumo.redeems[0]["body"] == {"call_sha256": call_digest("wire", {"amount": 5})}


def test_an_ask_tool_is_not_satisfied_by_details_of_the_access_token(running):
    """No header JIT token: the refusal of a caller without an approval, and LumoAuth is told of no approval."""
    lumo, runs = FakeLumoAuth(), []
    provider, mcp = keyed(lumo, runs, jit={"refund": PAYMENT})
    lumo.grants.add(("agent", "agent_agt_42", "refund"))
    client = running(mcp)
    token = make_token({**AGENT, "authorization_details": [WIRE, PAYMENT]})
    plain = {"Authorization": f"Bearer {token}"}

    answer = tool_result(call_tool(client, "wire", {"amount": 5}, plain))
    assert not answer["ok"] and "insufficient_authorization_details" in answer["text"]
    assert '"type":"mcp_tool"' in answer["text"]
    assert lumo.authorize_calls() == []  # nothing was asked, so no "approval": "verified"
    assert {"type": "request_refused", "reason": "approval_required", "tool": "wire", "count": 1} in lumo.events

    # The jit= rule of the policy: the grant allows, the local rule refuses.
    answer = tool_result(call_tool(client, "refund", {"invoice_id": "inv_7"}, plain))
    assert not answer["ok"] and HINT in answer["text"]
    assert all("approval" not in body for body in lumo.authorize_calls())
    assert lumo.redeems == [] and runs == []

    # With the matching header JIT token: the approval is named, and the JIT token is redeemed.
    jit = approval(WIRE)
    answer = tool_result(call_tool(client, "wire", {"amount": 5}, {**plain, "X-LumoAuth-Jit-Token": jit}))
    assert answer == {"ok": True, "text": "wired 5"}
    assert lumo.authorize_calls()[-1]["approval"] == "verified"
    assert [item["token"] for item in lumo.redeems] == [jit]


def test_amount_of_on_the_tool_policy_covers_ask_tools_and_jit_rules(running):
    lumo, runs = FakeLumoAuth(), []
    lumo.grants.add(("agent", "agent_agt_42", "refund"))
    provider, mcp = keyed(
        lumo,
        runs,
        jit={"refund": PAYMENT},
        amount_of={
            "wire": lambda arguments: {"amount": arguments["amount"], "currency": "USD"},
            "refund": lambda arguments: None,
        },
    )
    client = running(mcp)
    assert tool_result(call_tool(client, "wire", {"amount": 5}, headers(approval(WIRE))))["ok"]
    assert lumo.redeems[0]["body"]["amount"] == "5" and lumo.redeems[0]["body"]["currency"] == "USD"
    assert refund(client, approval())["ok"]
    assert set(lumo.redeems[1]["body"]) == {"call_sha256"}  # a source that gives None: no amount


def test_amount_of_on_the_tool_policy_must_be_functions(no_lumoauth_env):
    from lumoauth.errors import LumoAuthConfigError

    provider = keyed_provider(FakeLumoAuth(), FakeClock())
    with pytest.raises(LumoAuthConfigError):
        provider.tool_policy(amount_of={"wire": "50.00"})


def test_a_refused_redeem_is_counted_and_reported_as_not_run(running):
    lumo, runs = FakeLumoAuth(), []
    lumo.single_use = True
    provider, mcp = keyed(lumo, runs)
    client = running(mcp)
    jit = approval(WIRE)
    assert tool_result(call_tool(client, "wire", {"amount": 5}, headers(jit)))["ok"]
    again = tool_result(call_tool(client, "wire", {"amount": 5}, headers(jit)))
    assert not again["ok"] and "This approval was used already." in again["text"]
    assert runs == [("wire", 5)]
    provider._events.flush()
    assert {"type": "request_refused", "reason": "approval_not_redeemed", "tool": "wire", "count": 1} in lumo.events
    outcomes = [(item["outcome"], item.get("error_code")) for item in lumo.outcomes()]
    assert outcomes == [("succeeded", None), ("not_run", "approval_used")]
    assert "duration_ms" not in lumo.outcomes()[1]


def test_a_limit_at_redeem_is_counted_as_a_limit(running):
    lumo, runs = FakeLumoAuth(), []
    provider, mcp = keyed(lumo, runs)
    client = running(mcp)
    lumo.redeem_down = (429, {"redeemed": False, "error": "limit_exceeded", "error_description": "Reached.", "retry_after": None})
    answer = tool_result(call_tool(client, "wire", {"amount": 5}, headers(approval(WIRE))))
    assert answer == {"ok": False, "text": "Reached."} and runs == []
    provider._events.flush()
    assert {"type": "request_refused", "reason": "limit_exceeded", "tool": "wire", "count": 1} in lumo.events
    assert [(item["outcome"], item["error_code"]) for item in lumo.outcomes()] == [("not_run", "limit_exceeded")]


def test_a_call_that_the_policy_refuses_is_not_redeemed(running):
    lumo, runs = FakeLumoAuth(), []
    provider, mcp = keyed(lumo, runs, jit={"refund": PAYMENT})
    client = running(mcp)
    assert not refund(client, approval())["ok"]  # the agent has no grant for 'refund'
    assert lumo.redeems == [] and runs == []


def test_a_person_who_calls_an_ask_tool_directly_needs_no_approval_and_no_redeem(running):
    lumo, runs = FakeLumoAuth(), []
    lumo.grants.add(("user", "user-123", "wire"))
    provider, mcp = keyed(lumo, runs)
    client = running(mcp)
    answer = tool_result(call_tool(client, "wire", {"amount": 5}, {"Authorization": f"Bearer {make_token()}"}))
    assert answer["ok"] and lumo.redeems == []


def test_the_events_hold_no_argument_and_no_digest(running):
    lumo, runs = FakeLumoAuth(), []
    provider, mcp = keyed(lumo, runs)
    client = running(mcp)
    jit = approval(WIRE)
    tool_result(call_tool(client, "wire", {"amount": 424242}, headers(jit)))
    provider._events.flush()
    sent = json.dumps(lumo.events)
    assert "424242" not in sent and call_digest("wire", {"amount": 424242}) not in sent and jit not in sent
