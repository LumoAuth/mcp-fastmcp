"""Tests for JIT/RAR step-up guards, Token Vault helper, and W3C traceparent propagation."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

import pytest
from fastmcp import FastMCP
from fastmcp.server.middleware import AuthMiddleware
from starlette.testclient import TestClient

from conftest import (
    ISSUER,
    FakeLumoAuth,
    ORIGIN,
    RESOURCE,
    SERVER_ID,
    call_tool,
    make_jit_token,
    make_provider,
    make_token,
    rpc,
)
from lumoauth_fastmcp import (
    InsufficientAuthorizationDetailsError,
    LumoToolPolicy,
    LumoVaultClient,
    authorization_detail_covered,
    build_authorization_detail,
    current_caller,
    current_trace_id,
    current_traceparent,
    ensure_jit,
    missing_authorization_details,
    parse_traceparent,
    require_jit,
    resolve_vault_user_id,
)
from lumoauth_fastmcp.call_digest import call_digest
from lumoauth_fastmcp.caller import claims_from_payload


# ── W3C traceparent ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "raw, expected_trace_id",
    [
        (
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "4bf92f3577b34da6a3ce929d0e0e4736",
        ),
        (
            "  00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-00  ",
            "4bf92f3577b34da6a3ce929d0e0e4736",
        ),
        ("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", None),
        ("00-00000000000000000000000000000000-00f067aa0ba902b7-01", None),
        ("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", None),
        ("not-a-traceparent", None),
        (None, None),
    ],
)
def test_parse_traceparent(raw, expected_trace_id):
    parsed = parse_traceparent(raw)
    if expected_trace_id is None:
        assert parsed is None
    else:
        assert parsed is not None
        assert parsed[1] == expected_trace_id


def test_traceparent_is_exposed_to_tools_and_forwarded_to_policy():
    provider = make_provider()
    seen_traces: List[Optional[str]] = []

    class TraceAwareMcp:
        def authorize_tool(
            self,
            server_id: str,
            subject_type: str,
            subject_id: str,
            tool: str,
            *,
            traceparent: Optional[str] = None,
        ):
            seen_traces.append(traceparent)
            return SimpleNamespace(allowed=True)

    policy = LumoToolPolicy(provider=provider, client=SimpleNamespace(mcp=TraceAwareMcp()))
    mcp = FastMCP("trace-test", auth=provider, middleware=[policy])

    @mcp.tool
    def trace_echo() -> dict:
        caller = current_caller()
        assert caller is not None
        return {
            "caller_tp": caller.traceparent,
            "caller_tid": caller.trace_id,
            "ctx_tp": current_traceparent(),
            "ctx_tid": current_trace_id(),
        }

    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    tid = "4bf92f3577b34da6a3ce929d0e0e4736"
    app = mcp.http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=ORIGIN) as client:
        resp = call_tool(
            client,
            "trace_echo",
            {},
            {"Authorization": f"Bearer {make_token()}", "traceparent": tp},
        )
        assert resp.status_code == 200
        payload = json.loads(resp.json()["result"]["content"][0]["text"])
        assert payload == {
            "caller_tp": tp,
            "caller_tid": tid,
            "ctx_tp": tp,
            "ctx_tid": tid,
        }
        # The call to LumoAuth is a child span of the client's trace: the same
        # trace id, a span id of this server, the same flags.
        assert len(seen_traces) == 1
        version, trace_id, span_id, flags = seen_traces[0].split("-")
        assert (version, trace_id, flags) == ("00", tid, "01")
        assert span_id != "00f067aa0ba902b7" and len(span_id) == 16


# ── JIT / RAR (Insufficient-Authorization-Details) ──────────────────


def test_authorization_detail_matching():
    granted = [
        {
            "type": "payment_initiation",
            "actions": ["refund", "read"],
            "locations": ["https://api.stripe.com"],
            "identifier": "inv_123",
        }
    ]
    req_ok = build_authorization_detail(
        "payment_initiation",
        actions=["refund"],
        locations=["https://api.stripe.com"],
        identifier="inv_123",
    )
    req_wrong_action = build_authorization_detail("payment_initiation", actions=["wire_transfer"])
    req_wrong_id = build_authorization_detail(
        "payment_initiation", actions=["refund"], identifier="inv_999"
    )
    assert authorization_detail_covered(req_ok, granted) is True
    assert authorization_detail_covered(req_wrong_action, granted) is False
    assert authorization_detail_covered(req_wrong_id, granted) is False
    assert missing_authorization_details([req_ok, req_wrong_action], granted) == [req_wrong_action]


def test_jit_claims_extraction_from_permissions_and_top_level():
    c1 = claims_from_payload(
        {
            "sub": "agent_agt_1",
            "iss": ISSUER,
            "aud": RESOURCE,
            "exp": 9999999999,
            "jit": True,
            "permissions": {
                "jit_request_id": "jit_req_1",
                "authorization_details": [{"type": "db_admin", "actions": ["drop"]}],
            },
        }
    )
    assert c1.is_jit is True
    assert c1.authorization_details == ({"type": "db_admin", "actions": ["drop"]},)


def test_require_jit_and_ensure_jit_with_jit_token_header():
    lumo = FakeLumoAuth()
    provider = make_provider(runtime_transport=lumo)
    mcp = FastMCP("jit-test", auth=provider)

    @mcp.tool(auth=require_jit("payment_initiation", actions=["refund"]))
    def refund(invoice_id: str) -> str:
        ensure_jit("payment_initiation", actions=["refund"], identifier=invoice_id)
        return f"refunded {invoice_id}"

    app = mcp.http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=ORIGIN) as client:
        # An agent (agt_42) acting for user-123.
        base_token = make_token({"sub": "user-123", "act": {"sub": "agent_agt_42"}})

        # 1. Without JIT grant, tool is hidden in tools/list and denied on tools/call
        list_resp = rpc(
            client,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"Authorization": f"Bearer {base_token}"},
        )
        assert [t["name"] for t in list_resp.json()["result"]["tools"]] == []

        # 2. With the JIT token that LumoAuth issued for this caller and inv_42,
        #    the tool is visible and succeeds for inv_42
        jit_token = make_jit_token(
            {"sub": "user-123"},
            permissions={
                "act": {"sub": "agent_agt_42"},
                "authorization_details": [
                    {
                        "type": "payment_initiation",
                        "actions": ["refund"],
                        "identifier": "inv_42",
                    }
                ],
            },
        )
        headers = {
            "Authorization": f"Bearer {base_token}",
            "X-LumoAuth-Jit-Token": jit_token,
        }
        list_resp2 = rpc(
            client,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            headers,
        )
        assert [t["name"] for t in list_resp2.json()["result"]["tools"]] == ["refund"]

        assert lumo.redeems == []  # a tool list redeems nothing
        ok_resp = call_tool(client, "refund", {"invoice_id": "inv_42"}, headers)
        assert ok_resp.json()["result"]["content"][0]["text"] == "refunded inv_42"
        # The approval was redeemed once for the call, with the token that carries
        # it, although require_jit and ensure_jit both asked for it.
        assert len(lumo.redeems) == 1
        assert lumo.redeems[0]["token"] == jit_token
        assert lumo.redeems[0]["body"] == {"call_sha256": call_digest("refund", {"invoice_id": "inv_42"})}

        # 3. Calling refund for a different invoice_id fails ensure_jit with authorization_details_hint
        bad_id_resp = call_tool(client, "refund", {"invoice_id": "inv_99"}, headers)
        assert bad_id_resp.json()["result"]["isError"] is True
        err_text = bad_id_resp.json()["result"]["content"][0]["text"]
        assert "insufficient_authorization_details" in err_text
        assert "inv_99" in err_text

        # 4. The same approval sent by another caller is ignored
        list_resp3 = rpc(
            client,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"Authorization": f"Bearer {make_token({'sub': 'user-123'})}", "X-LumoAuth-Jit-Token": jit_token},
        )
        assert [t["name"] for t in list_resp3.json()["result"]["tools"]] == []

        # 5. A token that LumoAuth never issues as an approval (an at+jwt
        #    access token with authorization_details) is ignored
        access_as_jit = make_token(
            {
                "sub": "user-123",
                "aud": "acme",
                "jit": True,
                "permissions": {
                    "agent_id": "agt_42",
                    "authorization_details": [{"type": "payment_initiation", "actions": ["refund"]}],
                },
            }
        )
        list_resp4 = rpc(
            client,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
            {"Authorization": f"Bearer {base_token}", "X-LumoAuth-Jit-Token": access_as_jit},
        )
        assert [t["name"] for t in list_resp4.json()["result"]["tools"]] == []


def test_policy_jit_surfaces_insufficient_authorization_details():
    lumo = FakeLumoAuth()
    provider = make_provider(runtime_transport=lumo)
    fake = SimpleNamespace(authorize_tool=lambda *a, **kw: SimpleNamespace(allowed=True))
    policy = LumoToolPolicy(
        provider=provider,
        client=SimpleNamespace(mcp=fake),
        jit={"refund": {"type": "payment_initiation", "actions": ["refund"]}},
    )
    mcp = FastMCP("policy-jit", auth=provider, middleware=[policy])

    @mcp.tool
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

    app = mcp.http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=ORIGIN) as client:
        # Denied without JIT
        denied = call_tool(
            client,
            "refund",
            {"invoice_id": "inv_1"},
            {"Authorization": f"Bearer {make_token()}"},
        )
        body = denied.json()
        raw = json.dumps(body)
        assert "insufficient_authorization_details" in raw
        assert "payment_initiation" in raw

        # authorization_details of the access token itself are a standing
        # consent from the sign-in, not an approval: the same refusal.
        details = [{"type": "payment_initiation", "actions": ["refund"]}]
        agent = {"sub": "agent_agt_42", "is_agent": True}
        standing = make_token({**agent, "authorization_details": details})
        refused = call_tool(client, "refund", {"invoice_id": "inv_1"}, {"Authorization": f"Bearer {standing}"})
        assert refused.json()["result"]["isError"] is True
        assert "insufficient_authorization_details" in json.dumps(refused.json())
        assert lumo.redeems == []

        # Allowed with the approval in the X-LumoAuth-Jit-Token header
        jit_tok = make_jit_token(permissions={"authorization_details": details})
        allowed = call_tool(
            client,
            "refund",
            {"invoice_id": "inv_1"},
            {"Authorization": f"Bearer {make_token(agent)}", "X-LumoAuth-Jit-Token": jit_tok},
        )
        assert allowed.json()["result"]["content"][0]["text"] == "refunded inv_1"
        # The JIT token is the bearer of the redeem.
        assert [item["token"] for item in lumo.redeems] == [jit_tok]


# ── Token Vault Helper ───────────────────────────────────────────────


def test_vault_user_id_resolution():
    human = claims_from_payload({"sub": "user-123", "is_agent": False})
    delegated = claims_from_payload(
        {"sub": "user-123", "is_agent": False, "act": {"sub": "agent_agt_1"}}
    )
    autonomous = claims_from_payload({"sub": "agent_agt_1", "is_agent": True})

    assert resolve_vault_user_id(human) == "user-123"
    assert resolve_vault_user_id(delegated) == "user-123"
    assert resolve_vault_user_id(autonomous) is None
    assert resolve_vault_user_id(autonomous, explicit_user_id="user-override") == "user-override"


def test_provider_vault_token_inside_tool_and_caching():
    calls: List[Tuple[str, str, Dict[str, str], Optional[Dict[str, Any]]]] = []

    def fake_vault_request(
        method: str, url: str, headers: Dict[str, str], payload: Optional[Dict[str, Any]]
    ):
        calls.append((method, url, headers, payload))
        return 200, {
            "access_token": f"gho_token_{len(calls)}",
            "token_type": "Bearer",
            "expires_at": "2099-01-01T00:00:00Z",
            "scopes": ["repo", "read:user"],
        }

    provider = make_provider(agent_token="agk_test_token")
    vault = provider.vault(request_fn=fake_vault_request)
    provider._vault_client = vault

    mcp = FastMCP("vault-test", auth=provider)

    @mcp.tool
    def github_Action() -> dict:
        tok1 = provider.vault_token("conn_github")
        tok2 = provider.vault_token("conn_github")  # should hit cache
        return {
            "token": tok1.access_token,
            "same": tok1.access_token == tok2.access_token,
            "user_id": tok1.user_id,
            "scopes": list(tok1.scopes),
            "headers": tok1.headers(),
        }

    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    app = mcp.http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=ORIGIN) as client:
        # 1. Delegated user call automatically passes user_id = "user-123" and traceparent
        delegated_token = make_token(
            {"sub": "user-123", "act": {"sub": "agent_agt_42", "sub_profile": "ai_agent"}}
        )
        resp = call_tool(
            client,
            "github_Action",
            {},
            {"Authorization": f"Bearer {delegated_token}", "traceparent": tp},
        )
        assert resp.status_code == 200
        result = json.loads(resp.json()["result"]["content"][0]["text"])
        assert result == {
            "token": "gho_token_1",
            "same": True,
            "user_id": "user-123",
            "scopes": ["repo", "read:user"],
            "headers": {"Authorization": "Bearer gho_token_1"},
        }
        assert len(calls) == 1
        assert calls[0][0] == "POST"
        assert calls[0][1] == f"{ISSUER}/agents/me/connections/conn_github/token"
        assert calls[0][2]["Authorization"] == "Bearer agk_test_token"
        # A child span of the client's trace.
        sent = calls[0][2]["traceparent"]
        assert sent != tp and sent[:36] == tp[:36] and sent[-3:] == "-01"
        assert calls[0][3] == {"user_id": "user-123"}

        # 2. Autonomous agent call sends empty payload (no user_id) and does not collide with user cache
        agent_token = make_token({"sub": "agent_agt_42", "is_agent": True})
        resp2 = call_tool(
            client,
            "github_Action",
            {},
            {"Authorization": f"Bearer {agent_token}"},
        )
        result2 = json.loads(resp2.json()["result"]["content"][0]["text"])
        assert result2["token"] == "gho_token_2"
        assert result2["user_id"] is None
        assert len(calls) == 2
        assert calls[1][3] == {}


# ── Token Vault credentials: agents only ─────────────────────────────


def _vault_ok(calls: List[Dict[str, str]]):
    def request(method: str, url: str, headers: Dict[str, str], payload: Optional[Dict[str, Any]]):
        calls.append(headers)
        return 200, {"access_token": "gho_1", "token_type": "Bearer", "expires_at": None, "scopes": []}

    return request


def test_vault_refuses_the_mcp_servers_own_client_with_a_clear_error(no_lumoauth_env):
    provider = make_provider(client_id="srv", client_secret="shh")
    with pytest.raises(Exception) as info:
        provider.vault()
    message = str(info.value)
    assert "agents only" in message
    assert "LUMOAUTH_AGENT_CLIENT_ID and LUMOAUTH_AGENT_CLIENT_SECRET" in message
    assert "per-tool policy only" in message


def test_vault_uses_the_agents_client_credentials_without_scope(no_lumoauth_env, monkeypatch):
    asked: List[Dict[str, Any]] = []

    def client_credentials(self, client_id, client_secret=None, scopes=None, dpop=None, **kwargs):
        asked.append({"client_id": client_id, "client_secret": client_secret, "scopes": scopes})
        return {"access_token": f"agent-token-{len(asked)}", "token_type": "Bearer", "expires_in": 3600}

    from lumoauth.resources.auth import AuthResource

    monkeypatch.setattr(AuthResource, "client_credentials", client_credentials)
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_ID", "agt_vault")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "agent-secret")
    # The MCP client is set too: it must not be used for the vault.
    provider = make_provider(client_id="srv", client_secret="shh")
    calls: List[Dict[str, str]] = []
    vault = provider.vault(request_fn=_vault_ok(calls), cache_ttl=0)
    vault.get_token("conn_github", user_id="user-1")
    vault.get_token("conn_github", user_id="user-1")
    assert asked == [{"client_id": "agt_vault", "client_secret": "agent-secret", "scopes": []}]
    assert [h["Authorization"] for h in calls] == ["Bearer agent-token-1", "Bearer agent-token-1"]


def test_vault_token_provider_is_asked_every_time(no_lumoauth_env):
    tokens = iter(["agk_a", "agk_b"])
    provider = make_provider()
    calls: List[Dict[str, str]] = []
    vault = provider.vault(token_provider=lambda: next(tokens), request_fn=_vault_ok(calls), cache_ttl=0)
    vault.get_token("conn_github")
    vault.get_token("conn_github")
    assert [h["Authorization"] for h in calls] == ["Bearer agk_a", "Bearer agk_b"]
