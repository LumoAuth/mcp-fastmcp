"""The registration is read again while the server runs, with and without a server key."""

from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from fastmcp import FastMCP
from lumoauth.dpop import DpopKey, DpopProofSigner
from starlette.testclient import TestClient

from conftest import (
    INITIALIZE,
    ISSUER,
    ORIGIN,
    RESOURCE,
    SERVER_ID,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    fake_fetch,
    keyed_provider,
    make_provider,
    make_token,
    new_server_key,
    registration_document,
    rpc,
    tool_names,
    tool_result,
)
from lumoauth_fastmcp import LumoAuthProvider
from lumoauth_fastmcp._registration import RegistrationNotFound

REGISTRATION_URL = f"{ISSUER}/.well-known/oauth-protected-resource/mcp/{SERVER_ID}"
METADATA_PATH = "/.well-known/oauth-protected-resource/mcp"
SWITCHED_OFF = {
    "error": "server_disabled",
    "error_description": "This MCP server is switched off in LumoAuth.",
}
KEY_REQUIRED = (
    "This MCP server's registration needs its server key, so tool calls are refused. Set "
    "LUMOAUTH_MCP_SERVER_KEY to the key from the MCP server's page in the LumoAuth portal "
    "('Server key'), or switch off 'Per-tool grants' there."
)
NOT_CONFIGURED = {
    "error": "server_not_configured",
    "error_description": "This MCP server is not fully configured",
}


def bearer(token: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class PublicLumoAuth:
    """The public documents of LumoAuth, with a registration that a test can change."""

    def __init__(self) -> None:
        self.document: Dict[str, Any] = registration_document()
        self.failure: Any = None
        self.reads = 0

    def __call__(self, url: str) -> Any:
        if url != REGISTRATION_URL:
            return fake_fetch(url)
        self.reads += 1
        if self.failure is not None:
            raise self.failure
        return self.document


def public_provider(lumo: PublicLumoAuth, clock: FakeClock, **options: Any) -> LumoAuthProvider:
    """No server key and no ``registration=``: the provider reads the public document."""
    return LumoAuthProvider(issuer=ISSUER, server_id=SERVER_ID, fetch=lumo, _clock=clock, **options)


def server(provider: LumoAuthProvider) -> FastMCP:
    mcp = FastMCP("reread", auth=provider)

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

    def start(provider: Any) -> TestClient:
        mcp = provider if isinstance(provider, FastMCP) else server(provider)
        app = mcp.http_app(path="/mcp", json_response=True, stateless_http=True)
        client = TestClient(app, base_url=ORIGIN)
        client.__enter__()
        clients.append(client)
        return client

    yield start
    for client in clients:
        client.__exit__(None, None, None)


class AllowAll:
    """The SDK's ``mcp`` resource, answering yes to every question."""

    def authorize_tool(self, server_id: str, subject_type: str, subject_id: str, tool: str) -> Any:
        return SimpleNamespace(allowed=True)


def running_app(mcp: FastMCP, running: Any) -> TestClient:
    """Start *mcp* as it is (the ``running`` fixture builds its own server)."""
    return running(mcp)


def dpop_headers(method: str = "POST") -> Dict[str, str]:
    signer = DpopProofSigner(DpopKey.generate())
    token = make_token({"cnf": {"jkt": signer.thumbprint}})
    return signer.headers(method, RESOURCE, token)


# ── With a server key: runtime/config ────────────────────────────────


def test_require_dpop_switched_on_is_enforced_after_the_refresh_interval(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 200
    assert "dpop_bound_access_tokens_required" not in client.get(METADATA_PATH).json()

    lumo.require_dpop = True  # an administrator switches Require DPoP on
    clock.advance(59)
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 200
    clock.advance(2)  # 61 s later, no restart
    refused = rpc(client, INITIALIZE, bearer(token))
    assert refused.status_code == 401
    challenge = refused.headers["www-authenticate"]
    assert challenge.startswith("DPoP ") and "DPoP-bound" in challenge
    assert client.get(METADATA_PATH).json()["dpop_bound_access_tokens_required"] is True
    # A client that sends proofs is served.
    assert rpc(client, INITIALIZE, dpop_headers()).status_code == 200

    lumo.require_dpop = False
    clock.advance(61)
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 200


def test_the_advertised_scopes_follow_the_registration(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    assert client.get(METADATA_PATH).json()["scopes_supported"] == ["mcp:read"]
    lumo.scopes = ["mcp:read", "invoices:refund"]
    clock.advance(61)
    assert client.get(METADATA_PATH).json()["scopes_supported"] == ["mcp:read", "invoices:refund"]
    challenge = rpc(client, INITIALIZE, {}).headers["www-authenticate"]
    assert 'scope="mcp:read invoices:refund"' in challenge
    assert client.get(METADATA_PATH).headers["cache-control"] == "public, max-age=300"


@pytest.mark.parametrize("status", ["suspended", "inactive"])
def test_a_server_that_is_not_active_refuses_every_request(running, status, caplog, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, bearer(token)))["ok"]

    lumo.status = status
    clock.advance(61)
    with caplog.at_level(logging.WARNING):
        refused = call_tool(client, "refund", {"invoice_id": "1"}, bearer(token))
        assert refused.status_code == 503 and refused.json() == SWITCHED_OFF
        assert "www-authenticate" not in refused.headers
        for request in (
            rpc(client, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, bearer(token)),
            call_tool(client, "lookup", {"invoice_id": "1"}, bearer(token)),
            rpc(client, INITIALIZE, {}),  # also without a token: no sign-in is offered
            client.get("/mcp", headers=bearer(token)),
        ):
            assert request.status_code == 503 and request.json() == SWITCHED_OFF
    assert len([r for r in caplog.records if f"is {status} in LumoAuth" in r.getMessage()]) == 1

    lumo.status = "active"
    clock.advance(61)
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, bearer(token)))["ok"]


def test_a_server_that_is_not_active_at_start_up_refuses_from_the_first_request(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    lumo.status = "suspended"
    client = running(keyed_provider(lumo, clock))
    assert rpc(client, INITIALIZE, bearer(make_token())).status_code == 503


def test_the_registration_can_shorten_the_refresh_interval(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    lumo.checks = {"strict_ttl": 5, "relaxed_ttl": 60, "refresh_interval": 10}
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    lumo.require_dpop = True
    clock.advance(11)
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 401


def test_an_explicit_option_still_wins_over_the_registration(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock, require_dpop=False, scopes_supported=["mcp:read"]))
    lumo.require_dpop = True
    lumo.scopes = ["other:scope"]
    clock.advance(61)
    assert rpc(client, INITIALIZE, bearer(make_token())).status_code == 200
    assert client.get(METADATA_PATH).json()["scopes_supported"] == ["mcp:read"]


def test_the_last_answer_stays_in_force_while_lumoauth_cannot_be_reached(running, caplog, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    lumo.require_dpop = True
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    lumo.down = "network"
    with caplog.at_level(logging.WARNING):
        for _ in range(6):
            clock.advance(61)
            # Require DPoP is not dropped because the registration cannot be read.
            assert rpc(client, INITIALIZE, bearer(token)).status_code == 401
    assert len([r for r in caplog.records if "cannot be read again" in r.getMessage()]) == 1
    reads = len(lumo.paths("/runtime/config"))
    rpc(client, INITIALIZE, bearer(token))  # no read before the pause is over
    assert len(lumo.paths("/runtime/config")) == reads


def test_a_key_that_lumoauth_stops_accepting_refuses_every_authenticated_request(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert tool_names(client, token) == ["lookup", "refund"]

    lumo.public_key = new_server_key()[1]  # the key was rotated out in LumoAuth
    clock.advance(61)
    for request in (
        rpc(client, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, bearer(token)),
        call_tool(client, "lookup", {"invoice_id": "1"}, bearer(token)),
        call_tool(client, "refund", {"invoice_id": "1"}, bearer(token)),
    ):
        assert request.status_code == 503 and request.json() == NOT_CONFIGURED
    # The sign-in metadata stays public, and a request without a token gets the usual challenge.
    assert client.get(METADATA_PATH).status_code == 200
    assert rpc(client, INITIALIZE, {}).status_code == 401


def test_an_mcp_server_that_lumoauth_no_longer_knows_refuses_requests(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    client = running(keyed_provider(lumo, clock))
    token = make_token()
    assert tool_names(client, token) == ["lookup", "refund"]
    lumo.down = 404
    clock.advance(61)
    refused = rpc(client, INITIALIZE, bearer(token))
    assert refused.status_code == 503 and refused.json() == SWITCHED_OFF


# ── Without a server key: the public document ────────────────────────


def test_without_a_key_require_dpop_follows_the_public_document(running, no_lumoauth_env):
    lumo, clock = PublicLumoAuth(), FakeClock()
    client = running(public_provider(lumo, clock))
    token = make_token()
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 200
    assert lumo.reads == 1

    lumo.document = registration_document(require_dpop=True, scopes=["mcp:read", "mcp:write"])
    clock.advance(59)
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 200
    assert lumo.reads == 1
    clock.advance(2)
    refused = rpc(client, INITIALIZE, bearer(token))
    assert refused.status_code == 401 and refused.headers["www-authenticate"].startswith("DPoP ")
    assert lumo.reads == 2
    document = client.get(METADATA_PATH).json()
    assert document["dpop_bound_access_tokens_required"] is True
    assert document["dpop_signing_alg_values_supported"] == ["ES256", "RS256"]
    assert document["scopes_supported"] == ["mcp:read", "mcp:write"]
    assert rpc(client, INITIALIZE, dpop_headers()).status_code == 200


def test_without_a_key_a_server_that_was_switched_off_refuses_requests(running, caplog, no_lumoauth_env):
    lumo, clock = PublicLumoAuth(), FakeClock()
    client = running(public_provider(lumo, clock))
    token = make_token()
    assert tool_names(client, token) == ["lookup", "refund"]

    lumo.failure = RegistrationNotFound("no active MCP server")
    clock.advance(61)
    with caplog.at_level(logging.ERROR):
        refused = rpc(client, INITIALIZE, bearer(token))
    assert refused.status_code == 503 and refused.json() == SWITCHED_OFF
    assert any("no longer has an active MCP server" in r.getMessage() for r in caplog.records)

    lumo.failure = None
    clock.advance(6)  # read again after a short pause
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 200


def test_without_a_key_an_outage_keeps_the_last_registration(running, no_lumoauth_env):
    lumo, clock = PublicLumoAuth(), FakeClock()
    lumo.document = registration_document(require_dpop=True)
    client = running(public_provider(lumo, clock))
    lumo.failure = ConnectionError("down")
    clock.advance(61)
    assert rpc(client, INITIALIZE, bearer(make_token())).status_code == 401
    assert rpc(client, INITIALIZE, dpop_headers()).status_code == 200


def test_a_registration_that_needs_the_key_refuses_every_tool_call_without_it(running, caplog, no_lumoauth_env):
    lumo, clock = PublicLumoAuth(), FakeClock()
    client = running(public_provider(lumo, clock))
    token = make_token()
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, bearer(token)))["ok"]

    # An administrator switches on a setting that only a server with a key can apply.
    lumo.document = {**registration_document(), "lumoauth_server_key_required": True}
    clock.advance(61)
    with caplog.at_level(logging.WARNING):
        refused = call_tool(client, "refund", {"invoice_id": "1"}, bearer(token))
        # A read-only tool is refused too: without the key nobody can ask for its grant.
        read_only = call_tool(client, "lookup", {"invoice_id": "1"}, bearer(token))
        for _ in range(3):
            call_tool(client, "lookup", {"invoice_id": "1"}, bearer(token))
    for answer in (refused, read_only):
        assert answer.status_code == 503
        assert answer.json() == {"error": "server_not_configured", "error_description": KEY_REQUIRED}
        assert "www-authenticate" not in answer.headers
    # The sentence names the next step, and the log has it once.
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == [KEY_REQUIRED]
    # A request that cannot be read may hold a tool call.
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json", **bearer(token)}
    twice = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"lookup"}}'
    assert client.post("/mcp", content=twice, headers=headers).status_code == 503
    # Listing the tools and opening a session stay possible, and so does the sign-in metadata.
    assert tool_names(client, token) == ["lookup", "refund"]
    assert rpc(client, INITIALIZE, bearer(token)).status_code == 200
    assert client.get(METADATA_PATH).status_code == 200

    lumo.document = registration_document()
    clock.advance(61)
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, bearer(token)))["ok"]


def test_the_earlier_client_credentials_do_not_lift_the_need_for_the_key(running, no_lumoauth_env):
    """LumoAuth sets the flag for such a server only after it has used a key: a key that is gone then stops the tools."""
    lumo, clock = PublicLumoAuth(), FakeClock()
    lumo.document = {**registration_document(), "lumoauth_server_key_required": True}
    provider = public_provider(lumo, clock, client_id="client_abc", client_secret="s3cret")
    mcp = server(provider)
    mcp.add_middleware(provider.tool_policy(client=SimpleNamespace(mcp=AllowAll())))
    client = running_app(mcp, running)
    refused = call_tool(client, "lookup", {"invoice_id": "1"}, bearer(make_token()))
    assert refused.status_code == 503 and refused.json()["error"] == "server_not_configured"


def test_a_registration_that_needs_the_key_says_so_at_start_up(caplog, no_lumoauth_env):
    lumo = PublicLumoAuth()
    lumo.document = {**registration_document(), "lumoauth_server_key_required": True}
    with caplog.at_level(logging.WARNING):
        provider = public_provider(lumo, FakeClock())
    assert provider._key_required is True
    assert [r.getMessage() for r in caplog.records] == [KEY_REQUIRED]


def test_with_the_key_the_flag_refuses_nothing(running, no_lumoauth_env):
    lumo, clock = FakeLumoAuth(), FakeClock()
    document = {**registration_document(), "lumoauth_server_key_required": True}
    client = running(keyed_provider(lumo, clock, registration=document))
    assert tool_result(call_tool(client, "refund", {"invoice_id": "1"}, bearer(make_token())))["ok"]


def test_a_registration_passed_as_an_option_is_not_read_again(running, no_lumoauth_env):
    lumo, clock = PublicLumoAuth(), FakeClock()
    lumo.document = registration_document(require_dpop=True)
    client = running(make_provider(fetch=lumo, _clock=clock))  # make_provider passes registration=
    clock.advance(3600)
    assert rpc(client, INITIALIZE, bearer(make_token())).status_code == 200
    assert lumo.reads == 0
