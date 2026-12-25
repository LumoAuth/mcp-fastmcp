"""LumoAuthProvider end to end through FastMCP's real HTTP app."""

from __future__ import annotations

import json
import logging
import time

import pytest
from lumoauth.dpop import DpopKey, DpopProofSigner
from lumoauth.errors import LumoAuthConfigError, LumoAuthNetworkError

from conftest import (
    INITIALIZE,
    ISSUER,
    ORIGIN,
    RESOURCE,
    SERVER_ID,
    call_tool,
    fake_fetch,
    make_provider,
    make_token,
    registration_document,
    rpc,
)
from lumoauth_fastmcp import LumoAuthProvider

METADATA_URL = f"{ORIGIN}/.well-known/oauth-protected-resource/mcp"


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def tool_payload(response) -> dict:
    body = response.json()
    assert "result" in body, body
    return json.loads(body["result"]["content"][0]["text"])


# ── Discovery ────────────────────────────────────────────────────────


def test_metadata_names_the_issuer_and_the_registration(client_for):
    client = client_for(make_provider())
    response = client.get(
        "/.well-known/oauth-protected-resource/mcp", headers={"Origin": "https://claude.ai"}
    )
    assert response.status_code == 200
    assert response.json() == {
        "resource": RESOURCE,
        "authorization_servers": [ISSUER],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:read"],
    }
    assert response.headers["access-control-allow-origin"] == "*"


def test_metadata_announces_dpop_when_the_registration_requires_it(client_for):
    provider = make_provider(registration=registration_document(require_dpop=True))
    document = client_for(provider).get("/.well-known/oauth-protected-resource/mcp").json()
    assert document["dpop_bound_access_tokens_required"] is True
    assert document["dpop_signing_alg_values_supported"] == ["ES256", "RS256"]


def test_authorization_server_metadata_is_mirrored_for_legacy_clients(client_for):
    response = client_for(make_provider()).get("/.well-known/oauth-authorization-server")
    assert response.status_code == 200
    assert response.json()["issuer"] == ISSUER


def test_registration_is_fetched_from_lumoauth(no_lumoauth_env):
    provider = LumoAuthProvider(issuer=ISSUER, server_id=SERVER_ID, fetch=fake_fetch)
    assert provider.resource == RESOURCE
    assert provider.scopes_supported == ["mcp:read"]
    assert provider.require_dpop is False


def test_environment_configuration(monkeypatch, no_lumoauth_env):
    monkeypatch.setenv("LUMOAUTH_ORG_ID", "acme")
    monkeypatch.setenv("LUMOAUTH_MCP_SERVER_ID", SERVER_ID)
    provider = LumoAuthProvider(fetch=fake_fetch)
    assert provider.issuer == ISSUER
    assert provider.resource == RESOURCE


NEW_ID, OLD_ID = "LUMOAUTH_AGENT_CLIENT_ID", "AGENT_CLIENT_ID"
NEW_SECRET, OLD_SECRET = "LUMOAUTH_AGENT_CLIENT_SECRET", "AGENT_CLIENT_SECRET"


@pytest.fixture
def name_warnings(monkeypatch, no_lumoauth_env, caplog):
    """The warnings about two names of one value, with the once-per-process memory emptied."""
    from lumoauth_fastmcp import provider as provider_module

    monkeypatch.setattr(provider_module, "_env_conflicts_logged", set())
    caplog.set_level(logging.WARNING, logger="lumoauth.fastmcp")
    return lambda: [r.getMessage() for r in caplog.records if "are both set" in r.getMessage()]


def test_the_agent_credentials_are_read_from_the_standard_names(monkeypatch, name_warnings):
    monkeypatch.setenv(NEW_ID, "agt_new")
    monkeypatch.setenv(NEW_SECRET, "secret-new")
    provider = make_provider()
    assert (provider.agent_client_id, provider.agent_client_secret) == ("agt_new", "secret-new")
    assert name_warnings() == []


def test_the_earlier_names_of_the_agent_credentials_are_read_second(monkeypatch, name_warnings):
    monkeypatch.setenv(OLD_ID, "agt_old")
    monkeypatch.setenv(OLD_SECRET, "secret-old")
    provider = make_provider()
    assert (provider.agent_client_id, provider.agent_client_secret) == ("agt_old", "secret-old")
    # An empty standard name counts as unset.
    monkeypatch.setenv(NEW_ID, "")
    monkeypatch.setenv(NEW_SECRET, "")
    provider = make_provider()
    assert (provider.agent_client_id, provider.agent_client_secret) == ("agt_old", "secret-old")
    assert name_warnings() == []


def test_both_names_with_the_same_value_log_nothing(monkeypatch, name_warnings):
    for name in (NEW_ID, OLD_ID):
        monkeypatch.setenv(name, "agt_same")
    for name in (NEW_SECRET, OLD_SECRET):
        monkeypatch.setenv(name, "secret-same")
    provider = make_provider()
    assert (provider.agent_client_id, provider.agent_client_secret) == ("agt_same", "secret-same")
    assert name_warnings() == []


def test_both_names_with_other_values_the_standard_name_wins_with_one_warning(
    monkeypatch, name_warnings, caplog
):
    monkeypatch.setenv(NEW_ID, "agt_new")
    monkeypatch.setenv(OLD_ID, "agt_old")
    monkeypatch.setenv(NEW_SECRET, "secret-new")
    monkeypatch.setenv(OLD_SECRET, "secret-old")
    provider = make_provider()
    assert (provider.agent_client_id, provider.agent_client_secret) == ("agt_new", "secret-new")
    # A second provider in the same process does not repeat the warnings.
    make_provider()
    assert name_warnings() == [
        f"{NEW_ID} and {OLD_ID} are both set, with different values. {NEW_ID} is used: remove {OLD_ID}.",
        f"{NEW_SECRET} and {OLD_SECRET} are both set, with different values. "
        f"{NEW_SECRET} is used: remove {OLD_SECRET}.",
    ]
    # One warning for each value, and no value in any log line.
    for value in ("agt_new", "agt_old", "secret-new", "secret-old"):
        assert value not in caplog.text


def test_only_the_secret_differs_one_warning(monkeypatch, name_warnings, caplog):
    for name in (NEW_ID, OLD_ID):
        monkeypatch.setenv(name, "agt_same")
    monkeypatch.setenv(NEW_SECRET, "secret-new")
    monkeypatch.setenv(OLD_SECRET, "secret-old")
    provider = make_provider()
    assert provider.agent_client_secret == "secret-new"
    warnings = name_warnings()
    assert len(warnings) == 1 and NEW_SECRET in warnings[0] and OLD_SECRET in warnings[0]
    assert "secret-new" not in caplog.text and "secret-old" not in caplog.text


def test_an_argument_wins_over_both_names_without_a_warning(monkeypatch, name_warnings):
    monkeypatch.setenv(NEW_ID, "agt_new")
    monkeypatch.setenv(OLD_ID, "agt_old")
    provider = make_provider(agent_client_id="agt_argument")
    assert provider.agent_client_id == "agt_argument"
    assert name_warnings() == []


def test_configuration_errors_are_actionable(no_lumoauth_env):
    with pytest.raises(LumoAuthConfigError, match="LUMOAUTH_ORG_ID"):
        LumoAuthProvider(resource=RESOURCE)
    with pytest.raises(LumoAuthConfigError, match="Resource URI"):
        LumoAuthProvider(issuer=ISSUER)
    with pytest.raises(LumoAuthConfigError, match="registered"):
        make_provider(resource="https://elsewhere.example.com/mcp")


# ── Challenges ───────────────────────────────────────────────────────


def test_missing_token_gets_a_challenge_without_error(client_for):
    response = rpc(client_for(make_provider()), INITIALIZE, {})
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert f'resource_metadata="{METADATA_URL}"' in challenge
    assert 'scope="mcp:read"' in challenge
    assert "error=" not in challenge


def test_dpop_server_challenges_with_the_dpop_scheme(client_for):
    provider = make_provider(registration=registration_document(require_dpop=True))
    response = rpc(client_for(provider), INITIALIZE, {})
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("DPoP ")
    assert 'algs="ES256 RS256"' in challenge
    assert f'resource_metadata="{METADATA_URL}"' in challenge


# ── Bearer tokens ────────────────────────────────────────────────────


def test_valid_token_reaches_the_server(client_for):
    response = rpc(client_for(make_provider()), INITIALIZE, bearer(make_token()))
    assert response.status_code == 200
    assert response.json()["result"]["serverInfo"]["name"] == "test"


def test_tools_see_the_verified_caller(client_for):
    token = make_token(
        {
            "sub": "user-123",
            "act": {"sub": "agent_agt_42", "sub_profile": "ai_agent"},
            "scope": "mcp:read invoices:read",
        }
    )
    response = call_tool(client_for(make_provider()), "whoami", {}, bearer(token))
    assert response.status_code == 200
    assert tool_payload(response) == {
        "sub": "user-123",
        "is_agent": False,
        "agent_id": None,
        "actor": "agent_agt_42",
        "scopes": ["mcp:read", "invoices:read"],
    }


def test_agent_token(client_for):
    token = make_token({"sub": "agent_agt_42", "is_agent": True, "client_id": "agt_42"})
    payload = tool_payload(call_tool(client_for(make_provider()), "whoami", {}, bearer(token)))
    assert payload["is_agent"] is True
    assert payload["agent_id"] == "agt_42"


@pytest.mark.parametrize(
    "claims, reason",
    [
        ({"aud": "https://other.example.com/mcp"}, "audience"),
        ({"iss": "https://app.lumoauth.dev/orgs/other/api/v1"}, "issuer"),
        ({"exp": int(time.time()) - 3600}, "expired"),
        ({"token_use": "test"}, "test tokens"),
    ],
)
def test_refused_tokens_get_the_real_reason(client_for, claims, reason):
    response = rpc(client_for(make_provider()), INITIALIZE, bearer(make_token(claims)))
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert 'error="invalid_token"' in challenge
    assert reason in challenge
    assert f'resource_metadata="{METADATA_URL}"' in challenge


def _unreachable_keys(url):
    if url.endswith("/jwks.json") or "openid-configuration" in url:
        raise LumoAuthNetworkError(f"[SSL: CERTIFICATE_VERIFY_FAILED] for {url}")
    return fake_fetch(url)


def test_unreadable_keys_are_a_503_without_details(client_for, caplog):
    client = client_for(make_provider(fetch=_unreachable_keys))
    with caplog.at_level("WARNING"):
        response = rpc(client, INITIALIZE, bearer(make_token()))
    assert response.status_code == 503
    assert response.json() == {
        "error": "temporarily_unavailable",
        "error_description": "The access token cannot be checked right now.",
    }
    assert response.headers["cache-control"] == "no-store"
    assert "www-authenticate" not in response.headers
    assert "CERTIFICATE_VERIFY_FAILED" in caplog.text, "the cause is in the log"
    # A request without a token still gets the challenge.
    assert rpc(client, INITIALIZE, {}).status_code == 401


def test_metadata_failures_show_no_details(client_for):
    def down(url):
        raise LumoAuthNetworkError(f"[SSL: CERTIFICATE_VERIFY_FAILED] for {url}")

    response = client_for(make_provider(fetch=down)).get("/.well-known/oauth-authorization-server")
    assert response.status_code == 502
    assert "SSL" not in response.text and ISSUER not in response.text


def test_wrong_token_type_is_refused(client_for):
    response = rpc(client_for(make_provider()), INITIALIZE, bearer(make_token(header={"typ": "JWT"})))
    assert response.status_code == 401


def test_audience_is_compared_like_lumoauth_compares_resources(client_for):
    token = make_token({"aud": "HTTPS://MCP.example.com:443/mcp/"})
    assert rpc(client_for(make_provider()), INITIALIZE, bearer(token)).status_code == 200


def test_required_scopes_accept_a_wildcard_grant(client_for):
    client = client_for(make_provider(required_scopes=["mcp:tools:call"]))
    assert rpc(client, INITIALIZE, bearer(make_token({"scope": "mcp:tools:*"}))).status_code == 200
    response = rpc(client, INITIALIZE, bearer(make_token({"scope": "mcp:read"})))
    assert response.status_code == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]


# ── DPoP ─────────────────────────────────────────────────────────────


@pytest.fixture
def dpop_client(client_for):
    return client_for(make_provider(registration=registration_document(require_dpop=True)))


def test_dpop_bound_token_with_a_valid_proof(dpop_client):
    signer = DpopProofSigner(DpopKey.generate())
    token = make_token({"cnf": {"jkt": signer.thumbprint}})
    response = rpc(dpop_client, INITIALIZE, signer.headers("POST", RESOURCE, token))
    assert response.status_code == 200


def test_replayed_dpop_proof_is_refused(dpop_client):
    signer = DpopProofSigner(DpopKey.generate())
    token = make_token({"cnf": {"jkt": signer.thumbprint}})
    headers = signer.headers("POST", RESOURCE, token)
    assert rpc(dpop_client, INITIALIZE, headers).status_code == 200
    replay = rpc(dpop_client, INITIALIZE, headers)
    assert replay.status_code == 401
    challenge = replay.headers["www-authenticate"]
    assert challenge.startswith("DPoP ")
    assert 'error="invalid_dpop_proof"' in challenge


def test_proof_for_another_url_is_refused(dpop_client):
    signer = DpopProofSigner(DpopKey.generate())
    token = make_token({"cnf": {"jkt": signer.thumbprint}})
    headers = signer.headers("POST", f"{ORIGIN}/other", token)
    assert rpc(dpop_client, INITIALIZE, headers).status_code == 401


def test_bound_token_presented_as_bearer_is_refused(dpop_client):
    signer = DpopProofSigner(DpopKey.generate())
    token = make_token({"cnf": {"jkt": signer.thumbprint}})
    headers = {"Authorization": f"Bearer {token}", "DPoP": signer.create_proof("POST", RESOURCE, access_token=token)}
    response = rpc(dpop_client, INITIALIZE, headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("DPoP ")


def test_unbound_token_is_refused_where_dpop_is_required(dpop_client):
    response = rpc(dpop_client, INITIALIZE, bearer(make_token()))
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("DPoP ")
    assert "DPoP-bound" in challenge


def test_bound_token_also_works_where_dpop_is_optional(client_for):
    signer = DpopProofSigner(DpopKey.generate())
    token = make_token({"cnf": {"jkt": signer.thumbprint}})
    response = rpc(client_for(make_provider()), INITIALIZE, signer.headers("POST", RESOURCE, token))
    assert response.status_code == 200
