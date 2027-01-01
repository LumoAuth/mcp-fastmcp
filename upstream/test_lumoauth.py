"""Tests for the LumoAuth provider. In FastMCP: tests/server/auth/providers/test_lumoauth.py"""

import httpx2
import pytest

from fastmcp import FastMCP
from fastmcp.server.auth.providers.jwt import RSAKeyPair

try:
    from fastmcp.server.auth.providers.lumoauth import LumoAuthProvider
except ImportError:  # run from this directory, before it is part of FastMCP
    from lumoauth import LumoAuthProvider

ISSUER = "https://app.lumoauth.dev/orgs/acme/api/v1"
RESOURCE = "https://mcp.example.com/mcp"


@pytest.fixture(scope="module")
def keys() -> RSAKeyPair:
    return RSAKeyPair.generate()


@pytest.fixture
def provider(keys: RSAKeyPair) -> LumoAuthProvider:
    provider = LumoAuthProvider(organization="acme", base_url="https://mcp.example.com", required_scopes=["mcp:read"])
    # The same verifier, with a local key in place of the JWKS request.
    provider.token_verifier.jwks_uri = None
    provider.token_verifier.public_key = keys.public_key
    provider.set_mcp_path("/mcp")
    return provider


def token(keys: RSAKeyPair, **changes) -> str:
    return keys.create_token(**{"issuer": ISSUER, "audience": RESOURCE, "scopes": ["mcp:read"], **changes})


async def test_accepts_a_token_for_this_server(keys, provider):
    assert (await provider.verify_token(token(keys))) is not None


@pytest.mark.parametrize(
    "changes",
    [
        {"audience": "https://other.example.com/mcp"},
        {"audience": None},
        {"issuer": "https://app.lumoauth.dev/orgs/other/api/v1"},
        {"scopes": ["mcp:write"]},
        {"expires_in_seconds": -60},
        {"additional_claims": {"cnf": {"jkt": "x"}}},
    ],
)
async def test_rejects(keys, provider, changes):
    assert (await provider.verify_token(token(keys, **changes))) is None


async def test_rejects_every_token_before_the_path_is_known(keys):
    provider = LumoAuthProvider(organization="acme", base_url="https://mcp.example.com")
    provider.token_verifier.jwks_uri = None
    provider.token_verifier.public_key = keys.public_key
    assert (await provider.verify_token(token(keys))) is None


def test_issuer():
    eu = LumoAuthProvider(organization="acme", base_url="https://m.example", lumoauth_url="https://eu.app.lumoauth.dev/")
    assert eu.issuer == "https://eu.app.lumoauth.dev/orgs/acme/api/v1"
    assert eu.token_verifier.jwks_uri == f"{eu.issuer}/.well-known/jwks.json"
    own = LumoAuthProvider(organization="acme", base_url="https://m.example", issuer="https://id.acme.example/api/v1")
    assert own.issuer == "https://id.acme.example/api/v1"


async def test_over_http(keys, provider):
    app = FastMCP("t", auth=provider).http_app(path="/mcp")
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="https://mcp.example.com") as client:
        refused = await client.post("/mcp", json={})
        assert refused.status_code == 401
        assert "oauth-protected-resource/mcp" in refused.headers["www-authenticate"]
        metadata = (await client.get("/.well-known/oauth-protected-resource/mcp")).json()
    assert metadata["resource"] == RESOURCE
    assert metadata["authorization_servers"] == [ISSUER]
    assert metadata["scopes_supported"] == ["mcp:read"]
