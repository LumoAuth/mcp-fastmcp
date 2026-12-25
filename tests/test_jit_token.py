"""The JIT token that LumoAuth issues for an approved request, in the
``X-LumoAuth-Jit-Token`` header: what is accepted and what is refused."""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from lumoauth.errors import LumoAuthTokenError
from lumoauth.verify import JwksCache

from conftest import ISSUER, JWKS, make_jit_token, make_provider, make_token
from lumoauth_fastmcp import InsufficientAuthorizationDetailsError, ensure_jit
from lumoauth_fastmcp._jit import verify_jit_token
from lumoauth_fastmcp.checks import jit_token_error

pytestmark = pytest.mark.usefixtures("no_lumoauth_env")

WIRE = {"type": "payment_initiation", "actions": ["wire"]}
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def agent_token(**claims: Any) -> str:
    return make_token({"sub": "agent_agt_42", "is_agent": True, "client_id": "agt_42", **claims})


def delegated_token(**claims: Any) -> str:
    return make_token({"sub": "user-123", "act": {"sub": "agent_agt_42"}, **claims})


def delegated_jit(claims: Optional[Dict[str, Any]] = None, **permissions: Any) -> str:
    return make_jit_token(
        {"sub": "user-123", **(claims or {})},
        permissions={"act": {"sub": "agent_agt_42"}, **permissions},
    )


def caller_for(access_token: str, jit: Optional[str], provider=None):
    """The claims that tools see, after the provider handled the JIT header."""
    provider = provider or make_provider()
    claims = provider.verify_claims(access_token)
    if jit is None:
        return claims
    try:
        jit_claims = provider._verify_jit_token(jit, claims)
    except LumoAuthTokenError as exc:
        claims.claims["_jit_token_error"] = exc.message
        return claims
    claims.claims["_jit_authorization_details"] = list(jit_claims.authorization_details)
    claims.claims["authorization_details"] = list(jit_claims.authorization_details)
    claims.claims["jit"] = True
    return claims


def test_an_agent_on_its_own_is_accepted():
    caller = caller_for(agent_token(), make_jit_token())
    assert caller.authorization_details == (WIRE,)
    assert jit_token_error(caller) is None


def test_an_agent_acting_for_a_user_is_accepted():
    caller = caller_for(delegated_token(), delegated_jit())
    assert caller.authorization_details == (WIRE,)


def test_typ_in_any_case_and_aud_as_a_list():
    caller = caller_for(agent_token(), make_jit_token({"aud": ["acme", "other"]}, header={"typ": "jwt"}))
    assert caller.authorization_details == (WIRE,)


def test_the_organization_comes_from_org_id_or_the_issuer():
    assert caller_for(agent_token(), make_jit_token(), make_provider(org_id="acme")).authorization_details
    other = caller_for(agent_token(), make_jit_token(), make_provider(org_id="other"))
    assert "another organization" in jit_token_error(other)


NOW = int(time.time())

REFUSALS = [
    ("typ at+jwt", lambda: make_jit_token(header={"typ": "at+jwt"}), "typ must be JWT"),
    ("no typ", lambda: make_jit_token(header={"typ": None}), "typ must be JWT"),
    ("alg HS256", lambda: make_jit_token(header={"alg": "HS256"}), "alg 'HS256' is not allowed"),
    ("alg none", lambda: make_jit_token(header={"alg": "none"}), "alg 'none' is not allowed"),
    ("no kid", lambda: make_jit_token(header={"kid": None}), "no kid"),
    ("unknown kid", lambda: make_jit_token(header={"kid": "k9"}), "no signing key"),
    ("another key", lambda: make_jit_token(key=OTHER_KEY), "signature is invalid"),
    ("another issuer", lambda: make_jit_token({"iss": "https://app.lumoauth.dev/orgs/other/api/v1"}), "another issuer"),
    ("aud is the MCP resource", lambda: make_jit_token({"aud": "https://mcp.example.com/mcp"}), "another organization"),
    ("aud is another organization", lambda: make_jit_token({"aud": "other"}), "another organization"),
    ("jit missing", lambda: make_jit_token({"jit": None}), "not a JIT token"),
    ("jit as a string", lambda: make_jit_token({"jit": "true"}), "not a JIT token"),
    ("expired", lambda: make_jit_token({"exp": NOW - 120}), "expired"),
    ("nbf in the future", lambda: make_jit_token({"nbf": NOW + 600}), "not valid yet (nbf)"),
    ("iat in the future", lambda: make_jit_token({"iat": NOW + 600}), "not valid yet (iat)"),
    ("no permissions", lambda: make_jit_token(permissions=None), "has no permissions"),
    ("no agent_id", lambda: make_jit_token(permissions={"agent_id": None}), "names no agent"),
    ("nothing approved", lambda: make_jit_token(permissions={"authorization_details": []}), "approves nothing"),
    ("another agent", lambda: make_jit_token({"sub": "agent_agt_7"}, permissions={"agent_id": "agt_7"}), "another caller"),
    ("same sub, another agent named", lambda: make_jit_token(permissions={"agent_id": "agt_7"}), "another caller"),
    ("not a JWT", lambda: "abc.def", "not a JWT"),
]


@pytest.mark.parametrize("name, make, reason", REFUSALS, ids=[r[0] for r in REFUSALS])
def test_refused(name, make, reason):
    caller = caller_for(agent_token(), make())
    assert caller.authorization_details == ()
    assert reason in (jit_token_error(caller) or "")


def test_refused_own_approval_in_a_delegated_call_and_the_reverse():
    assert "another caller" in jit_token_error(caller_for(delegated_token(), make_jit_token()))
    assert "another caller" in jit_token_error(caller_for(agent_token(), delegated_jit()))


def test_refused_the_user_holds_the_agents_approval_without_the_agent():
    caller = caller_for(make_token({"sub": "user-123"}), delegated_jit())
    assert "another caller" in jit_token_error(caller)


def test_refused_the_delegated_approval_names_another_acting_agent():
    caller = caller_for(delegated_token(), delegated_jit(act={"sub": "agent_agt_7"}))
    assert "another caller" in jit_token_error(caller)


def test_refused_no_organization_known():
    issuer = "https://auth.acme.com/api/v1"

    def fetch(url: str) -> Any:
        if url == f"{issuer}/.well-known/openid-configuration":
            return {"issuer": issuer, "jwks_uri": f"{issuer}/.well-known/jwks.json"}
        if url == f"{issuer}/.well-known/jwks.json":
            return JWKS
        raise AssertionError(url)

    provider = make_provider(issuer=issuer, fetch=fetch)
    caller = caller_for(agent_token(iss=issuer), make_jit_token({"iss": issuer}), provider)
    assert "LUMOAUTH_ORG_ID" in jit_token_error(caller)


def test_verify_jit_token_returns_the_approval():
    verified = verify_jit_token(make_jit_token(), issuer=f"{ISSUER}/", org_id="acme", jwks=JwksCache(ISSUER, jwks=JWKS))
    assert verified.authorization_details == (WIRE,)
    assert verified.agent_id == "agt_42"
    assert verified.subject == "agent_agt_42"
    assert verified.task_id == "task_1"
    assert verified.request_id == "jit_req_99"


def test_ensure_jit_names_the_reason_of_a_refused_header():
    caller = caller_for(agent_token(), make_jit_token({"aud": "other"}))
    with pytest.raises(InsufficientAuthorizationDetailsError) as info:
        ensure_jit(WIRE, caller=caller)
    assert "X-LumoAuth-Jit-Token header was not accepted: the JIT token is for another organization" in str(info.value)

    granted = caller_for(agent_token(), make_jit_token(permissions={"authorization_details": [{**WIRE, "identifier": "INV-1"}]}))
    ensure_jit("payment_initiation", actions=["wire"], identifier="INV-1", caller=granted)
    with pytest.raises(InsufficientAuthorizationDetailsError):
        ensure_jit("payment_initiation", actions=["wire"], identifier="INV-2", caller=granted)


def test_the_hint_is_one_object_as_lumoauth_and_jit_request_use_it():
    import base64
    import json

    refund = {"type": "payment_initiation", "actions": ["refund"], "identifier": "INV-1"}
    error = InsufficientAuthorizationDetailsError([refund])
    assert error.hint == refund
    assert error.to_dict()["authorization_details_hint"] == refund
    assert json.loads(base64.b64decode(error.header_value)) == refund
    assert str(error).endswith(
        'authorization_details_hint={"type":"payment_initiation","actions":["refund"],"identifier":"INV-1"})'
    )

    two = InsufficientAuthorizationDetailsError([refund, WIRE])
    assert two.to_dict()["authorization_details_hint"] == refund
    assert two.required_details == [refund, WIRE]
    assert "The hint is the first of 2 missing approvals." in str(two)
