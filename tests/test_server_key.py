"""The server key, the assertion it signs, and the client for the run-time endpoints."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re

import pytest
from cryptography.hazmat.primitives import serialization
from lumoauth._jose import b64url_decode
from lumoauth.errors import LumoAuthConfigError

from conftest import (
    ISSUER,
    RUNTIME_BASE,
    SERVER_ID,
    SERVER_KEY,
    SERVER_PUBLIC_KEY,
    FakeClock,
    FakeLumoAuth,
    keyed_provider,
    make_provider,
    new_server_key,
)
from lumoauth_fastmcp import LumoAuthProvider, LumoToolPolicy, __version__
from lumoauth_fastmcp._runtime import (
    RuntimeClient,
    RuntimeConfig,
    RuntimeRefused,
    RuntimeUnreachable,
)
from lumoauth_fastmcp._server_key import ServerAssertions, ServerKey


def parts(assertion: str) -> tuple:
    head, body, signature = assertion.split(".")
    return json.loads(b64url_decode(head)), json.loads(b64url_decode(body)), head, body, signature


def test_the_key_id_is_derived_from_the_public_key():
    key = ServerKey.parse(SERVER_KEY)
    raw = SERVER_PUBLIC_KEY.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert key.kid == hashlib.sha256(raw).hexdigest()[:16]
    assert len(key.kid) == 16 and key.kid == key.kid.lower()
    assert len(SERVER_KEY) == 48
    assert ServerKey.parse(f"  {SERVER_KEY}\n").kid == key.kid


def test_the_assertion_is_signed_by_the_key_and_names_server_and_issuer():
    key = ServerKey.parse(SERVER_KEY)
    assertion = key.assertion(server_id=SERVER_ID, issuer=ISSUER, now=1_800_000_000.7)
    header, claims, head, body, signature = parts(assertion)
    assert header == {"alg": "EdDSA", "typ": "lumoauth-mcp-server+jwt", "kid": key.kid}
    assert claims["iss"] == claims["sub"] == SERVER_ID
    assert claims["aud"] == ISSUER
    assert claims["iat"] == 1_800_000_000 and claims["exp"] == 1_800_000_060
    assert isinstance(claims["jti"], str) and len(claims["jti"]) >= 16
    assert set(claims) == {"iss", "sub", "aud", "iat", "exp", "jti"}
    # Raises InvalidSignature when the signature is not the key's.
    SERVER_PUBLIC_KEY.verify(b64url_decode(signature), f"{head}.{body}".encode("ascii"))
    other = key.assertion(server_id=SERVER_ID, issuer=ISSUER, now=1_800_000_000)
    assert parts(other)[1]["jti"] != claims["jti"]


def test_every_request_gets_a_new_assertion():
    now = [1_800_000_000.0]
    assertions = ServerAssertions(
        ServerKey.parse(SERVER_KEY), server_id=SERVER_ID, issuer=ISSUER, now=lambda: now[0]
    )
    first, second = assertions(), assertions()
    assert first != second
    one, two = parts(first)[1], parts(second)[1]
    assert one["jti"] != two["jti"]
    # LumoAuth takes a jti of 16 to 128 of these characters, and no assertion that lives longer than 60 s.
    for claims in (one, two):
        assert re.fullmatch(r"[A-Za-z0-9._~-]{16,128}", claims["jti"])
        assert claims["exp"] - claims["iat"] == 60
    assert not hasattr(assertions, "invalidate")


def test_two_consecutive_runtime_calls_carry_different_jti_values(no_lumoauth_env):
    lumo = FakeLumoAuth()
    provider = keyed_provider(lumo)
    client = provider._runtime_client
    client.token_status("a-token")
    client.token_status("a-token")
    client.config()
    client.events([{"type": "request_refused", "reason": "missing_token", "count": 1}])
    client.events([{"type": "request_refused", "reason": "missing_token", "count": 1}])
    assert len(lumo.jtis) == len(lumo.calls) >= 6
    assert len(set(lumo.jtis)) == len(lumo.jtis)
    assert len(lumo.events) == 2  # neither report was refused as a repeat


def test_lumoauth_refuses_an_assertion_that_was_sent_before(no_lumoauth_env):
    """The fake behaves like LumoAuth: the same assertion twice is 401 assertion_used."""
    lumo = FakeLumoAuth()
    key = ServerKey.parse(SERVER_KEY)
    fixed = key.assertion(server_id=SERVER_ID, issuer=ISSUER)
    client = RuntimeClient(RuntimeClient.base_for(ISSUER, SERVER_ID), lambda: fixed, transport=lumo)
    event = {"type": "request_refused", "reason": "missing_token", "count": 1}
    client.events([event])
    with pytest.raises(RuntimeRefused) as caught:
        client.events([event])
    assert (caught.value.status, caught.value.error) == (401, "assertion_used")
    # A call that changes nothing takes the same assertion again.
    assert client.token_status("a-token")["active"] is True
    assert len(lumo.calls) == 3  # and no call was sent a second time by itself


def test_lumoauth_refuses_an_assertion_that_lives_longer_than_60_seconds(no_lumoauth_env, monkeypatch):
    import lumoauth_fastmcp._server_key as server_key_module

    lumo = FakeLumoAuth()
    monkeypatch.setattr(server_key_module, "ASSERTION_LIFETIME", 61)
    assertions = ServerAssertions(ServerKey.parse(SERVER_KEY), server_id=SERVER_ID, issuer=ISSUER)
    client = RuntimeClient(RuntimeClient.base_for(ISSUER, SERVER_ID), assertions, transport=lumo)
    with pytest.raises(RuntimeRefused):
        client.config()


def test_a_refusal_shows_lumoauths_own_sentence():
    """A 401 that mentions the clock reaches the log line and the start-up error as it is."""
    sentence = "The assertion is not valid yet: check the clock of the machine that signed it."
    client = client_for_transport(
        lambda *a: (401, {}, {"error": "invalid_server_key", "error_description": sentence})
    )
    with pytest.raises(RuntimeRefused) as caught:
        client.config()
    assert caught.value.description == sentence
    assert sentence in str(caught.value)
    assert "eyJ" not in str(caught.value)


@pytest.mark.parametrize(
    "value",
    [
        "lmsk_short",
        "sk_" + "A" * 43,
        "lmsk_" + "A" * 44,
        "lmsk_" + "A" * 42 + "=",
        "lmsk_" + "A" * 42 + "+",
        base64.urlsafe_b64encode(b"x" * 32).decode(),
    ],
)
def test_a_value_of_another_shape_stops_the_start_up_and_is_not_repeated(value, no_lumoauth_env):
    with pytest.raises(LumoAuthConfigError) as caught:
        make_provider(server_key=value)
    message = str(caught.value)
    assert "LUMOAUTH_MCP_SERVER_KEY" in message and "Server key" in message
    assert value not in message


def test_the_key_never_shows_in_a_repr_or_a_log(caplog, no_lumoauth_env):
    key = ServerKey.parse(SERVER_KEY)
    secret = SERVER_KEY[5:]
    assert secret not in repr(key) and secret not in str(key)
    with caplog.at_level(logging.DEBUG):
        lumo = FakeLumoAuth()
        provider = keyed_provider(lumo)
        lumo.down = "network"
        provider._read_config()
        lumo.down = None
        lumo.public_key = new_server_key()[1]  # LumoAuth no longer accepts the key
        provider._read_config()
    assert caplog.records
    for record in caplog.records:
        text = record.getMessage()
        assert secret not in text and "eyJ" not in text
    assert secret not in repr(provider._assertions) and secret not in repr(vars(provider))


def test_the_key_comes_from_the_environment(monkeypatch, no_lumoauth_env):
    lumo = FakeLumoAuth()
    monkeypatch.setenv("LUMOAUTH_MCP_SERVER_KEY", SERVER_KEY)
    provider = make_provider(runtime_transport=lumo)
    assert provider.runtime_config() is not None
    assert lumo.calls == [("GET", "/runtime/config", None)]
    assert lumo.urls == [f"{RUNTIME_BASE}/runtime/config"]


def test_a_key_needs_the_server_id(no_lumoauth_env):
    with pytest.raises(LumoAuthConfigError, match="LUMOAUTH_MCP_SERVER_ID"):
        LumoAuthProvider(issuer=ISSUER, resource="https://mcp.example.com/mcp", server_key=SERVER_KEY)


def test_a_key_that_lumoauth_refuses_stops_the_start_up(no_lumoauth_env):
    lumo = FakeLumoAuth(public_key=new_server_key()[1])
    with pytest.raises(LumoAuthConfigError) as caught:
        keyed_provider(lumo)
    assert "did not accept LUMOAUTH_MCP_SERVER_KEY" in str(caught.value)
    assert SERVER_KEY[5:] not in str(caught.value)
    # One attempt: a request is never sent again by itself.
    assert len(lumo.calls) == 1


def test_an_outage_at_start_up_is_not_fatal_and_the_read_is_tried_again(no_lumoauth_env, caplog):
    lumo = FakeLumoAuth()
    lumo.down = "network"
    clock = FakeClock()
    with caplog.at_level(logging.WARNING):
        provider = keyed_provider(lumo, clock)
    assert provider.runtime_config() is None
    assert any("runtime configuration" in record.getMessage() for record in caplog.records)
    lumo.down = None
    provider._refresh()  # not due yet
    assert provider.runtime_config() is None
    clock.advance(5)
    provider._refresh()
    assert provider.runtime_config() is not None


def test_the_server_key_wins_over_client_credentials(no_lumoauth_env):
    lumo = FakeLumoAuth()
    provider = keyed_provider(lumo, client_id="client_x", client_secret="secret")
    policy = provider.tool_policy()
    assert isinstance(policy, LumoToolPolicy)
    assert policy._runtime is provider._runtime_client and policy._client is None


# ── The HTTP client ──────────────────────────────────────────────────


def client_for_transport(transport) -> RuntimeClient:
    assertions = ServerAssertions(ServerKey.parse(SERVER_KEY), server_id=SERVER_ID, issuer=ISSUER)
    return RuntimeClient(
        RuntimeClient.base_for(ISSUER, SERVER_ID), assertions, transport=transport
    )


def test_every_call_carries_the_assertion_and_a_three_second_timeout():
    seen = []

    def transport(method, url, headers, body, timeout):
        seen.append((method, url, headers, body, timeout))
        return 200, {}, {"active": True}

    client = client_for_transport(transport)
    client.token_status("the-token")
    method, url, headers, body, timeout = seen[0]
    assert (method, url, timeout) == ("POST", f"{RUNTIME_BASE}/runtime/token-status", 3.0)
    assert body == {"token": "the-token"}
    assert headers["Authorization"].startswith("Bearer eyJ")
    assert SERVER_KEY not in json.dumps(headers) and SERVER_KEY[5:] not in json.dumps(headers)
    assert headers["User-Agent"] == f"lumoauth-fastmcp/{__version__}"


@pytest.mark.parametrize("status", [429, 500, 502, 503])
def test_a_server_error_or_a_rate_limit_counts_as_unreachable(status):
    client = client_for_transport(lambda *a: (status, {"Retry-After": "7"}, {"error": "x"}))
    with pytest.raises(RuntimeUnreachable) as caught:
        client.config()
    assert caught.value.retry_after == 7


def test_a_network_error_counts_as_unreachable():
    def transport(*args):
        raise ConnectionError("refused")

    with pytest.raises(RuntimeUnreachable):
        client_for_transport(transport).token_status("t")


@pytest.mark.parametrize("status, error", [(401, "invalid_server_key"), (404, "not_found"), (400, "bad")])
def test_a_refusal_is_not_an_outage(status, error):
    client = client_for_transport(lambda *a: (status, {}, {"error": error}))
    with pytest.raises(RuntimeRefused) as caught:
        client.config()
    assert caught.value.status == status and caught.value.error == error


def test_a_deny_is_a_decision_and_not_an_error():
    answers = [(403, {}, {"allowed": False, "reason": "no_matching_grant"})]
    client = client_for_transport(lambda *a: answers[0])
    assert client.authorize("user", "u1", "refund").allowed is False
    answers[0] = (403, {}, {"error": "forbidden"})
    with pytest.raises(RuntimeRefused):
        client.authorize("user", "u1", "refund")
    answers[0] = (200, {}, {"unexpected": True})
    with pytest.raises(RuntimeUnreachable):
        client.authorize("user", "u1", "refund")


def test_the_default_transport_follows_no_redirect_and_honours_verify_tls(monkeypatch):
    import requests

    seen = {}

    class Answer:
        status_code = 302
        headers = {"Location": "https://elsewhere.example/steal"}

        def json(self):
            raise ValueError

    def fake_request(self, method, url, **options):
        seen.update(options, url=url)
        return Answer()

    monkeypatch.setattr(requests.Session, "request", fake_request)
    assertions = ServerAssertions(ServerKey.parse(SERVER_KEY), server_id=SERVER_ID, issuer=ISSUER)
    client = RuntimeClient(RuntimeClient.base_for(ISSUER, SERVER_ID), assertions, verify_tls=False)
    with pytest.raises(RuntimeRefused):
        client.token_status("the-token")
    assert seen["allow_redirects"] is False and seen["verify"] is False and seen["timeout"] == 3.0
    assert seen["url"] == f"{RUNTIME_BASE}/runtime/token-status"


# ── The runtime configuration ────────────────────────────────────────


def test_the_configuration_is_read_as_the_contract_writes_it():
    lumo = FakeLumoAuth()
    lumo.approved = {"list_invoices": "sha256:aa", "refund": "sha256:bb", "new_tool": None}
    lumo.tiers = {"list_invoices": "read", "refund": "write"}
    lumo.effects = {"refund": "ask"}
    lumo.approvals = {"refund": {"type": "mcp_tool", "actions": ["refund"]}}
    lumo.policy_enabled = True
    lumo.baseline_at = "2026-12-24T10:00:00+00:00"
    config = RuntimeConfig.from_document(lumo.config_document())
    assert config.active and config.policy_enabled and config.has_baseline
    assert (config.strict_ttl, config.relaxed_ttl, config.refresh_interval) == (5, 60, 60)
    assert config.pinning_mode == "enforce"
    assert config.tools["list_invoices"].effect == "everyone"
    assert config.tools["refund"].effect == "ask"
    assert config.tools["refund"].approval == {"type": "mcp_tool", "actions": ["refund"]}
    assert config.tools["new_tool"].approved_hash is None and config.tools["new_tool"].effect == "grant"


def test_the_registration_can_lower_the_check_intervals_and_never_raise_them():
    lumo = FakeLumoAuth()
    lumo.checks = {"strict_ttl": 600, "relaxed_ttl": 3600, "refresh_interval": 86400}
    config = RuntimeConfig.from_document(lumo.config_document())
    assert (config.strict_ttl, config.relaxed_ttl, config.refresh_interval) == (5, 60, 60)
    lumo.checks = {"strict_ttl": 1, "relaxed_ttl": 10, "refresh_interval": 1}
    config = RuntimeConfig.from_document(lumo.config_document())
    assert (config.strict_ttl, config.relaxed_ttl, config.refresh_interval) == (1, 10, 5)


def test_a_document_that_leaves_a_refusal_open_is_not_accepted():
    good = FakeLumoAuth().config_document()
    for member in ("status", "require_dpop", "tool_policy", "tool_pinning"):
        broken = {key: value for key, value in good.items() if key != member}
        with pytest.raises(ValueError):
            RuntimeConfig.from_document(broken)
    # An effect or a mode that this release does not know is read as the strict one.
    odd = dict(good, tool_pinning={"mode": "audit", "baseline_at": None})
    odd["tools"] = [{"name": "t", "approved_hash": None, "tier": "write", "effect": "limit"}]
    config = RuntimeConfig.from_document(odd)
    assert config.pinning_mode == "enforce" and config.tools["t"].effect == "block"


KINDS = ("read", "write", "execute", "external", "destructive", "admin")


def _one_tool(**members):
    document = FakeLumoAuth().config_document()
    document["tools"] = [{"name": "t", "approved_hash": None, **members}]
    return RuntimeConfig.from_document(document).tools["t"]


@pytest.mark.parametrize("kind", KINDS)
def test_each_of_the_six_kinds_is_accepted(kind):
    assert _one_tool(tier=kind, effect="grant").tier == kind


@pytest.mark.parametrize("kind", ["payment", "READ", "Read", " read", "read ", "", "none", "null"])
def test_a_kind_that_this_release_does_not_know_is_execute(kind):
    """A later LumoAuth may add a kind: it is never read as 'no kind'."""
    assert _one_tool(tier=kind, effect="grant").tier == "execute"


@pytest.mark.parametrize("kind", [None, 5, True, 1.5, ["read"], {"kind": "read"}])
def test_a_kind_that_is_no_text_is_execute(kind):
    """A value that this release cannot read is never 'no kind'."""
    assert _one_tool(tier=kind, effect="grant").tier == "execute"


def test_a_tool_without_the_member_has_no_kind():
    assert _one_tool(effect="grant").tier is None


@pytest.mark.parametrize("kind", [*KINDS, "payment", None])
@pytest.mark.parametrize("effect", ["limit", "allow", "EVERYONE", "", 5, True, ["everyone"]])
def test_an_effect_that_this_release_does_not_know_is_block_for_every_kind(kind, effect):
    assert _one_tool(tier=kind, effect=effect).effect == "block"


@pytest.mark.parametrize("kind", [*KINDS, "payment", None])
def test_a_missing_effect_is_grant_for_every_kind(kind):
    """``grant`` means that LumoAuth is asked before the call."""
    assert _one_tool(tier=kind).effect == "grant"
    assert _one_tool(tier=kind, effect=None).effect == "grant"


@pytest.mark.parametrize("kind", [*KINDS, "payment"])
@pytest.mark.parametrize("effect", ["block", "everyone", "grant", "ask"])
def test_the_kind_never_changes_the_effect(kind, effect):
    assert _one_tool(tier=kind, effect=effect).effect == effect


def test_the_start_up_error_shows_lumoauths_own_sentence(no_lumoauth_env):
    """A 401 that mentions the clock is shown as LumoAuth wrote it."""
    sentence = "The assertion is not valid yet: check the clock of the machine that signed it."

    def transport(method, url, headers, body, timeout):
        return 401, {}, {"error": "invalid_server_key", "error_description": sentence}

    with pytest.raises(LumoAuthConfigError) as caught:
        make_provider(server_key=SERVER_KEY, runtime_transport=transport)
    assert f"LumoAuth's answer: {sentence}" in str(caught.value)
    assert SERVER_KEY[5:] not in str(caught.value) and "eyJ" not in str(caught.value)
