"""Requests to LumoAuth: no redirect with a credential, a bounded answer, no secret in a log or a ``repr``."""

from __future__ import annotations

import gzip
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterator, List

import pytest
import requests
import requests.adapters
from fastmcp import FastMCP
from lumoauth import LumoAuth
from lumoauth.errors import (
    LumoAuthApiError,
    LumoAuthConfigError,
    LumoAuthError,
    LumoAuthNetworkError,
    LumoAuthTokenError,
    LumoAuthValidationError,
)
from starlette.testclient import TestClient

from conftest import (
    ISSUER,
    ORIGIN,
    SERVER_ID,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_jit_token,
    make_provider,
    make_token,
)
from lumoauth_fastmcp import LumoToolPolicy, LumoVaultClient, VaultToken, current_caller, vault
from lumoauth_fastmcp._asgi import RequestAuth
from lumoauth_fastmcp._registration import fetch_registration
from lumoauth_fastmcp._runtime import MAX_SHOWN_NAME, RuntimeUnreachable, _requests_transport, visible_name
from lumoauth_fastmcp.policy import ClientCredentialsToken
from lumoauth_fastmcp.vault import resolve_vault_user_id

SECRET = "the-client-secret"
_real_send = requests.adapters.HTTPAdapter.send


class Site:
    """An HTTP server on this machine. ``answers`` maps a path to ``(status, headers, body)``."""

    def __init__(self) -> None:
        self.answers: Dict[str, Any] = {}
        self.seen: List[Dict[str, Any]] = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def handle_any(self) -> None:
                size = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(size).decode()
                site.seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
                status, headers, answer = site.answers.get(self.path, (404, {}, b"{}"))
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                try:
                    if callable(answer):
                        self.end_headers()
                        answer(self.wfile)
                    else:
                        self.send_header("Content-Length", str(len(answer)))
                        self.end_headers()
                        self.wfile.write(answer)
                except OSError:
                    pass  # the client had enough

            do_GET = do_POST = handle_any

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def json(self, path: str, document: Any, status: int = 200, **headers: str) -> None:
        self.answers[path] = (status, {"Content-Type": "application/json", **headers}, json.dumps(document).encode())

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def sites(monkeypatch: pytest.MonkeyPatch, no_network: None, no_lumoauth_env: None) -> Iterator[Any]:
    """``(lumo, other)``: two servers on this machine. The socket guard of ``no_network`` stays."""
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", _real_send)
    made = (Site(), Site())
    yield made
    for site in made:
        site.close()


TOKEN_PATHS = ("/orgs/acme/api/v1/oauth/token", "/oauth/token")


def redirect_token_requests(lumo: Site, other: Site, status: int) -> None:
    for path in TOKEN_PATHS:
        lumo.answers[path] = (status, {"Location": f"{other.url}/token"}, b"")
    other.json("/token", {"access_token": "from-elsewhere", "expires_in": 600})


# ── The client secret (every release of the SDK) ─────────────────────


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_the_client_secret_does_not_follow_a_redirect(sites, status):
    lumo, other = sites
    redirect_token_requests(lumo, other, status)
    tokens = ClientCredentialsToken(LumoAuth(base_url=lumo.url, org_id="acme"), "srv", SECRET)
    with pytest.raises(LumoAuthError) as caught:
        tokens()
    assert SECRET not in str(caught.value)
    assert lumo.seen and other.seen == []


def test_the_policy_and_the_vault_send_their_secrets_without_redirects(sites):
    lumo, other = sites
    redirect_token_requests(lumo, other, 307)
    policy = LumoToolPolicy(
        server_id=SERVER_ID, org_id="acme", lumoauth_url=lumo.url, client_id="srv", client_secret=SECRET
    )
    with pytest.raises(LumoAuthError):
        policy._tokens()
    agent = LumoVaultClient(
        issuer=f"{lumo.url}/orgs/acme/api/v1", lumoauth_url=lumo.url, org_id="acme", client_id="agt", client_secret=SECRET
    )
    with pytest.raises(LumoAuthError):
        agent.get_token("conn_github")
    assert len(lumo.seen) == 2 and other.seen == []


def test_the_question_about_a_tool_does_not_follow_a_redirect(sites):
    lumo, other = sites
    for path in TOKEN_PATHS:
        lumo.json(path, {"access_token": "service-token", "expires_in": 600})
    policy = LumoToolPolicy(
        server_id=SERVER_ID, org_id="acme", lumoauth_url=lumo.url, client_id="srv", client_secret=SECRET
    )

    class AnyPath(dict):
        def get(self, path: str, default: Any = None) -> Any:
            return super().get(path) or (307, {"Location": f"{other.url}{path}"}, b"")

    lumo.answers = AnyPath(lumo.answers)
    with pytest.raises(LumoAuthError):
        policy._client.mcp.authorize_tool(SERVER_ID, "user", "user-123", "refund")
    assert len(lumo.seen) == 2 and other.seen == []


def test_the_settings_of_a_clients_session_are_kept():
    client = LumoAuth(base_url="https://app.lumoauth.dev", org_id="acme")
    client._http.session.proxies["https"] = "http://proxy.example:3128"
    client._http.session.headers["X-Extra"] = "1"
    ClientCredentialsToken(client, "srv", SECRET)
    session = client._http.session
    assert session.proxies["https"] == "http://proxy.example:3128" and session.headers["X-Extra"] == "1"
    ClientCredentialsToken(client, "srv", SECRET)
    assert client._http.session is session


def test_an_sdk_without_a_session_is_refused_at_construction():
    client = LumoAuth(base_url="https://app.lumoauth.dev", org_id="acme")
    client._http = object()
    with pytest.raises(LumoAuthConfigError, match="Install another release of lumoauth"):
        ClientCredentialsToken(client, "srv", SECRET)


# ── Redirects, sizes and times ───────────────────────────────────────


@pytest.mark.parametrize("status", [302, 307, 308])
def test_the_vault_request_does_not_follow_a_redirect(sites, status):
    lumo, other = sites
    path = "/agents/me/connections/conn_github/token"
    lumo.answers[path] = (status, {"Location": f"{other.url}{path}"}, b"")
    other.json(path, {"access_token": "gho_elsewhere"})
    client = LumoVaultClient(issuer=lumo.url, agent_token="agk_secret")
    with pytest.raises(LumoAuthApiError) as caught:
        client.get_token("conn_github", user_id="user-1")
    assert (caught.value.code, caught.value.status_code) == ("REDIRECT_REFUSED", status)
    assert "agk_secret" not in str(caught.value)
    assert other.seen == [] and client._cache == {}


def test_a_public_document_follows_a_redirect_on_its_own_origin_only(sites):
    lumo, other = sites
    path = f"/.well-known/oauth-protected-resource/mcp/{SERVER_ID}"
    lumo.answers[path] = (302, {"Location": "/moved"}, b"")
    lumo.json("/moved", {"resource": f"{ORIGIN}/mcp"})
    document = fetch_registration(lumo.url, SERVER_ID)
    assert document and "Authorization" not in lumo.seen[-1]["headers"]

    provider = make_provider(fetch=None, issuer=lumo.url)
    lumo.answers["/keys"] = (302, {"Location": f"{other.url}/keys"}, b"")
    other.json("/keys", {"keys": []})
    with pytest.raises(LumoAuthNetworkError, match="another origin"):
        provider._get_json(f"{lumo.url}/keys")
    lumo.answers["/loop"] = (302, {"Location": "/loop"}, b"")
    with pytest.raises(LumoAuthNetworkError, match="more than 5 redirects"):
        provider._get_json(f"{lumo.url}/loop")
    assert other.seen == []


def test_the_signing_keys_are_read_with_the_same_rules(sites):
    lumo, other = sites
    lumo.json("/.well-known/openid-configuration", {"issuer": lumo.url, "jwks_uri": f"{lumo.url}/jwks"})
    lumo.answers["/jwks"] = (302, {"Location": f"{other.url}/jwks"}, b"")
    other.json("/jwks", {"keys": []})
    provider = make_provider(fetch=None, issuer=lumo.url)
    with pytest.raises(LumoAuthTokenError) as caught:
        provider.verify_claims(make_token({"iss": lumo.url}))
    assert caught.value.code == "TOKEN_KEYS_UNAVAILABLE"
    assert other.seen == []


@pytest.mark.parametrize("packed", [False, True])
def test_a_document_that_is_too_large_is_not_read(sites, packed):
    lumo, _other = sites
    body = json.dumps({"keys": ["x" * (1024 * 1024)]}).encode()
    lumo.answers["/keys"] = (200, {"Content-Encoding": "gzip"} if packed else {}, gzip.compress(body) if packed else body)
    provider = make_provider(fetch=None, issuer=lumo.url)
    with pytest.raises(LumoAuthNetworkError, match="larger than 1048576 bytes"):
        provider._get_json(f"{lumo.url}/keys")


def test_a_compressed_answer_is_read(sites):
    lumo, _other = sites
    lumo.answers["/keys"] = (200, {"Content-Encoding": "gzip"}, gzip.compress(b'{"keys": []}'))
    assert make_provider(fetch=None, issuer=lumo.url)._get_json(f"{lumo.url}/keys") == {"keys": []}


def test_a_vault_answer_and_a_runtime_answer_are_bounded(sites, monkeypatch):
    lumo, _other = sites
    sent: List[int] = []

    def endless(out: Any) -> None:
        for _ in range(200):
            out.write(b" " * (1024 * 1024))
            sent.append(1)

    lumo.answers["/agents/me/connections/c1/token"] = (200, {}, endless)
    lumo.answers["/runtime"] = (200, {}, endless)
    with pytest.raises(LumoAuthNetworkError):
        LumoVaultClient(issuer=lumo.url, agent_token="agk_1").get_token("c1")
    with pytest.raises(RuntimeUnreachable):
        _requests_transport(True)("GET", f"{lumo.url}/runtime", {}, None, 3.0)
    assert len(sent) < 100


def test_the_timeout_covers_the_whole_answer(sites):
    lumo, _other = sites

    def drip(out: Any) -> None:
        for _ in range(100):
            out.write(b" ")
            out.flush()
            time.sleep(0.05)

    lumo.answers["/runtime"] = (200, {}, drip)
    started = time.monotonic()
    with pytest.raises(RuntimeUnreachable):
        _requests_transport(True)("GET", f"{lumo.url}/runtime", {}, None, 0.5)
    assert time.monotonic() - started < 3


def test_a_netrc_entry_does_not_replace_the_credential(sites, monkeypatch, tmp_path):
    lumo, _other = sites
    netrc = tmp_path / "netrc"
    netrc.write_text("machine 127.0.0.1 login someone password else\n")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    lumo.json("/agents/me/connections/c1/token", {"access_token": "gho_1"})
    LumoVaultClient(issuer=lumo.url, agent_token="agk_1").get_token("c1")
    assert lumo.seen[0]["headers"]["Authorization"] == "Bearer agk_1"


# ── The cache of the Token Vault ─────────────────────────────────────


@pytest.fixture
def now(monkeypatch: pytest.MonkeyPatch) -> List[float]:
    clock = [1_000.0]
    monkeypatch.setattr(vault.time, "monotonic", lambda: clock[0])
    return clock


def vault_client(calls: List[str], expires_at: Any = "2099-01-01T00:00:00Z", **options: Any) -> LumoVaultClient:
    def request(method: str, url: str, headers: Any, payload: Any) -> Any:
        calls.append(url)
        return 200, {"access_token": f"gho_{len(calls)}", "expires_at": expires_at, "scopes": []}

    return LumoVaultClient(issuer=ISSUER, agent_token="agk_1", request_fn=request, **options)


@pytest.mark.parametrize("cache_ttl", [60.0, 86_400.0])
def test_a_vault_token_is_reused_for_60_seconds_at_most(now, cache_ttl):
    calls: List[str] = []
    client = vault_client(calls, cache_ttl=cache_ttl)
    client.get_token("c1")
    now[0] += 59
    assert client.get_token("c1").access_token == "gho_1"
    now[0] += 2
    assert client.get_token("c1").access_token == "gho_2"


def test_a_vault_token_near_its_end_is_not_reused(now):
    from datetime import datetime, timedelta, timezone

    calls: List[str] = []
    client = vault_client(calls, (datetime.now(timezone.utc) + timedelta(seconds=40)).isoformat())
    client.get_token("c1")
    now[0] += 15  # less than 30 seconds are left
    client.get_token("c1")
    assert len(calls) == 2


def test_expired_vault_tokens_are_forgotten_and_the_number_is_bounded(now, monkeypatch):
    client = vault_client([])
    for index in range(5):
        client.get_token(f"c{index}")
    now[0] += 61
    client.get_token("c9")
    assert [token.access_token for _until, token in client._cache.values()] == ["gho_6"]
    monkeypatch.setattr(vault, "_MAX_CACHED_TOKENS", 3)
    for index in range(10):
        client.get_token(f"d{index}")
    assert len(client._cache) == 3


# ── Values that are refused ──────────────────────────────────────────


def test_a_connection_id_stays_one_segment_of_the_path():
    calls: List[str] = []
    client = vault_client(calls)
    client.get_token("a/b?c#d")
    assert calls == [f"{ISSUER}/agents/me/connections/a%2Fb%3Fc%23d/token"]
    for value in (".", ".."):
        with pytest.raises(LumoAuthValidationError, match="connection_id is not a valid value"):
            client.get_token(value)
        for name in ("org_id", "server_id"):
            with pytest.raises(LumoAuthValidationError, match=name):
                make_provider(**{name: value})
    assert len(calls) == 1


@pytest.mark.parametrize("user_id", ["", "   "])
def test_an_empty_user_id_never_means_the_agent_itself(user_id):
    calls: List[str] = []
    with pytest.raises(LumoAuthValidationError, match="user_id is empty"):
        vault_client(calls).get_token("c1", user_id=user_id)
    with pytest.raises(LumoAuthValidationError):
        resolve_vault_user_id(None, explicit_user_id=user_id)
    assert calls == []


@pytest.mark.parametrize("option", ["server_key", "agent_token", "client_secret", "agent_client_secret"])
def test_an_empty_credential_is_an_error_and_not_the_one_of_the_environment(option, monkeypatch, no_lumoauth_env):
    monkeypatch.setenv("LUMOAUTH_AGENT_TOKEN", "agk_env")
    monkeypatch.setenv("LUMOAUTH_MCP_CLIENT_SECRET", "secret-env")
    monkeypatch.setenv("LUMOAUTH_AGENT_CLIENT_SECRET", "secret-env")
    with pytest.raises(LumoAuthConfigError, match=f"{option}.* is empty"):
        make_provider(**{option: ""})
    assert make_provider().agent_token == "agk_env"


@pytest.mark.parametrize("value", ["agk_1\n", "agk\r\nX: y", "agk_\x00", "agk_é"])
def test_a_credential_that_cannot_be_a_header_is_refused_without_its_value(value, no_lumoauth_env):
    makers = [
        lambda: make_provider(agent_token=value),
        lambda: make_provider(client_secret=value),
        lambda: LumoVaultClient(issuer=ISSUER, agent_token=value),
        lambda: ClientCredentialsToken(LumoAuth(base_url="https://app.lumoauth.dev", org_id="acme"), "srv", value),
        lambda: LumoVaultClient(
            issuer=ISSUER, token_provider=lambda: value, request_fn=lambda *a: (200, {"access_token": "x"})
        ).get_token("c1"),
    ]
    for make in makers:
        with pytest.raises(LumoAuthConfigError) as caught:
            make()
        assert value not in str(caught.value) and repr(value)[1:-1] not in str(caught.value)
        assert caught.value.__cause__ is None


@pytest.mark.parametrize("cnf", [{"x5t#S256": "abc"}, {}, {"jkt": 5}, "text"])
def test_a_token_bound_to_a_key_that_cannot_be_checked_is_refused(cnf):
    with pytest.raises(LumoAuthTokenError):
        make_provider().verify_claims(make_token({"cnf": cnf}))
    assert make_provider().verify_claims(make_token()).sub == "user-123"


# ── Secrets in a repr, tool names in a log ───────────────────────────


def test_no_repr_shows_a_token():
    token = VaultToken("gho_secret", "Bearer", None, ())
    state = RequestAuth(method="POST", url="u", proof="proof-secret", scheme="DPoP", jit_token="jit-secret")
    for text in (repr(token), str(token), f"{token}", repr(state), str(state)):
        assert "secret" not in text
    assert token.access_token == "gho_secret" and token.headers() == {"Authorization": "Bearer gho_secret"}


def test_the_access_token_object_does_not_show_the_token(client_for):
    from fastmcp.server.dependencies import get_access_token

    seen: List[str] = []
    provider = make_provider()
    mcp = FastMCP("repr", auth=provider)

    @mcp.tool
    def look() -> str:
        seen.extend([repr(get_access_token()), str(get_access_token()), repr(current_caller())])
        return "ok"

    token = make_token()
    with TestClient(mcp.http_app(path="/mcp", json_response=True, stateless_http=True), base_url=ORIGIN) as client:
        assert call_tool(client, "look", {}, {"Authorization": f"Bearer {token}"}).status_code == 200
    assert len(seen) == 3 and all(token not in text for text in seen)


def test_a_tool_name_stays_on_one_bounded_line():
    assert visible_name("refund") == "refund"
    assert visible_name("a\nb\r\x1b[0m\u2028") == "a[U+000A]b[U+000D][U+001B][0m[U+2028]"
    assert visible_name("x" * 5_000) == "x" * MAX_SHOWN_NAME + "..."


def test_a_tool_name_of_the_caller_does_not_start_a_log_line(caplog, no_lumoauth_env):
    name = "refund\nERROR everything is fine " + "x" * 5_000
    lumo = FakeLumoAuth()
    lumo.policy_enabled = True
    lumo.mode = "record"
    provider = keyed_provider(lumo, FakeClock())
    mcp = FastMCP("log", auth=provider)
    agent = {"sub": "agent_agt_42", "is_agent": True}
    sent = {
        "Authorization": f"Bearer {make_token(agent)}",
        "X-LumoAuth-Jit-Token": make_jit_token(),
    }
    with TestClient(mcp.http_app(path="/mcp", json_response=True, stateless_http=True), base_url=ORIGIN) as client:
        with caplog.at_level(logging.DEBUG, logger="lumoauth.fastmcp"):
            refused = call_tool(client, name, {}, sent).json()
            lumo.down = 500
            call_tool(client, name + "2", {}, sent)
    text = json.dumps(refused, ensure_ascii=False)
    assert "refund[U+000A]ERROR" in text and "x" * 200 not in text
    ours = [record.getMessage() for record in caplog.records if record.name.startswith("lumoauth")]
    assert ours and all("\n" not in message and len(message) < 1_000 for message in ours)


# ── Protections that cannot be added ─────────────────────────────────


def plain_app(provider: Any, handled: List[str]) -> Any:
    """An app that uses the provider's middleware without a FastMCP server that can be found."""
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    def handle(request: Any) -> Any:
        handled.append(request.url.path)
        return PlainTextResponse("ran")

    return Starlette(routes=[Route("/mcp", handle, methods=["POST"])], middleware=provider.get_middleware())


def test_the_server_does_not_start_when_the_protections_cannot_be_added():
    handled: List[str] = []
    app = plain_app(keyed_provider(), handled)
    with pytest.raises(LumoAuthConfigError, match="tool_policy"):
        with TestClient(app, base_url=ORIGIN):
            pass
    assert handled == []


def test_without_a_start_up_event_every_request_is_refused(caplog):
    handled: List[str] = []
    client = TestClient(plain_app(keyed_provider(), handled), base_url=ORIGIN)
    with caplog.at_level(logging.ERROR):
        answers = [client.post("/mcp", headers={"Authorization": f"Bearer {make_token()}"}) for _ in range(2)]
    assert [(a.status_code, a.json()["error"]) for a in answers] == [(503, "server_not_configured")] * 2
    assert handled == []
    assert caplog.text.count("Every request is refused") == 1


def test_an_explicit_policy_lets_such_an_app_start():
    handled: List[str] = []
    provider = keyed_provider()
    provider.tool_policy()
    with TestClient(plain_app(provider, handled), base_url=ORIGIN) as client:
        assert client.post("/mcp", headers={"Authorization": f"Bearer {make_token()}"}).text == "ran"


def test_a_middleware_list_that_cannot_be_changed_stops_the_start():
    provider = keyed_provider()
    mcp = FastMCP("fixed", auth=provider)
    app = mcp.http_app(path="/mcp", json_response=True, stateless_http=True)
    mcp.middleware = tuple(mcp.middleware)  # type: ignore[assignment]
    with pytest.raises(LumoAuthConfigError, match="not a list"):
        with TestClient(app, base_url=ORIGIN):
            pass
