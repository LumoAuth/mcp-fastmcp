"""Shared fixtures: a fake LumoAuth organization and a FastMCP app behind LumoAuthProvider."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, Iterator, List, Optional

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastmcp import FastMCP
from lumoauth._jose import b64url_encode, public_jwk, sign
from starlette.testclient import TestClient

from lumoauth_fastmcp import LumoAuthProvider, current_caller

ISSUER = "https://app.lumoauth.dev/orgs/acme/api/v1"
ORIGIN = "https://mcp.example.com"
RESOURCE = f"{ORIGIN}/mcp"
SERVER_ID = "mcp_0123456789abcdef01234567"

SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWKS = {"keys": [dict(public_jwk(SIGNING_KEY.public_key()), kid="k1", alg="RS256", use="sig")]}

ACCEPT = "application/json, text/event-stream"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "1.0"},
    },
}


def make_token(claims: Optional[Dict[str, Any]] = None, *, header: Optional[Dict[str, Any]] = None) -> str:
    now = int(time.time())
    hdr = {"typ": "at+jwt", "alg": "RS256", "kid": "k1"}
    hdr.update(header or {})
    body: Dict[str, Any] = {
        "iss": ISSUER,
        "sub": "user-123",
        "aud": RESOURCE,
        "client_id": "https://client.example.com/metadata.json",
        "exp": now + 600,
        "iat": now - 5,
        "jti": f"jti-{now}-{id(claims)}",
        "scope": "mcp:read",
    }
    body.update(claims or {})
    h = b64url_encode(json.dumps(hdr, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(body, separators=(",", ":")).encode())
    return f"{h}.{p}.{b64url_encode(sign(SIGNING_KEY, 'RS256', f'{h}.{p}'.encode()))}"


_UNSET: Any = object()


def make_jit_token(
    claims: Optional[Dict[str, Any]] = None,
    *,
    permissions: Any = _UNSET,
    header: Optional[Dict[str, Any]] = None,
    key: Any = None,
) -> str:
    """A JIT token as LumoAuth issues it for an approved request
    (``JwtService::generateJitToken``): ``typ: JWT``, ``aud`` = the
    organization slug, the approval in ``permissions.authorization_details``.
    Defaults: the agent ``agt_42`` on its own. ``permissions=None`` leaves the
    claim out; a dict is merged into the defaults (a ``None`` value removes
    that member). ``key`` signs with another key (a forgery)."""
    now = int(time.time())
    hdr: Dict[str, Any] = {"typ": "JWT", "alg": "RS256", "kid": "k1"}
    hdr.update(header or {})
    hdr = {k: v for k, v in hdr.items() if v is not None}
    perms: Optional[Dict[str, Any]] = {
        "jit_request_id": "jit_req_99",
        "task_id": "task_1",
        "agent_id": "agt_42",
        "agent_name": "invoice-agent",
        "risk_level": "high",
        "authorization_details": [{"type": "payment_initiation", "actions": ["wire"]}],
    }
    if permissions is None:
        perms = None
    elif permissions is not _UNSET:
        perms.update(permissions)
        perms = {k: v for k, v in perms.items() if v is not None}
    body: Dict[str, Any] = {
        "iss": ISSUER,
        "sub": "agent_agt_42",
        "aud": "acme",
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 300,
        "jti": f"jit-{now}-{id(claims)}",
        "jit": True,
        "task_id": "task_1",
    }
    if perms is not None:
        body["permissions"] = perms
    body.update(claims or {})
    body = {k: v for k, v in body.items() if v is not None}
    h = b64url_encode(json.dumps(hdr, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(body, separators=(",", ":")).encode())
    signer = key or SIGNING_KEY
    return f"{h}.{p}.{b64url_encode(sign(signer, 'RS256', f'{h}.{p}'.encode()))}"


def fake_fetch(url: str) -> Any:
    documents = {
        f"{ISSUER}/.well-known/openid-configuration": {
            "issuer": ISSUER,
            "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        },
        f"{ISSUER}/.well-known/jwks.json": JWKS,
        f"{ISSUER}/.well-known/oauth-authorization-server": {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/oauth/authorize",
            "token_endpoint": f"{ISSUER}/oauth/token",
            "code_challenge_methods_supported": ["S256"],
        },
        f"{ISSUER}/.well-known/oauth-protected-resource/mcp/{SERVER_ID}": registration_document(),
    }
    if url not in documents:
        raise AssertionError(f"unexpected fetch of {url}")
    return documents[url]


def registration_document(*, require_dpop: bool = False, scopes: List[str] | None = None) -> Dict[str, Any]:
    document: Dict[str, Any] = {
        "resource": RESOURCE,
        # The provider publishes its configured issuer and never copies this
        # value; older LumoAuth releases put the metadata URL here.
        "authorization_servers": [ISSUER],
        "bearer_methods_supported": ["header"],
        "scopes_supported": scopes if scopes is not None else ["mcp:read"],
    }
    if require_dpop:
        document["dpop_bound_access_tokens_required"] = True
        document["dpop_signing_alg_values_supported"] = ["ES256", "RS256"]
    return document


def build_server(provider: LumoAuthProvider, **fastmcp_kwargs: Any) -> FastMCP:
    mcp = FastMCP("test", auth=provider, **fastmcp_kwargs)

    @mcp.tool
    def whoami() -> dict:
        caller = current_caller()
        assert caller is not None
        return {
            "sub": caller.sub,
            "is_agent": caller.is_agent,
            "agent_id": caller.agent_id,
            "actor": caller.actor,
            "scopes": list(caller.scopes),
        }

    @mcp.tool
    def refund(invoice_id: str) -> str:
        return f"refunded {invoice_id}"

    return mcp


def make_provider(**overrides: Any) -> LumoAuthProvider:
    options: Dict[str, Any] = {
        "issuer": ISSUER,
        "server_id": SERVER_ID,
        "registration": registration_document(),
        "fetch": fake_fetch,
    }
    options.update(overrides)
    return LumoAuthProvider(**options)


@pytest.fixture
def client_for():
    """``client_for(provider, **fastmcp_kwargs)`` -> a running TestClient."""
    clients: List[TestClient] = []

    def factory(provider: LumoAuthProvider, **fastmcp_kwargs: Any) -> TestClient:
        app = build_server(provider, **fastmcp_kwargs).http_app(
            path="/mcp", json_response=True, stateless_http=True
        )
        client = TestClient(app, base_url=ORIGIN)
        client.__enter__()
        clients.append(client)
        return client

    yield factory
    for client in clients:
        client.__exit__(None, None, None)


def rpc(client: TestClient, payload: Dict[str, Any], headers: Dict[str, str]) -> Any:
    response = client.post(
        "/mcp",
        json=payload,
        headers={"Accept": ACCEPT, "MCP-Protocol-Version": "2025-11-25", **headers},
    )
    return response


def call_tool(client: TestClient, name: str, arguments: Dict[str, Any], headers: Dict[str, str]) -> Any:
    return rpc(
        client,
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
        headers,
    )


def _is_loopback(host: Any) -> bool:
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    host = host.strip("[]").lower()
    return host in ("localhost", "::1", "") or host.startswith("127.")


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No test sends anything over the network.

    The guard sits at the socket: a connection, a datagram or a name lookup
    for an address that is not this machine fails before a byte leaves it.
    That covers ``requests``, ``httpx``, ``urllib`` and any other client. A
    test that reaches the guard has forgotten a fake. ``blocked_requests``
    records what was stopped.

    The ``requests`` sender is stopped one level higher too, so that the
    record names the method and the address of the request.
    """
    import socket

    import requests.adapters

    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_sendto = socket.socket.sendto
    real_getaddrinfo = socket.getaddrinfo

    def local(sock: Any, address: Any) -> bool:
        if sock.family not in (socket.AF_INET, socket.AF_INET6):
            return True  # a Unix socket of this machine
        return isinstance(address, tuple) and bool(address) and _is_loopback(address[0])

    def stop(what: str) -> OSError:
        blocked_requests.append(what)
        return OSError(f"tests make no network calls (blocked: {what})")

    def connect(self: Any, address: Any) -> Any:
        if not local(self, address):
            raise stop(f"connect {address!r}")
        return real_connect(self, address)

    def connect_ex(self: Any, address: Any) -> Any:
        if not local(self, address):
            raise stop(f"connect {address!r}")
        return real_connect_ex(self, address)

    def sendto(self: Any, data: Any, *rest: Any) -> Any:
        address = rest[-1] if rest else None
        if not local(self, address):
            raise stop(f"sendto {address!r}")
        return real_sendto(self, data, *rest)

    def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host is not None and not _is_loopback(host):
            blocked_requests.append(f"lookup {host!r}")
            raise socket.gaierror(f"tests make no network calls (blocked: lookup {host!r})")
        return real_getaddrinfo(host, *args, **kwargs)

    def refuse(self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
        blocked_requests.append(f"{request.method} {request.url}")
        raise requests.exceptions.ConnectionError(
            f"tests make no network calls (blocked: {request.method} {request.url})"
        )

    blocked_requests.clear()
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", refuse)
    yield


#: What :func:`no_network` stopped in the current test.
blocked_requests: List[str] = []


@pytest.fixture
def no_lumoauth_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in (
        "LUMOAUTH_URL",
        "LUMOAUTH_ORG_ID",
        "LUMOAUTH_ISSUER",
        "LUMOAUTH_MCP_SERVER_ID",
        "LUMOAUTH_MCP_RESOURCE",
        "LUMOAUTH_MCP_CLIENT_ID",
        "LUMOAUTH_MCP_CLIENT_SECRET",
        "LUMOAUTH_MCP_SERVER_KEY",
        "LUMOAUTH_MCP_OUTAGE_GRACE",
        "LUMOAUTH_MCP_REPORT_OUTCOMES",
        "LUMOAUTH_AGENT_TOKEN",
        "LUMOAUTH_AGENT_CLIENT_ID",
        "LUMOAUTH_AGENT_CLIENT_SECRET",
        "AGENT_CLIENT_ID",
        "AGENT_CLIENT_SECRET",
    ):
        monkeypatch.delenv(name, raising=False)
    yield


# ── A fake LumoAuth for the calls made with the server key ───────────

import base64  # noqa: E402
import hashlib  # noqa: E402
import os  # noqa: E402

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from lumoauth._jose import b64url_decode  # noqa: E402

from lumoauth_fastmcp._runtime import RuntimeUnreachable  # noqa: E402
from lumoauth_fastmcp.tool_hash import tool_definition_hash  # noqa: E402

RUNTIME_BASE = f"{ISSUER}/mcp/servers/{SERVER_ID}"
REVIEW_URL = "https://app.lumoauth.dev/orgs/acme/portal/mcp-servers/12#tools"


def new_server_key() -> tuple:
    """``(lmsk_… text, Ed25519 public key)`` of a new server key."""
    seed = os.urandom(32)
    text = "lmsk_" + base64.urlsafe_b64encode(seed).rstrip(b"=").decode("ascii")
    return text, Ed25519PrivateKey.from_private_bytes(seed).public_key()


SERVER_KEY, SERVER_PUBLIC_KEY = new_server_key()


class FakeClock:
    """Monotonic and wall time that move only when a test says so."""

    def __init__(self) -> None:
        self._monotonic = 1_000.0
        self._offset = 0.0

    def monotonic(self) -> float:
        return self._monotonic

    def time(self) -> float:
        return time.time() + self._offset

    def advance(self, seconds: float) -> None:
        self._monotonic += seconds


class FakeLumoAuth:
    """LumoAuth's run-time endpoints and ``/jit/redeem``, as a ``runtime_transport``.

    Every run-time call must carry a valid server-key assertion, and an
    assertion is taken once by the calls that change something. ``calls``
    records ``(method, path, body)`` and ``headers`` the headers of the same
    call; ``down`` makes every call fail like an outage.
    """

    def __init__(self, public_key: Any = None) -> None:
        self.public_key = public_key or SERVER_PUBLIC_KEY
        self.calls: List[tuple] = []
        self.urls: List[str] = []
        self.down: Any = None  # "network", or an HTTP status such as 503 or 429
        self.status = "active"
        self.require_dpop = False
        self.scopes = ["mcp:read"]
        self.checks = {"strict_ttl": 5, "relaxed_ttl": 60, "refresh_interval": 60}
        self.policy_enabled = False
        self.rules = {
            "read": "everyone",
            "write": "grant",
            "execute": "grant",
            "external": "grant",
            "destructive": "block",
            "admin": "grant",
        }
        self.mode = "enforce"
        self.baseline_at: Optional[str] = None
        self.approved: Dict[str, Optional[str]] = {}
        self.tiers: Dict[str, str] = {}
        self.effects: Dict[str, str] = {}  # tool -> effect; "absent" leaves the member out
        self.approvals: Dict[str, Dict[str, Any]] = {}
        self.inactive: Dict[str, str] = {}  # token -> reason
        self.grants: set = set()  # (subject type, subject id, tool)
        self.events: List[Dict[str, Any]] = []
        self.reports: List[Dict[str, Any]] = []
        self.hash_override: Dict[str, str] = {}
        self.headers: List[Dict[str, str]] = []
        self.jtis: List[str] = []  # the jti of every run-time call, in order
        self.spent: set = set()  # jti values that a single-use call took
        self.action_ids: List[str] = []  # the Lumo-Action-Id of every allowed single decision
        self.send_action_id = True
        self.max_age: Dict[str, Any] = {}  # tool -> max_age; "absent" leaves the member out
        self.limits: Dict[tuple, Dict[str, Any]] = {}  # (subject id, tool) or (None, tool) -> answer
        # /jit/redeem
        self.redeems: List[Dict[str, Any]] = []
        self.redeem_down: Any = None  # "network", "text", or (status, body)
        self.redeem_answers: Dict[str, tuple] = {}  # token -> (status, body)
        self.single_use = False
        self.redeemed_tokens: set = set()

    # -- helpers for tests --

    def outcomes(self) -> List[Dict[str, Any]]:
        return [event for event in self.events if event.get("type") == "tool_outcome"]

    def authorize_calls(self) -> List[Dict[str, Any]]:
        """The bodies of the single-tool decisions, in order."""
        return [body for (_m, path, body) in self.calls if path == "/tools/authorize" and "tool" in body]

    def header_of(self, suffix: str, name: str) -> List[Optional[str]]:
        return [
            headers.get(name)
            for (_m, path, _b), headers in zip(self.calls, self.headers)
            if path == suffix
        ]

    def paths(self, suffix: str) -> List[tuple]:
        return [call for call in self.calls if call[1] == suffix]

    def approve(self, name: str, definition_hash: str) -> None:
        self.approved[name] = definition_hash

    def config_document(self) -> Dict[str, Any]:
        tools = []
        for name, approved in self.approved.items():
            tier = self.tiers.get(name, "write")
            entry: Dict[str, Any] = {
                "name": name,
                "approved_hash": approved,
                "tier": tier,
                "effect": self.effects.get(name, self.rules.get(tier, self.rules["write"])),
            }
            if entry["effect"] == "absent":
                del entry["effect"]
            if name in self.approvals:
                entry["approval"] = self.approvals[name]
            tools.append(entry)
        return {
            "server_id": SERVER_ID,
            "status": self.status,
            "resource": RESOURCE,
            "require_dpop": self.require_dpop,
            "scopes_supported": self.scopes,
            "token_lifetime": 600,
            "checks": self.checks,
            "tool_policy": {"enabled": self.policy_enabled, "rules": self.rules},
            "tool_pinning": {"mode": self.mode, "baseline_at": self.baseline_at},
            "tools": tools,
            "review_url": REVIEW_URL,
        }

    # -- the transport --

    def _check_assertion(self, headers: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """The claims of a valid assertion, else ``None``."""
        value = headers.get("Authorization", "")
        if not value.startswith("Bearer ") or value.count(".") != 2:
            return None
        head, body, signature = value[7:].split(".")
        header = json.loads(b64url_decode(head))
        claims = json.loads(b64url_decode(body))
        raw = self.public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        try:
            self.public_key.verify(b64url_decode(signature), f"{head}.{body}".encode())
        except Exception:
            return None
        now = time.time()
        valid = (
            header == {"alg": "EdDSA", "typ": "lumoauth-mcp-server+jwt", "kid": hashlib.sha256(raw).hexdigest()[:16]}
            and claims["iss"] == claims["sub"] == SERVER_ID
            and claims["aud"] == ISSUER
            # LumoAuth refuses an assertion that lives longer than 60 seconds.
            and 0 < claims["exp"] - claims["iat"] <= 60
            and claims["iat"] - 60 <= now < claims["exp"] + 60
            and isinstance(claims.get("jti"), str)
            and re.fullmatch(r"[A-Za-z0-9._~-]{16,128}", claims["jti"]) is not None
        )
        return claims if valid else None

    def __call__(self, method: str, url: str, headers: Dict[str, str], body: Any, timeout: float) -> tuple:
        if url == ISSUER + "/jit/redeem":
            return self._redeem(method, headers, body, timeout)
        assert url.startswith(RUNTIME_BASE + "/"), url
        assert timeout == 3.0
        path = url[len(RUNTIME_BASE) :]
        self.urls.append(url)
        self.calls.append((method, path, body))
        self.headers.append(dict(headers))
        if self.down == "network":
            raise RuntimeUnreachable("cannot reach LumoAuth: connection refused")
        if self.down is not None:
            return self.down, {"Retry-After": "1"}, {"error": "unavailable"}
        claims = self._check_assertion(headers)
        if claims is None:
            return 401, {}, {"error": "invalid_server_key"}
        jti = claims["jti"]
        self.jtis.append(jti)
        single = isinstance(body, dict) and "tool" in body
        if (method, path) in (("POST", "/runtime/tools"), ("POST", "/runtime/events")) or (
            (method, path) == ("POST", "/tools/authorize") and single
        ):
            # These calls take an assertion once.
            if jti in self.spent:
                return 401, {}, {"error": "assertion_used"}
            self.spent.add(jti)
        if (method, path) == ("GET", "/runtime/config"):
            return 200, {}, self.config_document()
        if (method, path) == ("POST", "/runtime/token-status"):
            reason = self.inactive.get(body["token"])
            if reason:
                return 200, {}, {"active": False, "reason": reason}
            return 200, {}, {"active": True, "exp": int(time.time()) + 600}
        if (method, path) == ("POST", "/runtime/tools"):
            return 200, {}, self._report(body)
        if (method, path) == ("POST", "/runtime/events"):
            return self._events(body)
        if (method, path) == ("POST", "/tools/authorize"):
            return self._authorize(body)
        return 404, {}, {"error": "not_found"}

    _REFUSAL_MEMBERS = {"type", "reason", "tool", "count"}
    _OUTCOME_MEMBERS = {"type", "action_id", "tool", "outcome", "duration_ms", "error_code", "traceparent"}

    def _events(self, body: Dict[str, Any]) -> tuple:
        events = body["events"]
        refusals = [event for event in events if event.get("type") == "request_refused"]
        outcomes = [event for event in events if event.get("type") == "tool_outcome"]
        if len(events) > 100 or len(refusals) > 20 or len(refusals) + len(outcomes) != len(events):
            return 400, {}, {"error": "invalid_request"}
        for event in refusals:
            if set(event) - self._REFUSAL_MEMBERS:
                return 400, {}, {"error": "invalid_request"}
        for event in outcomes:
            if (
                set(event) - self._OUTCOME_MEMBERS
                or not re.fullmatch(r"act_[0-9a-f]{24}", str(event.get("action_id")))
                or event.get("outcome") not in ("succeeded", "failed", "not_run")
                or not isinstance(event.get("tool"), str)
            ):
                return 400, {}, {"error": "invalid_request"}
        self.events.extend(events)
        return 202, {}, {"accepted": len(events)}

    def _redeem(self, method: str, headers: Dict[str, str], body: Any, timeout: float) -> tuple:
        """``POST /jit/redeem``: the bearer is the token that carries the approval."""
        assert method == "POST"
        assert timeout == 5.0
        value = headers.get("Authorization", "")
        assert value.startswith("Bearer ")
        token = value[7:]
        self.redeems.append({"token": token, "body": body, "headers": dict(headers)})
        if self.redeem_down == "network":
            raise RuntimeUnreachable("cannot reach LumoAuth: connection refused")
        if self.redeem_down == "text":
            return 200, {}, None  # a body that is not JSON
        if self.redeem_down is not None:
            return self.redeem_down[0], dict(self.redeem_down[2]) if len(self.redeem_down) > 2 else {}, self.redeem_down[1]
        if not isinstance(body, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(body.get("call_sha256"))):
            return 400, {}, {"redeemed": False, "error": "invalid_request"}
        if set(body) - {"call_sha256", "amount", "currency"}:
            return 400, {}, {"redeemed": False, "error": "invalid_request"}
        if token in self.redeem_answers:
            status, answer = self.redeem_answers[token]
            return status, {}, answer
        if self.single_use and token in self.redeemed_tokens:
            return 409, {}, {"redeemed": False, "error": "grant_used"}
        self.redeemed_tokens.add(token)
        return 200, {}, {"redeemed": True, "grant_id": "jit_0123456789abcdef", "uses_left": 0}

    def _report(self, body: Dict[str, Any]) -> Dict[str, Any]:
        self.reports.append(body)
        created = self.baseline_at is None
        listed = []
        for item in body["tools"]:
            definition = item["definition"]
            name = definition["name"]
            digest = self.hash_override.get(name) or tool_definition_hash(definition)
            # LumoAuth classifies a definition; an administrator may override the tier.
            read_only = (definition.get("annotations") or {}).get("readOnlyHint") is True
            self.tiers.setdefault(name, "read" if read_only else "write")
            if created:
                self.approved[name] = digest
            else:
                self.approved.setdefault(name, None)
            listed.append(
                {
                    "name": name,
                    "hash": digest,
                    "approved_hash": self.approved[name],
                    "approved": self.approved[name] == digest,
                }
            )
        if created:
            self.baseline_at = "2026-12-24T10:00:00+00:00"
        return {
            "mode": self.mode,
            "baseline_created": created,
            "tools": listed,
            "rejected": [],
            "review_url": REVIEW_URL,
        }

    def _decision(self, subject: Dict[str, str], tool: str, approval: Optional[str] = None) -> Dict[str, Any]:
        tier = self.tiers.get(tool, "write")
        effect = self.effects.get(tool, self.rules.get(tier, self.rules["write"]))
        if effect == "block":
            return {"allowed": False, "reason": "blocked_by_policy", "tier": tier, "effect": effect}
        if effect == "everyone":
            return {"allowed": True, "reason": "everyone", "tier": tier, "effect": effect}
        if effect == "ask" and approval == "verified":
            return {"allowed": True, "reason": "approved", "tier": tier, "effect": effect}
        allowed = (subject["type"], subject["id"], tool) in self.grants
        reason = "granted" if allowed else ("approval_required" if effect == "ask" else "no_matching_grant")
        return {"allowed": allowed, "reason": reason, "tier": tier, "effect": effect}

    def _authorize(self, body: Dict[str, Any]) -> tuple:
        subject = body["subject"]
        if "tools" in body:
            assert len(body["tools"]) <= 200
            decisions = {}
            for tool in body["tools"]:
                decision = self._decision(subject, tool)
                decisions[tool] = {"allowed": decision["allowed"], "reason": decision["reason"]}
            return 200, {}, {"decisions": decisions}
        assert set(body) <= {"subject", "tool", "approval", "on_behalf_of", "actor"}, body
        tool = body["tool"]
        decision = self._decision(subject, tool, body.get("approval"))
        decision["subject"] = subject
        decision["resource"] = {"type": "mcp_tool", "id": f"{SERVER_ID}/{tool}"}
        if not decision["allowed"]:
            return 403, {}, decision
        # A limit is counted only for a call that the policy allows.
        limit = self.limits.get((subject["id"], tool)) or self.limits.get((None, tool))
        if limit is not None:
            answer = {
                "allowed": False,
                "reason": "limit_exceeded",
                "tier": decision["tier"],
                "effect": decision["effect"],
                **limit,
            }
            headers = {}
            if isinstance(limit.get("retry_after"), int):
                headers["Retry-After"] = str(limit["retry_after"])
            return 403, headers, answer
        max_age = self.max_age.get(tool, 60)
        if max_age != "absent":
            decision["max_age"] = max_age
        headers = {}
        if self.send_action_id:
            action_id = "act_" + format(len(self.action_ids) + 1, "024x")
            self.action_ids.append(action_id)
            headers["Lumo-Action-Id"] = action_id
        return 200, headers, decision


def keyed_provider(lumo: Optional[FakeLumoAuth] = None, clock: Optional[FakeClock] = None, **overrides: Any) -> LumoAuthProvider:
    """A provider with a server key that talks to a :class:`FakeLumoAuth`."""
    options: Dict[str, Any] = {
        "server_key": SERVER_KEY,
        "runtime_transport": lumo or FakeLumoAuth(),
        "_clock": clock or FakeClock(),
    }
    options.update(overrides)
    provider = make_provider(**options)
    if provider._events is not None:
        # Events go out in the calling thread, and no timer outlives a test.
        provider._events._spawn = lambda work: work()
        provider._events._defer = None
    return provider


def tool_names(client: TestClient, token: str) -> List[str]:
    response = rpc(client, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, {"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    return sorted(tool["name"] for tool in response.json()["result"]["tools"])


def tool_result(response: Any) -> Dict[str, Any]:
    """``{"ok": bool, "text": str}`` of a ``tools/call`` answer."""
    assert response.status_code == 200, (response.status_code, response.text)
    body = response.json()
    if "error" in body:
        return {"ok": False, "text": json.dumps(body["error"])}
    result = body["result"]
    text = " ".join(part.get("text", "") for part in result.get("content", []))
    return {"ok": not result.get("isError"), "text": text}
