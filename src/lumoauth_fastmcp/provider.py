"""FastMCP auth provider for MCP servers registered in LumoAuth.

LumoAuth is the authorization server: it registers MCP clients (Client ID
Metadata Documents or dynamic registration), shows consent, and issues
access tokens whose ``aud`` is the MCP server's Resource URI. The FastMCP
server is a pure resource server. This provider gives it the four things
the MCP authorization specification asks of one:

- RFC 9728 protected resource metadata at the server's own origin, naming
  the LumoAuth organization as the authorization server;
- a ``401`` challenge that points clients at that document;
- local verification of LumoAuth ``at+jwt`` tokens: signature against the
  organization JWKS, issuer, audience, expiry, refusal of portal test
  tokens, and the RFC 9449 DPoP binding when the token is sender-constrained;
- the verified caller (user or agent, delegation chain, scopes) for tools.

Three lines::

    from fastmcp import FastMCP
    from lumoauth_fastmcp import LumoAuthProvider

    mcp = FastMCP("Invoices", auth=LumoAuthProvider())

with ``LUMOAUTH_ORG_ID`` and ``LUMOAUTH_MCP_SERVER_ID`` in the environment.
The provider reads the rest (Resource URI, advertised scopes, whether DPoP
is required) from the server's registration in LumoAuth at start-up, and
again every 60 seconds while it runs.

With ``LUMOAUTH_MCP_SERVER_KEY`` the same three lines also give:

- the stop check: LumoAuth confirms the caller's token before a tool call
  that may change state (:mod:`lumoauth_fastmcp._stop`);
- tool pinning: a tool whose definition is new or changed is withheld until
  an administrator approves it (:mod:`lumoauth_fastmcp._pins`);
- the per-tool policy and LumoAuth's limits, switched on and off on the
  registration (:mod:`lumoauth_fastmcp.policy`);
- reports to LumoAuth's audit log: counts of the requests that this server
  rejected, and the outcome of each tool call that LumoAuth allowed
  (:mod:`lumoauth_fastmcp._events`).

With or without the key, an approval (``require_jit``, ``ensure_jit``) is a
JIT token in the ``X-LumoAuth-Jit-Token`` header, and it is redeemed at
LumoAuth for the exact call before its tool runs
(:mod:`lumoauth_fastmcp._redeem`).
"""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
import time
from functools import partial
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple, Union
from urllib.parse import quote, urlsplit

import anyio
from fastmcp.server.auth import AccessToken, AuthProvider
from lumoauth.errors import (
    LumoAuthConfigError,
    LumoAuthError,
    LumoAuthNotFoundError,
    LumoAuthTokenError,
)
from lumoauth.verify import (
    AccessTokenClaims,
    AccessTokenVerifier,
    DpopRequest,
    InMemoryReplayCache,
    JwksCache,
    ReplayCache,
)
from mcp.server.auth.routes import build_resource_metadata_url, cors_middleware
from pydantic import AnyHttpUrl
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import Scope

from lumoauth_fastmcp._asgi import (
    UNKNOWN_RPC,
    LumoAuthHttpMiddleware,
    RequestAuth,
    RpcPeek,
    current_request_auth,
)
from lumoauth_fastmcp._events import Events
from lumoauth_fastmcp._http import checked_secret, path_segment, read_json_document
from lumoauth_fastmcp._redeem import JIT_DETAILS_CLAIM, Redeemer
from lumoauth_fastmcp._jit import JitTokenClaims, org_id_from_issuer, verify_jit_token
from lumoauth_fastmcp._pins import ToolPins
from lumoauth_fastmcp._registration import (
    DEFAULT_DPOP_ALGS,
    Registration,
    RegistrationNotFound,
    fetch_registration,
)
from lumoauth_fastmcp._runtime import (
    DEFAULT_REFRESH_INTERVAL,
    DEFAULT_RELAXED_TTL,
    DEFAULT_STRICT_TTL,
    Clock,
    RuntimeClient,
    RuntimeConfig,
    RuntimeRefused,
    RuntimeUnreachable,
    Transport,
    backoff,
    describe_tools,
    plain_text,
)
from lumoauth_fastmcp._server_key import ServerAssertions, ServerKey
from lumoauth_fastmcp._stop import (
    INACTIVE,
    INACTIVE_MESSAGE,
    NOT_CONFIGURED,
    NOT_CONFIGURED_MESSAGE,
    UNREACHABLE,
    UNREACHABLE_MESSAGE,
    StopChecks,
)
from lumoauth_fastmcp._resource import matching_audiences, origin_of, same_resource
from lumoauth_fastmcp.caller import LumoAccessToken
from lumoauth_fastmcp.checks import JIT_TOKEN_ERROR_CLAIM, scope_covered

__all__ = ["LumoAuthProvider", "DEFAULT_LUMOAUTH_URL"]

DEFAULT_LUMOAUTH_URL = "https://app.lumoauth.dev"
_METADATA_TTL = 3600.0
#: The server's own metadata follows the registration, which is read again
#: while the server runs: clients may keep a copy for five minutes.
_RESOURCE_METADATA_TTL = 300.0
DEFAULT_OUTAGE_GRACE = 30.0
MAX_OUTAGE_GRACE = 300.0

_SERVER_DISABLED = "This MCP server is switched off in LumoAuth."
_KEY_WHERE = (
    "Copy the key from the MCP server's page in the LumoAuth portal (AI Agents > MCP servers, "
    "then 'Server key') and set LUMOAUTH_MCP_SERVER_KEY to it."
)
#: The registration needs the server key and none is set: the answer to every
#: tool call, and the warning in the log.
KEY_REQUIRED_MESSAGE = (
    "This MCP server's registration needs its server key, so tool calls are refused. Set "
    "LUMOAUTH_MCP_SERVER_KEY to the key from the MCP server's page in the LumoAuth portal "
    "('Server key'), or switch off 'Per-tool grants' there."
)
_MAX_CACHED_VERIFIERS = 8

logger = logging.getLogger("lumoauth.fastmcp")


def _unverified_payload(token: str) -> Dict[str, Any]:
    """The JWT payload without any check, to pick the verifier. Never trusted."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        segment = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(segment))
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


#: Standard environment name -> the earlier names of the same value, in the
#: order in which they are read (the list is ``sdk-contract/env.json``).
_EARLIER_ENV_NAMES: Dict[str, Tuple[str, ...]] = {
    "LUMOAUTH_AGENT_CLIENT_ID": ("AGENT_CLIENT_ID",),
    "LUMOAUTH_AGENT_CLIENT_SECRET": ("AGENT_CLIENT_SECRET",),
}
#: One warning per pair of names in one process.
_env_conflicts_logged: Set[Tuple[str, str]] = set()


def _env_value(name: str, environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The value of the standard *name*, else of its first non-empty earlier name.

    An unset name and an empty string are the same: both give the next name,
    and ``None`` when no name has a value. When the standard name and an
    earlier name hold different values, the standard name is used and one
    warning names the two variables. A value is never logged.
    """
    source = os.environ if environ is None else environ
    value = source.get(name) or None
    for earlier in _EARLIER_ENV_NAMES.get(name, ()):
        old = source.get(earlier) or None
        if old is None:
            continue
        if value is None:
            return old
        if old != value and (name, earlier) not in _env_conflicts_logged:
            _env_conflicts_logged.add((name, earlier))
            logger.warning(
                "%s and %s are both set, with different values. %s is used: remove %s.",
                name,
                earlier,
                name,
                earlier,
            )
    return value


def _switch_on(text: Optional[str]) -> bool:
    """An on/off environment value. Only ``0``, ``false``, ``no`` and ``off`` switch off."""
    return (text or "").strip().lower() not in ("0", "false", "no", "off")


def _outage_grace(option: Optional[float], env_value: Optional[str]) -> float:
    """The grace period in seconds, from the option or ``LUMOAUTH_MCP_OUTAGE_GRACE``."""
    raw: Any = option if option is not None else (env_value.strip() if env_value else None)
    if raw is None or raw == "":
        return DEFAULT_OUTAGE_GRACE
    try:
        if isinstance(raw, bool):
            raise ValueError
        value = float(raw)
    except (TypeError, ValueError):
        value = -1.0
    if not 0 <= value <= MAX_OUTAGE_GRACE:
        raise LumoAuthConfigError(
            "outage_grace (LUMOAUTH_MCP_OUTAGE_GRACE) is a number of seconds from 0 to "
            f"{int(MAX_OUTAGE_GRACE)}: 0 refuses a state-changing tool call as soon as LumoAuth "
            "cannot be reached."
        )
    return value


def _seconds(value: float) -> str:
    return f"{value:g} s"


class LumoAuthProvider(AuthProvider):
    """Protects a FastMCP server with LumoAuth.

    Every argument is optional and falls back to an environment variable:

    ==========================  ==============================
    Argument                    Environment variable
    ==========================  ==============================
    ``org_id``                  ``LUMOAUTH_ORG_ID``
    ``server_id``               ``LUMOAUTH_MCP_SERVER_ID``
    ``resource``                ``LUMOAUTH_MCP_RESOURCE``
    ``lumoauth_url``            ``LUMOAUTH_URL``
    ``issuer``                  ``LUMOAUTH_ISSUER``
    ``server_key``              ``LUMOAUTH_MCP_SERVER_KEY``
    ``outage_grace``            ``LUMOAUTH_MCP_OUTAGE_GRACE``
    ``report_outcomes``         ``LUMOAUTH_MCP_REPORT_OUTCOMES``
    ``client_id``               ``LUMOAUTH_MCP_CLIENT_ID``
    ``client_secret``           ``LUMOAUTH_MCP_CLIENT_SECRET``
    ``agent_token``             ``LUMOAUTH_AGENT_TOKEN``
    ``agent_client_id``         ``LUMOAUTH_AGENT_CLIENT_ID``
    ``agent_client_secret``     ``LUMOAUTH_AGENT_CLIENT_SECRET``
    ==========================  ==============================

    The earlier names ``AGENT_CLIENT_ID`` and ``AGENT_CLIENT_SECRET`` are read
    when the ``LUMOAUTH_`` name is unset or empty.

    Args:
        org_id: The organization slug, for example ``"acme"``.
        server_id: The registered MCP server id (``mcp_…``). With it the
            provider reads the registration at start-up and takes the
            Resource URI, the advertised scopes and the DPoP requirement
            from it. It reads the registration again every 60 seconds, so
            a changed setting applies without a restart.
        server_key: The MCP server's key (``lmsk_…``), shown once on the
            server's page in the portal. With it the provider asks LumoAuth
            as this server: stop checks, tool pinning and the per-tool
            policy. The key is never sent; each call carries a short signed
            assertion.
        stop_checks: Ask LumoAuth whether the caller's token is still
            active. On by default with a server key. ``False`` switches the
            checks off; a stopped agent then keeps access until its token
            expires.
        outage_grace: Seconds that a tool call which may change state still
            passes after the token's last positive answer while LumoAuth
            cannot be reached. Default 30, at most 300; ``0`` refuses at once.
        report_outcomes: Report to LumoAuth what became of each tool call
            that LumoAuth allowed: whether the tool ran, whether it succeeded,
            and how long it ran. On by default with a server key. ``False``
            (or ``LUMOAUTH_MCP_REPORT_OUTCOMES=0``) switches the reports off.
            Arguments, results and error messages are never sent.
        resource: The registered Resource URI, the ``aud`` of tokens for
            this server. Needed only without ``server_id``.
        base_url: This server's public base URL. Defaults to the origin of
            the Resource URI. Without ``server_id`` or ``resource``, the
            Resource URI is ``base_url`` plus the MCP path (FastMCP style).
        lumoauth_url: The LumoAuth instance, ``https://app.lumoauth.dev``
            by default (``https://eu.app.lumoauth.dev`` for the EU region).
        issuer: The organization issuer. Defaults to
            ``{lumoauth_url}/orgs/{org_id}/api/v1``; set it for a custom domain.
        required_scopes: Scopes every request must carry. A wildcard in the
            token (``mcp:*``) satisfies them.
        scopes_supported: Scopes to advertise in the metadata and the
            ``401`` challenge. Defaults to the registration's basic scopes.
        require_dpop: Refuse tokens that are not DPoP-bound. Defaults to
            the registration's *Require DPoP* switch.
        client_id, client_secret: The MCP server's own OAuth client, used
            only by :meth:`tool_policy` to ask LumoAuth about tools when no
            server key is set. With both, the server key is used.
        agent_token, agent_client_id, agent_client_secret: The agent that
            this server acts as for :meth:`vault` (Token Vault gives tokens
            to agents only): a fixed agent credential such as an ``agk_``
            key, or the agent's client credentials (token renewed).
        resource_name, resource_documentation: Extra metadata fields.
        registration: The registration document (or a
            :class:`Registration`) to use instead of fetching it.
        fetch: ``fetch(url) -> dict`` for the registration, discovery and
            JWKS requests (tests, custom transports).
        replay_cache: Where DPoP proof ids are remembered. The default is
            per process; give a shared store (Redis) to several workers.
        clock_skew: Seconds of leeway on ``exp``/``nbf`` and proof times.
        runtime_transport: ``transport(method, url, headers, json_body,
            timeout) -> (status, headers, body)`` for the calls made with the
            server key (tests, custom transports).
        request_url: ``request_url(scope) -> str`` builds the public URL of
            a request for the DPoP ``htu`` check. The default is the public
            origin plus the request path, which suits a TLS-terminating proxy
            that keeps paths.
        authorization_server_metadata: Also serve LumoAuth's authorization
            server metadata at ``/.well-known/oauth-authorization-server`` of
            this server, for clients written before protected resource
            metadata existed (MCP 2025-03-26).
        verify_tls: Verify LumoAuth's TLS certificate (local dev only off).
    """

    def __init__(
        self,
        *,
        org_id: Optional[str] = None,
        server_id: Optional[str] = None,
        resource: Optional[str] = None,
        base_url: Optional[Union[AnyHttpUrl, str]] = None,
        lumoauth_url: Optional[str] = None,
        issuer: Optional[str] = None,
        required_scopes: Optional[List[str]] = None,
        scopes_supported: Optional[List[str]] = None,
        require_dpop: Optional[bool] = None,
        server_key: Optional[str] = None,
        stop_checks: Optional[bool] = None,
        outage_grace: Optional[float] = None,
        report_outcomes: Optional[bool] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        agent_token: Optional[str] = None,
        agent_client_id: Optional[str] = None,
        agent_client_secret: Optional[str] = None,
        resource_name: Optional[str] = None,
        resource_documentation: Optional[str] = None,
        registration: Optional[Union[Registration, Mapping[str, Any]]] = None,
        fetch: Optional[Callable[[str], Any]] = None,
        runtime_transport: Optional[Transport] = None,
        replay_cache: Optional[ReplayCache] = None,
        clock_skew: float = 60,
        request_url: Optional[Callable[[Scope], str]] = None,
        authorization_server_metadata: bool = True,
        verify_tls: bool = True,
        _clock: Optional[Clock] = None,
    ) -> None:
        env = os.environ
        self.lumoauth_url = (lumoauth_url or env.get("LUMOAUTH_URL") or DEFAULT_LUMOAUTH_URL).rstrip("/")
        self.org_id: Optional[str] = org_id or env.get("LUMOAUTH_ORG_ID") or None
        self.server_id: Optional[str] = server_id or env.get("LUMOAUTH_MCP_SERVER_ID") or None
        for name, value in (("org_id", self.org_id), ("server_id", self.server_id)):
            if value is not None:
                path_segment(value, name)

        issuer_value = issuer or env.get("LUMOAUTH_ISSUER") or None
        if issuer_value is None:
            if not self.org_id:
                raise LumoAuthConfigError(
                    "LumoAuthProvider needs the organization: pass org_id= or set "
                    "LUMOAUTH_ORG_ID (or pass the issuer=)."
                )
            issuer_value = f"{self.lumoauth_url}/orgs/{self.org_id}/api/v1"
        self.issuer: str = issuer_value.rstrip("/")

        # The key is parsed before anything is fetched: a value of another
        # shape stops the start-up with a message that says where to get one.
        if server_key is not None and not server_key.strip():
            raise LumoAuthConfigError(
                "server_key= is empty, and without the key this server would run without stop checks, "
                f"tool pinning and the per-tool policy. Leave the option out, or pass the key. {_KEY_WHERE}"
            )
        key_text = server_key if server_key is not None else env.get("LUMOAUTH_MCP_SERVER_KEY")
        key = ServerKey.parse(key_text) if key_text and key_text.strip() else None
        if key is not None and not self.server_id:
            raise LumoAuthConfigError(
                "LUMOAUTH_MCP_SERVER_KEY needs the MCP server it belongs to: set "
                "LUMOAUTH_MCP_SERVER_ID to the server id (mcp_…) shown on the same page."
            )
        if stop_checks and key is None:
            raise LumoAuthConfigError(
                f"stop_checks=True needs the MCP server's key. {_KEY_WHERE}"
            )
        self._outage_grace = _outage_grace(outage_grace, env.get("LUMOAUTH_MCP_OUTAGE_GRACE"))
        if report_outcomes and key is None:
            raise LumoAuthConfigError(
                f"report_outcomes=True needs the MCP server's key. {_KEY_WHERE}"
            )
        if report_outcomes is None:
            report_outcomes = key is not None and _switch_on(env.get("LUMOAUTH_MCP_REPORT_OUTCOMES"))

        # The public registration document is re-read on a timer unless the
        # caller supplied the registration (or a server key reads runtime/config).
        self._reread_registration = registration is None and bool(self.server_id)
        if isinstance(registration, Registration):
            reg: Optional[Registration] = registration
        elif registration is not None:
            reg = Registration.from_metadata(registration)
        elif self.server_id:
            reg = fetch_registration(self.issuer, self.server_id, fetch=fetch, verify_tls=verify_tls)
        else:
            reg = None
        self.registration = reg

        explicit_resource = resource or env.get("LUMOAUTH_MCP_RESOURCE") or None
        if explicit_resource and reg is not None and not same_resource(explicit_resource, reg.resource):
            raise LumoAuthConfigError(
                f"resource {explicit_resource!r} is not the Resource URI {reg.resource!r} "
                f"registered for {self.server_id or 'this MCP server'}."
            )
        self.resource: Optional[str] = explicit_resource or (reg.resource if reg else None)
        if self.resource is None and base_url is None:
            raise LumoAuthConfigError(
                "LumoAuthProvider needs this server's Resource URI: set "
                "LUMOAUTH_MCP_SERVER_ID to the registered server id, or pass resource= "
                "or base_url=."
            )
        if base_url is None:
            base_url = origin_of(self.resource or "")

        super().__init__(base_url=base_url, required_scopes=required_scopes)

        self._explicit_require_dpop = require_dpop is not None
        self._explicit_scopes = scopes_supported is not None
        self.require_dpop: bool = (
            require_dpop if require_dpop is not None else (reg.require_dpop if reg else False)
        )
        self.dpop_algs: Tuple[str, ...] = reg.dpop_algs if reg else DEFAULT_DPOP_ALGS
        self._scopes_supported: Optional[List[str]] = (
            list(scopes_supported)
            if scopes_supported is not None
            else (list(reg.scopes_supported) if reg else None)
        )
        self.resource_name = resource_name or (reg.resource_name if reg else None)
        self.resource_documentation = resource_documentation or (
            reg.resource_documentation if reg else None
        )
        self.client_id: Optional[str] = client_id or env.get("LUMOAUTH_MCP_CLIENT_ID") or None
        self.client_secret: Optional[str] = checked_secret(
            client_secret, "client_secret"
        ) or checked_secret(
            env.get("LUMOAUTH_MCP_CLIENT_SECRET"), "LUMOAUTH_MCP_CLIENT_SECRET", given=False
        )
        self.agent_token: Optional[str] = checked_secret(agent_token, "agent_token") or checked_secret(
            env.get("LUMOAUTH_AGENT_TOKEN"), "LUMOAUTH_AGENT_TOKEN", given=False
        )
        # The same variables as the agent SDKs (lumoauth, @lumoauth/agent). The
        # earlier names AGENT_CLIENT_ID and AGENT_CLIENT_SECRET are read second.
        self.agent_client_id: Optional[str] = agent_client_id or _env_value(
            "LUMOAUTH_AGENT_CLIENT_ID", env
        )
        self.agent_client_secret: Optional[str] = checked_secret(
            agent_client_secret, "agent_client_secret"
        ) or checked_secret(
            _env_value("LUMOAUTH_AGENT_CLIENT_SECRET", env), "LUMOAUTH_AGENT_CLIENT_SECRET", given=False
        )

        self._fetch = fetch
        self._verify_tls = verify_tls
        self._clock_skew = float(clock_skew)
        self._replay_cache: ReplayCache = replay_cache or InMemoryReplayCache()
        self._request_url = request_url
        self._serve_as_metadata = authorization_server_metadata
        self._verifiers: Dict[Tuple[str, str], AccessTokenVerifier] = {}
        self._jwks: Optional[JwksCache] = None
        self._lock = threading.Lock()
        self._as_metadata: Optional[Tuple[float, Dict[str, Any]]] = None
        self._vault_client: Optional[Any] = None

        # ── Run-time state: what LumoAuth says about this server now ──
        self._clock = _clock or Clock()
        #: ``active`` unless LumoAuth says that the server is switched off.
        self._status = "active"
        self._key_required = bool(reg and reg.server_key_required) and key is None
        self._config: Optional[RuntimeConfig] = None
        #: Why no runtime configuration is held: ``unreachable`` or ``refused``.
        self._config_error: Optional[str] = None
        self._refresh_lock = threading.Lock()
        self._refreshing = False
        self._refresh_streak = 0
        self._next_refresh = self._clock.monotonic() + DEFAULT_REFRESH_INTERVAL
        self._resource_change_logged = False
        self._server: Optional[Any] = None
        self._policy_attached = False
        #: The developer made a :meth:`tool_policy` for this provider.
        self._own_middleware = False
        self._no_server_logged = False
        self._summary_logged = False
        self._runtime_client: Optional[RuntimeClient] = None
        self._assertions: Optional[ServerAssertions] = None
        self._stop: Optional[StopChecks] = None
        self._events: Optional[Events] = None
        #: The same reporter when outcome reports are on, else ``None``.
        self._outcomes: Optional[Events] = None
        self._stop_checks_off = False
        # An approval is redeemed with its JIT token as bearer, so this works
        # with and without a server key.
        self._redeemer = Redeemer(self._redeem_base, verify_tls=verify_tls, transport=runtime_transport)
        if key is not None:
            assert self.server_id is not None
            self._assertions = ServerAssertions(
                key, server_id=self.server_id, issuer=self.issuer, now=lambda: self._clock.time()
            )
            self._runtime_client = RuntimeClient(
                RuntimeClient.base_for(self._api_base(), self.server_id),
                self._assertions,
                verify_tls=verify_tls,
                transport=runtime_transport,
            )
            self._events = Events(self._runtime_client.events, clock=self._clock)
            if report_outcomes:
                self._outcomes = self._events
            if stop_checks is False:
                self._stop_checks_off = True
                logger.warning(
                    "LumoAuth stop checks are switched off (stop_checks=False). A stopped agent, "
                    "a blocked user or a revoked token keeps access to this server until the "
                    "token expires."
                )
            else:
                self._stop = StopChecks(
                    self._runtime_client.token_status,
                    clock=self._clock,
                    ttls=self._check_ttls,
                    outage_grace=self._outage_grace,
                )
        self._pins = ToolPins(
            clock=self._clock, client=self._runtime_client, after_report=self._after_report
        )
        if self._runtime_client is not None:
            if not self._read_config(startup=True):
                # Not fatal: the public registration was read. Try again soon.
                self._next_refresh = self._clock.monotonic() + backoff(self._refresh_streak)
        elif self._key_required:
            logger.warning(KEY_REQUIRED_MESSAGE)

    # ── FastMCP hooks ──────────────────────────────────────────────────

    @property
    def scopes_supported(self) -> List[str]:
        if self._scopes_supported is not None:
            return list(self._scopes_supported)
        return list(self.required_scopes)

    def get_challenge_scopes(self, required_scopes: Optional[List[str]] = None) -> List[str]:
        if required_scopes is not None:
            return required_scopes
        return list(self.required_scopes) or self.scopes_supported

    def _get_resource_url(self, path: Optional[str] = None) -> Optional[AnyHttpUrl]:
        if self.resource:
            return AnyHttpUrl(self.resource)
        return super()._get_resource_url(path)

    def set_mcp_path(self, mcp_path: Optional[str]) -> None:
        super().set_mcp_path(mcp_path)
        if self.resource is None and self._resource_url is not None:
            self.resource = str(self._resource_url)

    def get_routes(self, mcp_path: Optional[str] = None) -> List[Route]:
        self.set_mcp_path(mcp_path)
        resource_url = self._get_resource_url(mcp_path)
        if resource_url is None:
            return []
        metadata_path = urlsplit(str(build_resource_metadata_url(resource_url))).path
        routes = [
            Route(
                metadata_path,
                endpoint=cors_middleware(self._protected_resource_endpoint, ["GET", "OPTIONS"]),
                methods=["GET", "OPTIONS"],
            )
        ]
        if self._serve_as_metadata:
            routes.append(
                Route(
                    "/.well-known/oauth-authorization-server",
                    endpoint=cors_middleware(self._authorization_server_endpoint, ["GET", "OPTIONS"]),
                    methods=["GET", "OPTIONS"],
                )
            )
        return routes

    def get_middleware(self) -> list:
        return [Middleware(LumoAuthHttpMiddleware, provider=self), *super().get_middleware()]

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        state = current_request_auth.get()
        dpop = None
        if state is not None:
            dpop = DpopRequest(
                method=state.method,
                url=state.url,
                proof=state.proof,
                scheme=state.scheme or "Bearer",
            )
        try:
            claims = await anyio.to_thread.run_sync(partial(self.verify_claims, token, dpop=dpop))
        except LumoAuthTokenError as exc:
            if state is not None:
                state.failure = exc
            if exc.code == "TOKEN_KEYS_UNAVAILABLE":
                logger.warning("LumoAuth signing keys unavailable: %s", exc.message)
            elif exc.code == "TOKEN_MALFORMED" and token.count(".") != 2:
                logger.info(
                    "Refused a token that is not a JWT. LumoAuth issues opaque tokens only "
                    "to clients set to the opaque token format; switch the client to JWT."
                )
            else:
                logger.info("LumoAuth token refused (%s): %s", exc.code, plain_text(exc.message))
            return None
        except LumoAuthError as exc:
            logger.error("LumoAuth token verification failed: %s", exc)
            return None

        # Only this provider sets the member, after it verified a header JIT
        # token. A claim of that name in the access token counts for nothing.
        claims.claims.pop(JIT_DETAILS_CLAIM, None)
        if state is not None:
            if state.traceparent:
                claims.claims["_traceparent"] = state.traceparent
            if state.trace_id:
                claims.claims["_trace_id"] = state.trace_id
            if state.jit_token:
                try:
                    jit_claims = await anyio.to_thread.run_sync(
                        partial(self._verify_jit_token, state.jit_token, claims)
                    )
                    # The approvals of the header JIT token, kept apart: only
                    # they satisfy an approval rule (require_jit, ensure_jit,
                    # jit=, an "ask" tool). The merged list below is what the
                    # tokens carry, for a developer's own checks.
                    claims.claims[JIT_DETAILS_CLAIM] = list(jit_claims.authorization_details)
                    merged = list(claims.authorization_details)
                    for item in jit_claims.authorization_details:
                        if item not in merged:
                            merged.append(item)
                    claims.claims["authorization_details"] = merged
                    claims.claims["jit"] = True
                except LumoAuthError as exc:
                    # The request stays authenticated by its access token; a
                    # JIT check then refuses the tool and names this reason.
                    reason = plain_text(exc.message if isinstance(exc, LumoAuthTokenError) else str(exc))
                    claims.claims[JIT_TOKEN_ERROR_CLAIM] = reason
                    logger.info("Ignored invalid X-LumoAuth-Jit-Token: %s", reason)

        if state is not None and claims.claims.get(JIT_DETAILS_CLAIM):
            # The request presents an approval. A check that accepts it has to
            # tell a tool call from a tool list, so the body is read now.
            await state.read_rpc()

        if not await self._still_allowed(token, claims, state):
            return None

        scopes = list(claims.scopes)
        # Server-wide required scopes are checked by exact match downstream;
        # list the ones a granted wildcard covers so that check passes too.
        scopes += [
            scope
            for scope in self.required_scopes
            if scope not in scopes and scope_covered(scope, claims.scopes)
        ]
        return LumoAccessToken.from_claims(token, claims, resource=self.resource or "", scopes=scopes)

    # ── The stop check and what else LumoAuth says about now ──────────

    async def _still_allowed(
        self, token: str, claims: AccessTokenClaims, state: Optional[RequestAuth]
    ) -> bool:
        """What a locally valid token still has to pass before the request goes on.

        Every authenticated request gets the relaxed stop check. A request
        gets the strict one unless it is known to run no state-changing tool.
        Without a readable JSON-RPC body the request counts as one that may
        run any tool.

        A registration that needs the server key, on a server that has none,
        gets no tool call through at all.
        """
        if self._stop is None and not self._key_required:
            return True
        peek = await state.read_rpc() if state is not None else UNKNOWN_RPC
        if self._key_required:
            # The registration needs the server key, and there is none. Without
            # the key this server cannot ask LumoAuth about a grant, so no tool
            # runs, a read-only one included. A request that cannot be read
            # may hold a tool call and is refused too.
            if not peek.known or peek.tool_calls:
                if state is not None:
                    state.refusal = (503, "server_not_configured", KEY_REQUIRED_MESSAGE)
                return False
        if self._stop is None:
            return True
        strict = self._may_change_state(peek)
        result = await anyio.to_thread.run_sync(
            partial(
                self._stop.check,
                token,
                strict=strict,
                token_exp=claims.exp,
                traceparent=state.outbound_traceparent if state is not None else None,
            )
        )
        if result.allowed:
            return True
        if result.verdict == INACTIVE:
            logger.info("LumoAuth says the access token is no longer active (%s).", result.reason)
            if state is not None:
                state.failure = LumoAuthTokenError(INACTIVE_MESSAGE, "TOKEN_INACTIVE")
            return False
        if result.verdict == UNREACHABLE and peek.single_tool_call and self._policy_attached:
            # The tool-call path makes the same check and answers with a tool
            # error that the model can read, in place of an HTTP 503.
            return True
        if state is not None:
            if result.verdict == NOT_CONFIGURED:
                state.refusal = (503, "server_not_configured", NOT_CONFIGURED_MESSAGE)
            else:
                state.refusal = (503, "temporarily_unavailable", UNREACHABLE_MESSAGE)
                self._record("lumoauth_unreachable", peek.tool_calls[0] if peek.single_tool_call else None)
        return False

    def _may_change_state(self, peek: RpcPeek) -> bool:
        """Whether the request may run a tool that is not known to be read-only."""
        if not peek.known:
            return True
        return any(name is None or not self._pins.read_only(name) for name in peek.tool_calls)

    def _check_ttls(self) -> Tuple[float, float]:
        config = self._config
        if config is None:
            return DEFAULT_STRICT_TTL, DEFAULT_RELAXED_TTL
        return config.strict_ttl, config.relaxed_ttl

    def _api_base(self) -> str:
        """The organization's API address, where the run-time endpoints live."""
        if org_id_from_issuer(self.issuer):
            return self.issuer
        if not self.org_id:
            raise LumoAuthConfigError(
                "LUMOAUTH_MCP_SERVER_KEY needs the organization: set LUMOAUTH_ORG_ID to the "
                "organization's slug (the issuer of a custom domain does not name it)."
            )
        return f"{self.lumoauth_url}/orgs/{quote(self.org_id, safe='')}/api/v1"

    def _redeem_base(self) -> str:
        """The organization's API address for ``/jit/redeem``."""
        if org_id_from_issuer(self.issuer) or not self.org_id:
            return self.issuer
        return f"{self.lumoauth_url}/orgs/{quote(self.org_id, safe='')}/api/v1"

    def runtime_config(self) -> Optional[RuntimeConfig]:
        """The registration as LumoAuth last sent it (``None`` without a server key or before the first answer)."""
        return self._config

    def _record(self, reason: str, tool: Optional[str] = None) -> None:
        """Count a refused request for LumoAuth's audit log (best effort).

        The tool name is sent only when it names a tool of this server. A name
        that a caller made up is the caller's text, and the audit log gets none
        of that.
        """
        if self._events is None:
            return
        if tool is not None and not self._pins.knows(tool):
            tool = None
        self._events.record(reason, tool)

    def _count_refusal(self, status: int, challenge: str, state: RequestAuth) -> None:
        """Count the 401 or 403 that the authentication layer is about to send."""
        if self._events is None:
            return
        if status == 401:
            if not state.has_credentials:
                self._record("missing_token")
            elif state.failure is not None and state.failure.code == "TOKEN_INACTIVE":
                self._record("token_inactive")
            else:
                self._record("invalid_token")
        elif status == 403 and "insufficient_scope" in challenge:
            self._record("insufficient_scope")

    def _config_refusal(self) -> Tuple[str, str]:
        """``(event reason, message)`` for a tool call while no runtime configuration is held."""
        if self._config_error == "refused":
            return "", NOT_CONFIGURED_MESSAGE
        return "lumoauth_unreachable", UNREACHABLE_MESSAGE

    # ── Reading the registration again ────────────────────────────────

    def _refresh_interval(self) -> float:
        config = self._config
        return config.refresh_interval if config is not None else DEFAULT_REFRESH_INTERVAL

    def _read_config(self, *, startup: bool = False) -> bool:
        """Read ``runtime/config`` (blocking). Keeps the last good answer on failure."""
        client = self._runtime_client
        assert client is not None
        asked_at = self._clock.monotonic()
        try:
            config = RuntimeConfig.from_document(client.config())
        except RuntimeRefused as exc:
            if startup and exc.status == 401:
                raise LumoAuthConfigError(
                    f"LumoAuth did not accept LUMOAUTH_MCP_SERVER_KEY for MCP server "
                    f"{self.server_id}. Copy the key again from the server's page in the portal "
                    "(Server key), check that LUMOAUTH_MCP_SERVER_ID names the same server, and "
                    "check this machine's clock."
                    + (f" LumoAuth's answer: {exc.description}" if exc.description else "")
                ) from None
            if self._config is not None and exc.status == 404:
                # The server answered before and is gone now: it was switched off or deleted.
                if self._status == "active":
                    logger.error(
                        "LumoAuth no longer knows MCP server %s, so requests are refused until "
                        "it answers again.",
                        self.server_id,
                    )
                self._status = "inactive"
            self._config_failed("refused", exc)
            return False
        except (RuntimeUnreachable, ValueError) as exc:
            self._config_failed("unreachable", exc)
            return False
        self._apply_config(config, asked_at=asked_at)
        return True

    def _config_failed(self, kind: str, exc: Exception) -> None:
        if self._config is None:
            self._config_error = kind
        if self._refresh_streak == 0:
            if self._config is None:
                logger.warning(
                    "LumoAuth's runtime configuration for %s cannot be read (%s). Tool calls are "
                    "refused until it can; the read is tried again.",
                    self.server_id,
                    exc,
                )
            else:
                logger.warning(
                    "LumoAuth's runtime configuration for %s cannot be read again (%s). The last "
                    "answer stays in force.",
                    self.server_id,
                    exc,
                )
        self._refresh_streak += 1

    def _apply_config(self, config: RuntimeConfig, *, asked_at: float) -> None:
        if self._refresh_streak and self._config is not None:
            logger.info("LumoAuth's runtime configuration for %s can be read again.", self.server_id)
        previous = self._config
        self._refresh_streak = 0
        self._config_error = None
        self._config = config
        if config.status != self._status:
            if config.active:
                logger.info("MCP server %s is active in LumoAuth again.", self.server_id)
            else:
                logger.warning(
                    "MCP server %s is %s in LumoAuth, so requests are refused until it is active again.",
                    self.server_id,
                    config.status,
                )
        self._status = config.status
        self._follow_registration(
            require_dpop=config.require_dpop,
            scopes=config.scopes_supported,
            resource=config.resource,
        )
        if previous is not None and previous.policy_enabled != config.policy_enabled:
            logger.info(
                "Per-tool grants are now %s for MCP server %s.",
                "on" if config.policy_enabled else "off",
                self.server_id,
            )
        self._pins.apply_config(config, asked_at=asked_at)

    def _follow_registration(
        self, *, require_dpop: bool, scopes: Tuple[str, ...], resource: Optional[str]
    ) -> None:
        """Take over what the registration says now. An explicit option still wins."""
        if not self._explicit_require_dpop and require_dpop != self.require_dpop:
            logger.info(
                "Require DPoP is now %s for MCP server %s.",
                "on" if require_dpop else "off",
                self.server_id,
            )
            self.require_dpop = require_dpop
        if not self._explicit_scopes:
            self._scopes_supported = list(scopes)
        if (
            resource
            and self.resource
            and not same_resource(resource, self.resource)
            and not self._resource_change_logged
        ):
            self._resource_change_logged = True
            logger.error(
                "The Resource URI of MCP server %s is now %r in LumoAuth; this server runs as %r. "
                "Tokens for the new address are refused here: restart the server at that address.",
                self.server_id,
                resource,
                self.resource,
            )

    def _read_registration(self) -> bool:
        """Read the public registration document again (blocking, without a server key)."""
        assert self.server_id is not None
        try:
            reg = fetch_registration(
                self.issuer, self.server_id, fetch=self._fetch, verify_tls=self._verify_tls, timeout=3.0
            )
        except (RegistrationNotFound, LumoAuthNotFoundError):
            if self._status == "active":
                logger.error(
                    "LumoAuth no longer has an active MCP server %s, so requests are refused until "
                    "it answers again.",
                    self.server_id,
                )
            self._status = "inactive"
            self._refresh_streak += 1
            return False
        except Exception as exc:
            if self._refresh_streak == 0:
                logger.warning(
                    "The registration of MCP server %s cannot be read again (%s). The last "
                    "answer stays in force.",
                    self.server_id,
                    exc,
                )
            self._refresh_streak += 1
            return False
        self._refresh_streak = 0
        if self._status != "active":
            logger.info("MCP server %s is active in LumoAuth again.", self.server_id)
        self._status = "active"
        self.registration = reg
        self.dpop_algs = reg.dpop_algs
        self._follow_registration(
            require_dpop=reg.require_dpop, scopes=reg.scopes_supported, resource=reg.resource
        )
        required = reg.server_key_required and self._runtime_client is None
        if required and not self._key_required:
            logger.warning(KEY_REQUIRED_MESSAGE)
        self._key_required = required
        return True

    def _after_report(self, names: Any) -> None:
        """LumoAuth took a tool report (blocking; runs in the thread that sent it).

        A tool that the held registration does not list yet has no tier and
        no effect here. Read the registration again now, not at the next
        interval, so that a first start does not treat every tool as one
        that needs a grant for a minute.
        """
        config = self._config
        if config is not None and all(name in config.tools for name in names):
            return
        self._next_refresh = self._clock.monotonic()
        self._refresh()

    def _refresh(self) -> None:
        """Read the registration again when it is due (blocking, one reader at a time)."""
        with self._refresh_lock:
            if self._refreshing or self._clock.monotonic() < self._next_refresh:
                return
            self._refreshing = True
        try:
            if self._runtime_client is not None:
                self._read_config()
            else:
                self._read_registration()
        finally:
            interval = self._refresh_interval()
            wait = interval if self._refresh_streak == 0 else min(interval, backoff(self._refresh_streak))
            self._next_refresh = self._clock.monotonic() + wait
            self._refreshing = False

    async def _before_request(self) -> None:
        """Run by the HTTP middleware for every request: timers that are due."""
        if self._events is not None:
            self._events.tick()
        if self._runtime_client is None and not self._reread_registration:
            return
        if self._refreshing or self._clock.monotonic() < self._next_refresh:
            return
        await anyio.to_thread.run_sync(self._refresh)

    def _request_refusal(self, scope: Scope, *, has_credentials: bool) -> Optional[Tuple[int, str, str]]:
        """The answer for a request while the MCP server is switched off in LumoAuth."""
        if self._status == "active":
            return None
        path = str(scope.get("path") or "")
        mcp_path = self._mcp_path or ""
        if has_credentials or (mcp_path and path.rstrip("/") == mcp_path.rstrip("/")):
            return (503, "server_disabled", _SERVER_DISABLED)
        return None

    # ── The FastMCP server behind this provider ───────────────────────

    def _attach(self, app: Any) -> None:
        """Find the FastMCP server of the app, and give it the tool policy when a key is set.

        ``FastMCP.http_app()`` keeps the server on the app. With a server key
        the provider adds :meth:`tool_policy` as the first middleware unless
        the server has one already, so that tool pinning and the per-tool
        policy need no line of code.

        Raises:
            LumoAuthConfigError: The protections cannot be added. The server
                then does not start (or answers 503), and serves no tool
                without them.
        """
        server = getattr(getattr(app, "state", None), "fastmcp_server", None)
        if server is None:
            if self._runtime_client is None or self._server is not None:
                return
            if not self._own_middleware:
                raise LumoAuthConfigError(
                    "LumoAuth cannot find the FastMCP server behind this app, so tool pinning and "
                    "the per-tool policy cannot be added. Put auth.tool_policy() first in "
                    "middleware=[...] of FastMCP(...), or serve the app of FastMCP.http_app()."
                )
            if not self._no_server_logged:
                self._no_server_logged = True
                logger.warning(
                    "LumoAuth cannot find the FastMCP server behind this app. Tool pinning and the "
                    "per-tool policy apply only when auth.tool_policy() is in middleware=[...] of "
                    "the FastMCP server."
                )
            return
        if server is self._server:
            return
        from lumoauth_fastmcp.policy import ApprovalRedeemer, LumoToolPolicy

        middleware: Any = getattr(server, "middleware", None)
        present = list(middleware) if isinstance(middleware, (list, tuple)) else []
        has_policy = any(isinstance(item, LumoToolPolicy) for item in present)
        # Without a server key, a policy or the redeemer is enough.
        protected = has_policy or (
            self._runtime_client is None and any(isinstance(item, ApprovalRedeemer) for item in present)
        )
        if not protected and not isinstance(middleware, list):
            raise LumoAuthConfigError(
                "LumoAuth cannot add its middleware to this FastMCP server: server.middleware is not "
                "a list. Pass middleware=[auth.tool_policy()] to FastMCP(...)."
            )
        if self._runtime_client is None:
            # Without a server key there is no policy to add. An approval is
            # still redeemed before its tool runs, which needs no key.
            if not protected:
                middleware.insert(0, self.approval_redeemer())
            self._server = server
            return
        if not has_policy:
            middleware.insert(0, self.tool_policy())
        self._server = server
        self._policy_attached = True

    def _log_not_attached(self, exc: Exception) -> None:
        if not self._no_server_logged:
            self._no_server_logged = True
            logger.error("Every request is refused: %s", exc)

    async def _on_startup(self, app: Any) -> None:
        """Run once the server's own start-up is complete: report the tools, print the summary."""
        self._attach(app)
        if self._server is not None and self._runtime_client is not None:
            await self._pins.sync(self._server, force=True)
        self._log_summary()

    def _on_shutdown(self) -> None:
        if self._events is not None:
            # On this thread: a daemon thread would not outlast the process.
            self._events.flush(inline=True)

    def _log_summary(self) -> None:
        if self._summary_logged:
            return
        self._summary_logged = True
        if self._runtime_client is None:
            if self.server_id:
                self._info(
                    f"LumoAuth: server {self.server_id}; "
                    + (
                        "the registration needs the server key, so tool calls are refused "
                        "(set LUMOAUTH_MCP_SERVER_KEY)"
                        if self._key_required
                        else "no server key, so stop checks, tool pinning and the per-tool "
                        "switch are off (set LUMOAUTH_MCP_SERVER_KEY)"
                    )
                )
            return
        config = self._config
        parts = [f"server {self.server_id} {config.status if config else 'not confirmed yet'}"]
        if self._stop is None:
            parts.append("stop checks off")
        else:
            strict, relaxed = self._check_ttls()
            parts.append(f"stop checks on ({_seconds(strict)} / {_seconds(relaxed)})")
        if config is None:
            parts.append("tool pinning and per-tool grants wait for LumoAuth; tool calls are refused")
        else:
            approved, unapproved = self._pins.counts()
            if not self._pins.listed:
                parts.append(f"tool pinning {self._pins.mode}")
            elif self._pins.mode == "enforce":
                parts.append(
                    f"tool pinning enforce ({approved} approved, {len(unapproved)} withheld)"
                )
            else:
                parts.append(
                    f"tool pinning record ({approved} approved, {len(unapproved)} not approved)"
                )
            parts.append(f"per-tool grants {'on' if config.policy_enabled else 'off'}")
        parts.append(f"outcome reports {'on' if self._outcomes is not None else 'off'}")
        self._info("LumoAuth: " + "; ".join(parts))
        if config is not None and self._pins.listed:
            _approved, unapproved = self._pins.counts()
            if unapproved and self._pins.enforcing:
                where = f" at {self._pins.review_url}" if self._pins.review_url else ""
                logger.warning(
                    "LumoAuth withholds %d tool(s) until an administrator approves them%s: %s",
                    len(unapproved),
                    where,
                    describe_tools(unapproved),
                )

    @staticmethod
    def _info(line: str) -> None:
        """One line at info level that also shows in FastMCP's console when this logger is silent."""
        if logger.isEnabledFor(logging.INFO):
            logger.info(line)
            return
        try:
            from fastmcp.utilities.logging import get_logger

            get_logger("lumoauth").info(line)
        except Exception:  # pragma: no cover - logging must never fail a start-up
            pass

    def _verify_jit_token(self, jit_token: str, caller_claims: AccessTokenClaims) -> JitTokenClaims:
        """Verify an accompanying ``X-LumoAuth-Jit-Token`` as LumoAuth issues it.

        A JWT for the organization (``aud`` = its slug), signed with its keys
        and bound to this caller; the rules are in :mod:`lumoauth_fastmcp._jit`.
        """
        org_id = self.org_id or org_id_from_issuer(self.issuer)
        if not org_id:
            raise LumoAuthTokenError(
                "set LUMOAUTH_ORG_ID: the organization is the audience of JIT tokens",
                "JIT_TOKEN_INVALID",
            )
        # The access token was just verified, so the key cache exists.
        jwks = self._jwks or self._verifier_for(self.resource or self.issuer).jwks
        return verify_jit_token(
            jit_token,
            issuer=self.issuer,
            org_id=org_id,
            jwks=jwks,
            caller=caller_claims,
            clock_skew=self._clock_skew,
        )

    # ── Verification (also usable from custom routes) ──────────────────

    def verify_claims(self, token: str, *, dpop: Optional[DpopRequest] = None) -> AccessTokenClaims:
        """Verify a LumoAuth access token for this server, synchronously.

        Raises:
            LumoAuthTokenError: The token or its DPoP proof is not acceptable;
                ``code`` says why.
        """
        if not self.resource:
            raise LumoAuthConfigError(
                "the Resource URI is not known yet: FastMCP has not built this provider's routes"
            )
        audiences = matching_audiences(_unverified_payload(token).get("aud"), self.resource)
        # Verify against the spelling of the resource found in the token, if
        # it is one LumoAuth would match; the verifier checks it again.
        verifier = self._verifier_for(audiences[0] if audiences else self.resource)
        claims = verifier.verify(token, dpop=dpop)
        bound = claims.claims.get("cnf")
        if bound is not None and not (isinstance(bound, dict) and isinstance(bound.get("jkt"), str)):
            # Bound to a key or a certificate that this server cannot check.
            # It must not pass as a token that anyone may present.
            raise LumoAuthTokenError(
                "the access token is bound to a key that this server cannot check (cnf without jkt)",
                "TOKEN_BINDING_UNSUPPORTED",
            )
        return claims

    def _verifier_for(
        self, resource: str, *, require_dpop_override: Optional[bool] = None
    ) -> AccessTokenVerifier:
        req_dpop = self.require_dpop if require_dpop_override is None else require_dpop_override
        key = (self.issuer, f"{resource}#dpop={int(req_dpop)}")
        with self._lock:
            verifier = self._verifiers.get(key)
            if verifier is not None:
                return verifier
            verifier = AccessTokenVerifier(
                self.issuer,
                resource,
                fetch=self._get_json,
                clock_skew=self._clock_skew,
                require_dpop=req_dpop,
                replay_cache=self._replay_cache,
                verify_tls=self._verify_tls,
            )
            # One JWKS cache for every spelling of the resource.
            if self._jwks is None:
                self._jwks = verifier.jwks
            else:
                verifier.jwks = self._jwks
            if len(self._verifiers) < _MAX_CACHED_VERIFIERS:
                self._verifiers[key] = verifier
            return verifier

    # ── Requests ───────────────────────────────────────────────────────

    def request_url(self, scope: Scope) -> str:
        """The public URL of an ASGI request, for the DPoP ``htu`` check."""
        if self._request_url is not None:
            return self._request_url(scope)
        raw = scope.get("raw_path")
        if isinstance(raw, (bytes, bytearray)) and raw:
            path = bytes(raw).decode("latin-1")
        else:
            path = f"{scope.get('root_path', '')}{scope.get('path', '')}"
        if not path.startswith("/"):
            path = "/" + path
        return origin_of(str(self.base_url)) + path

    # ── Discovery documents ────────────────────────────────────────────

    @property
    def resource_metadata_url(self) -> Optional[str]:
        """Where this server serves its protected resource metadata."""
        resource_url = self._get_resource_url(self._mcp_path)
        return str(build_resource_metadata_url(resource_url)) if resource_url else None

    def protected_resource_metadata(self) -> Dict[str, Any]:
        """The RFC 9728 document this server publishes."""
        document: Dict[str, Any] = {
            "resource": self.resource,
            # RFC 9728: issuer identifiers. MCP clients find LumoAuth's
            # metadata from it ({issuer}/.well-known/openid-configuration).
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
        }
        scopes = self.scopes_supported
        if scopes:
            document["scopes_supported"] = scopes
        if self.resource_name:
            document["resource_name"] = self.resource_name
        if self.resource_documentation:
            document["resource_documentation"] = str(self.resource_documentation)
        if self.require_dpop:
            document["dpop_bound_access_tokens_required"] = True
            document["dpop_signing_alg_values_supported"] = list(self.dpop_algs)
        return document

    async def _protected_resource_endpoint(self, request: Request) -> JSONResponse:
        return JSONResponse(
            self.protected_resource_metadata(),
            headers={"Cache-Control": f"public, max-age={int(_RESOURCE_METADATA_TTL)}"},
        )

    async def _authorization_server_endpoint(self, request: Request) -> JSONResponse:
        try:
            metadata = await anyio.to_thread.run_sync(self._authorization_server_metadata)
        except LumoAuthError as exc:
            logger.warning("LumoAuth metadata cannot be fetched: %s", exc)
            return JSONResponse(
                {"error": "server_error", "error_description": "The LumoAuth metadata cannot be fetched right now."},
                status_code=502,
            )
        return JSONResponse(
            metadata, headers={"Cache-Control": f"public, max-age={int(_METADATA_TTL)}"}
        )

    def _authorization_server_metadata(self) -> Dict[str, Any]:
        cached = self._as_metadata
        now = time.monotonic()
        if cached is not None and now - cached[0] < _METADATA_TTL:
            return cached[1]
        document = self._get_json(f"{self.issuer}/.well-known/oauth-authorization-server")
        if not isinstance(document, dict):
            raise LumoAuthConfigError("LumoAuth's authorization server metadata is not an object")
        self._as_metadata = (now, document)
        return document

    def _get_json(self, url: str) -> Any:
        if self._fetch is not None:
            return self._fetch(url)
        return read_json_document(url, verify_tls=self._verify_tls)

    # ── Per-tool authorization & Token Vault ──────────────────────────

    def tool_policy(self, **options: Any) -> Any:
        """FastMCP middleware for tool pinning and the per-tool policy.

        With a server key the provider adds this middleware by itself, and the
        policy follows the switch "Per-tool grants" on the registration. Name
        it in ``middleware=[...]`` only to pass options, for example
        ``force=True``. Without a server key it asks LumoAuth about each tool
        with the server's client credentials, as in earlier releases.

        See :class:`lumoauth_fastmcp.policy.LumoToolPolicy` for ``options``.
        """
        from lumoauth_fastmcp.policy import LumoToolPolicy

        return LumoToolPolicy(provider=self, **options)

    def approval_redeemer(self) -> Any:
        """The middleware that redeems an approval before its tool runs.

        The provider adds it by itself to a server without
        :meth:`tool_policy`. Pass it in ``middleware=[...]`` only when the
        provider cannot find the FastMCP server behind the app.
        """
        from lumoauth_fastmcp.policy import ApprovalRedeemer

        return ApprovalRedeemer(self)

    def vault(self, **options: Any) -> Any:
        """Return a :class:`~lumoauth_fastmcp.vault.LumoVaultClient` configured for this provider."""
        from lumoauth_fastmcp.vault import LumoVaultClient

        if not options and self._vault_client is not None:
            return self._vault_client
        # Token Vault answers agents only: the agent credentials, never the
        # MCP server's own client (client_id/client_secret are for the policy).
        defaults: Dict[str, Any] = {
            "issuer": self.issuer,
            "agent_token": self.agent_token,
            "client_id": self.agent_client_id,
            "client_secret": self.agent_client_secret,
            "org_id": self.org_id or org_id_from_issuer(self.issuer),
            "lumoauth_url": self.lumoauth_url,
            "verify_tls": self._verify_tls,
        }
        defaults.update(options)
        client = LumoVaultClient(**defaults)
        if not options:
            self._vault_client = client
        return client

    def vault_token(
        self,
        connection_id: str,
        *,
        user_id: Optional[str] = None,
        caller: Optional[AccessTokenClaims] = None,
        traceparent: Optional[str] = None,
    ) -> Any:
        """Fetch a short-lived outbound OAuth token from LumoAuth's Token Vault.

        When the active MCP caller is a human user or a user-delegated agent,
        ``user_id`` automatically defaults to ``caller.sub``.
        """
        return self.vault().get_token(
            connection_id,
            user_id=user_id,
            caller=caller,
            traceparent=traceparent,
        )
