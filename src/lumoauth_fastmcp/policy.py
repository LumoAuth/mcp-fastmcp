"""The one middleware for tools: pinning, the stop check and the per-tool policy.

A valid token proves the caller may reach the MCP server. Whether that user
or agent may run a particular tool is a policy question that LumoAuth
answers (``POST /orgs/{org}/api/v1/mcp/servers/{id}/tools/authorize``):
roles, relationships, ABAC rules and agent capabilities all apply.

The MCP server asks as itself. It never forwards the caller's token to
another service, which the MCP specification forbids. A token goes back to
LumoAuth, its issuer, in two cases only: the access token for the stop check,
and the JIT token of an approval for its redeem. The access token is never
sent to the redeem endpoint.

Each tool call passes these steps in this order: the caller, the pin, the
stop check, the policy, the local ``jit=`` rules, and the redeem of the
approval when the call needed one. After the tool ran or not, the package
reports the outcome of a call that LumoAuth allowed.

**With a server key** (``LUMOAUTH_MCP_SERVER_KEY``) the provider adds this
middleware on its own, and the registration in LumoAuth decides what it does:

- tool pinning withholds a tool whose definition is new or changed;
- the switch *Per-tool grants* on the registration turns the policy on and
  off, and each tool has an effect there: ``block``, ``everyone``, ``grant``
  or ``ask``. A change applies at the next read of the registration (60
  seconds at most), without a restart.

Write ``middleware=[auth.tool_policy(...)]`` yourself only to pass options.

**Without a server key** the middleware works as in earlier releases: it is
on when it is in ``middleware=[…]``, every tool needs a grant, and the
server asks with its own client-credentials token (scope ``mcp:authorize``,
``LUMOAUTH_MCP_CLIENT_ID`` / ``LUMOAUTH_MCP_CLIENT_SECRET``)::

    auth = LumoAuthProvider()
    mcp = FastMCP("Invoices", auth=auth, middleware=[auth.tool_policy()])

``tools/list`` then shows each caller only the tools it may run, and
``tools/call`` refuses the others.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from functools import partial
from typing import Any, Callable, Dict, List, Literal, Mapping, Optional, Sequence, Set, Tuple

import anyio
import mcp_types as mt
from fastmcp.exceptions import AuthorizationError, NotFoundError, ValidationError
from fastmcp.server.dependencies import get_access_token, get_http_request
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.base import Tool, ToolResult
from lumoauth import LumoAuth
from lumoauth.errors import (
    LumoAuthAuthenticationError,
    LumoAuthConfigError,
    LumoAuthError,
    LumoAuthValidationError,
)
from lumoauth.verify import AccessTokenClaims

from lumoauth_fastmcp._asgi import (
    current_request_state,
    current_traceparent,
    outbound_traceparent,
)
from lumoauth_fastmcp._http import checked_secret, secure_client
from lumoauth_fastmcp._pins import ToolEntry, tool_entry, uses_dereference
from lumoauth_fastmcp._redeem import (
    AmountOf,
    CallState,
    ToolRefusedError,
    approval_details,
    current_call,
    limit_text,
    listing_tools,
)
from lumoauth_fastmcp._runtime import Decision, RuntimeClient, RuntimeConfig, plain_text, visible_name
from lumoauth_fastmcp._stop import (
    INACTIVE,
    NOT_CONFIGURED,
    NOT_CONFIGURED_MESSAGE,
    UNREACHABLE_MESSAGE,
)
from lumoauth_fastmcp.caller import current_caller
from lumoauth_fastmcp.checks import (
    InsufficientAuthorizationDetailsError,
    _normalize_required_details,
    jit_token_error,
    missing_authorization_details,
    redeem_approvals,
)

__all__ = ["LumoToolPolicy", "ApprovalRedeemer", "ClientCredentialsToken", "DecisionCache"]

logger = logging.getLogger("lumoauth.fastmcp")

MCP_AUTHORIZE_SCOPE = "mcp:authorize"
#: LumoAuth takes at most this many tool names in one batch question.
MAX_BATCH = 200

#: Who needs the grant for a tool when an agent acts for someone else.
DelegatedCalls = Literal["agent", "both", "subject"]


@dataclass(frozen=True)
class _Question:
    """One question to LumoAuth about a tool call: whose grant is asked for."""

    subject_type: str
    subject_id: str
    #: The user for whom the agent in the subject acts.
    on_behalf_of: Optional[str] = None
    #: The agent that makes the call, when the subject is the user.
    actor: Optional[str] = None

    def key(self, tool: str) -> Tuple[str, ...]:
        return (self.subject_type, self.subject_id, tool, self.on_behalf_of or "", self.actor or "")


def _questions(caller: AccessTokenClaims, mode: DelegatedCalls) -> List[_Question]:
    """Everyone whose grants a call of *caller* needs, in the order of asking. All must be allowed.

    With ``"both"`` the user comes first and the agent last: the last answer
    that allows the call is the one whose action id the outcome report names,
    and that is the agent's.
    """
    subject_type = "agent" if caller.is_agent else "user"
    actor = caller.actor
    # Only an agent can act with grants of its own. Any other actor (for
    # example, a client that acts for the person) leaves the subject in charge.
    if not isinstance(actor, str) or not actor.startswith("agent_"):
        return [_Question(subject_type, caller.sub)]
    if mode == "subject":
        # The question is about the user; LumoAuth learns which agent calls.
        return [_Question(subject_type, caller.sub, actor=actor if subject_type == "user" else None)]
    about_agent = _Question(
        "agent", actor, on_behalf_of=caller.sub if subject_type == "user" else None
    )
    if mode == "both":
        return [_Question(subject_type, caller.sub), about_agent]
    return [about_agent]


def _policy_subjects(caller: AccessTokenClaims, mode: DelegatedCalls) -> List[Tuple[str, str]]:
    """``(subject type, subject id)`` of every question for a call of *caller*."""
    return [(question.subject_type, question.subject_id) for question in _questions(caller, mode)]


def _acts_as_agent(caller: AccessTokenClaims) -> bool:
    """An agent calls, on its own or for a person."""
    actor = caller.actor
    return bool(caller.is_agent) or (isinstance(actor, str) and actor.startswith("agent_"))


class ClientCredentialsToken:
    """A cached client-credentials access token, usable as a ``token_provider``.

    The *client* gets a session of this package, which follows no redirect:
    the request holds the client secret, and every release of the SDK must
    send it to LumoAuth only.
    """

    def __init__(
        self,
        client: LumoAuth,
        client_id: str,
        client_secret: str,
        *,
        scopes: Sequence[str] = (MCP_AUTHORIZE_SCOPE,),
        leeway: float = 60.0,
    ) -> None:
        self._client = secure_client(client)
        self._client_id = client_id
        self._client_secret = checked_secret(client_secret, "client_secret")
        self._scopes = list(scopes)
        self._leeway = leeway
        self._token: Optional[str] = None
        self._expires_at = 0.0
        self._lock = threading.Lock()

    def __call__(self) -> str:
        with self._lock:
            now = time.monotonic()
            if self._token is not None and now < self._expires_at:
                return self._token
            response = self._client.auth.client_credentials(
                self._client_id, self._client_secret, scopes=self._scopes
            )
            token = response.get("access_token") if isinstance(response, dict) else None
            if not isinstance(token, str) or not token:
                raise LumoAuthConfigError("LumoAuth returned no access token for the MCP server's client")
            expires_in = response.get("expires_in")
            lifetime = float(expires_in) if isinstance(expires_in, (int, float)) else 300.0
            self._token = token
            self._expires_at = now + max(0.0, lifetime - self._leeway)
            return token

    def invalidate(self) -> None:
        with self._lock:
            self._token = None
            self._expires_at = 0.0


class DecisionCache:
    """A small time-bounded LRU of decisions, by subject and tool."""

    def __init__(self, ttl: float, max_entries: int = 10_000) -> None:
        self.ttl = ttl
        self._max_entries = max_entries
        self._entries: "OrderedDict[Tuple[str, ...], Tuple[float, Any]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: Tuple[str, ...]) -> Optional[Any]:
        if self.ttl <= 0:
            return None
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if entry[0] <= time.monotonic():
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return entry[1]

    def put(self, key: Tuple[str, ...], value: Any, ttl: Optional[float] = None) -> None:
        """Keep *value* for the cache's time, or for *ttl* seconds when that is shorter."""
        lifetime = self.ttl if ttl is None else min(self.ttl, ttl)
        if lifetime <= 0:
            return
        with self._lock:
            self._entries[key] = (time.monotonic() + lifetime, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _tool_approval_rules(tool: Any) -> Tuple[List[List[Dict[str, Any]]], List[AmountOf]]:
    """The ``require_jit`` checks of *tool*: what each requires, and their amount sources."""
    auth = getattr(tool, "auth", None)
    checks = list(auth) if isinstance(auth, (list, tuple)) else ([auth] if auth is not None else [])
    rules: List[List[Dict[str, Any]]] = []
    sources: List[AmountOf] = []
    for check in checks:
        required = getattr(check, "_lumo_jit_required", None)
        if isinstance(required, list) and required:
            rules.append(required)
            source = getattr(check, "_lumo_amount_of", None)
            if callable(source):
                sources.append(source)
    return rules, sources


def _call_approval_rules(call: CallState) -> Tuple[List[List[Dict[str, Any]]], List[AmountOf]]:
    """:func:`_tool_approval_rules` for every tool that runs *call*, each rule once."""
    rules: List[List[Dict[str, Any]]] = []
    sources: List[AmountOf] = []
    for tool in call.tools:
        more_rules, more_sources = _tool_approval_rules(tool)
        rules += [rule for rule in more_rules if rule not in rules]
        sources += [source for source in more_sources if source not in sources]
    return rules, sources


async def _list_tools(context: MiddlewareContext[Any], call_next: Callable[[Any], Any]) -> Sequence[Tool]:
    """Read a tool list. The approval checks then decide what is shown and redeem nothing."""
    token = listing_tools.set(True)
    try:
        return await call_next(context)
    finally:
        listing_tools.reset(token)


async def _resolve_tool(context: MiddlewareContext[Any]) -> Optional[Tool]:
    """The tool that this call would run, as FastMCP resolves it for this caller.

    ``None`` when the server has no such tool for the caller: it is unknown,
    switched off, or one of its own checks (scopes, ``require_jit``) said no.
    """
    fastmcp_context = context.fastmcp_context
    server = fastmcp_context.fastmcp if fastmcp_context is not None else None
    if server is None:
        return None
    name = context.message.name
    version = None
    try:
        from fastmcp.server.middleware.authorization import _requested_version

        version = _requested_version(context.message.meta)
    except Exception:  # another FastMCP release: the highest version is used
        version = None
    tool = await server.get_tool(name, version=version)
    if tool is None:
        try:
            from fastmcp.server.providers.addressing import parse_hashed_backend_name

            hashed = parse_hashed_backend_name(name)
            if hashed is not None:
                # FastMCP 4.1 takes no version here.
                options = {"version": version} if version is not None else {}
                tool = await server.get_tool_by_hash(hashed[0], hashed[1], **options)
        except Exception:
            tool = None
    return tool


#: Deeper than any real chain of mounted servers and transforms.
_MAX_TOOL_CHAIN = 16


async def _resolve_call(context: MiddlewareContext[Any], call: CallState) -> Optional[Tool]:
    """:func:`_resolve_tool`, and note in *call* which tools and servers will run it.

    A mounted server resolves the tool again under its own name, with its own
    checks. Those tools are followed here, so that an approval rule of a
    mounted tool is met and redeemed for the call that the client made.
    """
    tool = await _resolve_tool(context)
    if tool is None:
        return None
    # A tool can be addressed by another name than the one it is listed
    # under. Every rule is about the listed name.
    call.name = tool.name
    fastmcp_context = context.fastmcp_context
    call.servers = [fastmcp_context.fastmcp] if fastmcp_context is not None else []
    call.tools, call.passed_on = [tool], []
    current: Any = tool
    while len(call.tools) < _MAX_TOOL_CHAIN:
        parent = getattr(current, "parent_tool", None)
        mounted, name = getattr(current, "_server", None), getattr(current, "_original_name", None)
        if parent is not None:
            current = parent
        elif mounted is not None and isinstance(name, str) and hasattr(mounted, "get_tool"):
            call.servers.append(mounted)
            call.passed_on.append((mounted, name))
            current = await _tool_of_mounted(mounted, name, getattr(current, "version", None))
            if current is None:
                break  # the mounted server has no such tool for this caller, and will say so
        else:
            break
        call.tools.append(current)
    return tool


async def _tool_of_mounted(server: Any, name: str, version: Optional[str]) -> Optional[Tool]:
    from fastmcp.server.context import Context
    from fastmcp.utilities.versions import VersionSpec

    async with Context(fastmcp=server):
        return await server.get_tool(name, version=VersionSpec(eq=version) if version else None)


def _call_state(context: MiddlewareContext[Any]) -> CallState:
    """The state of the call in *context*.

    A tool can call other tools. Each of those calls has a state of its own:
    it is decided, redeemed and reported as the tool that runs, with its own
    arguments. Only a mounted server that receives the client's call shares
    the approvals that were redeemed for it.
    """
    name, arguments = context.message.name, context.message.arguments or {}
    dispatch = context.fastmcp_context
    outer = current_call.get()
    if outer is not None and dispatch is not None:
        if (
            outer.dispatch is dispatch
            and name == outer.message_name
            and dict(arguments) == dict(outer.arguments)
        ):
            return outer  # another middleware of this server already has the call
        same = outer.nested(dispatch.fastmcp, name, arguments)
        if same is not None:
            same.dispatch = dispatch
            return same
        if outer.dispatch is not dispatch:
            outer.made_calls = True
    return CallState(name, arguments, dispatch=dispatch)


def _refuse_without_key(provider: Any) -> None:
    """The registration needs the server key and there is none: no tool runs, whoever calls it."""
    if getattr(provider, "_key_required", False):
        from lumoauth_fastmcp.provider import KEY_REQUIRED_MESSAGE

        raise AuthorizationError(KEY_REQUIRED_MESSAGE)


def _in_background_task() -> bool:
    """Whether this is a background task that an authenticated caller started."""
    try:
        from fastmcp_tasks.context import get_task_context
    except ImportError:
        return False
    task = get_task_context()
    # No scope: the task came from a client without an OAuth step.
    return task is not None and task.task_scope is not None


async def _redeem_for_call(
    provider: Any,
    caller: AccessTokenClaims,
    call: CallState,
    rules: Sequence[Sequence[Mapping[str, Any]]],
    sources: Sequence[AmountOf],
) -> None:
    """Redeem the approvals behind *rules* for *call*, off the event loop. Raises when not redeemed."""
    if not rules:
        return
    state = current_request_state()
    await anyio.to_thread.run_sync(
        partial(
            redeem_approvals,
            provider if provider is not None else getattr(state, "provider", None),
            caller,
            call,
            rules,
            sources,
            jit_token=state.jit_token if state is not None else None,
            traceparent=state.outbound_traceparent if state is not None else None,
        )
    )


def _refusal_code(exc: BaseException, call: CallState) -> str:
    """A short code for why a call that LumoAuth allowed did not run."""
    if call.refusal:
        return call.refusal
    reason = getattr(exc, "reason", None)
    if isinstance(reason, str) and reason:
        return reason
    if isinstance(exc, NotFoundError):
        return "unknown_tool"
    if isinstance(exc, ValidationError):
        return "invalid_arguments"
    return "not_authorized"


def _is_timeout(exc: BaseException) -> bool:
    """Whether *exc* is a timeout, or FastMCP's error for one (it keeps the cause)."""
    seen = 0
    current: Optional[BaseException] = exc
    while current is not None and seen < 5:
        if isinstance(current, TimeoutError):
            return True
        current = current.__cause__ or current.__context__
        seen += 1
    return False


async def _run_and_report(
    provider: Any,
    call: CallState,
    run: Callable[[], Any],
) -> Any:
    """Run the tool, and queue what became of the call for LumoAuth.

    Nothing is queued without an action id (LumoAuth then keeps no record
    that an outcome could belong to), and reporting never changes the result.
    """
    events = getattr(provider, "_outcomes", None) if provider is not None else None
    if events is None or call.action_id is None:
        return await run()
    traceparent = outbound_traceparent()
    started = time.monotonic()

    def report(outcome: str, code: Optional[str] = None, *, timed: bool = True) -> None:
        events.outcome(
            call.action_id,
            call.name,
            outcome,
            duration_ms=(time.monotonic() - started) * 1000 if timed else None,
            error_code=code,
            traceparent=traceparent,
        )

    try:
        result = await run()
    except (AuthorizationError, NotFoundError, ValidationError) as exc:
        if call.made_calls:
            report("failed", "exception")  # the tool ran, and a call that it made was refused
        else:
            # A check of the tool, its arguments, or a redeem said no: the tool did not do its work.
            report("not_run", _refusal_code(exc, call), timed=False)
        raise
    except Exception as exc:
        report("failed", "timeout" if _is_timeout(exc) else "exception")
        raise
    except BaseException:
        report("failed", "cancelled")
        raise
    if not isinstance(result, ToolResult) and getattr(result, "task_id", None):
        return result  # a background task has started: what becomes of it is not known here
    if getattr(result, "is_error", False):
        report("failed", "tool_error")
    else:
        report("succeeded")
    return result


class ApprovalRedeemer(Middleware):
    """FastMCP middleware: redeem the approval of a tool call before the tool runs.

    A :class:`~lumoauth_fastmcp.LumoAuthProvider` adds this middleware by
    itself when the server has no :class:`LumoToolPolicy` (which does the same
    work). It keeps the call for ``ensure_jit``, and it redeems the approval
    behind a ``require_jit`` check of the tool.
    """

    def __init__(self, provider: Any = None) -> None:
        self._provider = provider

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        return await _list_tools(context, call_next)

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        _refuse_without_key(self._provider)
        call = _call_state(context)
        if call is current_call.get():
            return await call_next(context)  # a LumoToolPolicy further out has the call
        token = current_call.set(call)
        try:
            caller = current_caller()
            if caller is not None:
                call.deferred = True
                tool = await _resolve_call(context, call)
                fastmcp_context = context.fastmcp_context
                if tool is None and fastmcp_context is not None and fastmcp_context.fastmcp is not None:
                    # FastMCP would say the same next. Saying it here means
                    # that no tool runs whose checks this step did not see.
                    raise NotFoundError(f"Unknown tool: {visible_name(call.name)!r}")
                rules, sources = _call_approval_rules(call)
                call.amount_sources = list(sources)
                await _redeem_for_call(self._provider, caller, call, rules, sources)
                call.deferred = False
            return await call_next(context)
        finally:
            current_call.reset(token)


def _has_http_request() -> bool:
    try:
        get_http_request()
    except RuntimeError:
        return False
    return True


class LumoToolPolicy(Middleware):
    """FastMCP middleware: LumoAuth decides which tools each caller may run.

    Args:
        provider: A :class:`~lumoauth_fastmcp.LumoAuthProvider`; supplies the
            organization, the server id and the credential. With a server key
            on the provider, the middleware follows the registration: tool
            pinning, the stop check before a tool runs, and the per-tool
            policy when the registration has it switched on.
        server_id, org_id, lumoauth_url, client_id, client_secret: Override
            the provider's values (or the ``LUMOAUTH_*`` environment). The
            client credentials are used only without a server key.
        force: With a server key, ask LumoAuth about every tool whatever the
            switch on the registration says, as the policy did in earlier
            releases. Without a server key the policy always applies.
        cache_ttl: Seconds to remember a decision (default 30; 0 disables).
            A policy change in LumoAuth takes effect within this time.
        filter_list: Hide the tools a caller may not run from ``tools/list``.
            A tool that tool pinning withholds is hidden in any case.
        max_concurrency: Parallel decisions while filtering a list (without
            a server key; with one, a list is one batch question).
        delegated_calls: Who needs the grant when an agent acts for someone
            else (the token names the acting agent in ``act``). ``"agent"``
            (default) asks about the acting agent, because it makes the call;
            what the person allows is in the scopes of the token. ``"both"``
            needs the grant for the acting agent and for the subject of the
            token. ``"subject"`` asks about the subject only, so the agent is
            not checked.
        jit: ``{tool name: authorization_details requirement}``: tools that
            need a JIT approval whatever the registration says.
        amount_of: ``{tool name: function}``: for a tool whose approval has
            an amount, a function from the arguments of the call to
            ``{"amount": "50.00", "currency": "USD"}``. LumoAuth refuses a
            call whose amount is above the approved one.
        client: A ready :class:`lumoauth.LumoAuth` client whose token
            provider yields the server's ``mcp:authorize`` token (tests).

    Before a tool that needed an approval runs, the middleware asks LumoAuth
    to redeem the approval for this exact call (the tool name and the
    arguments). The tool runs only when LumoAuth confirms.

    Decisions fail closed: when LumoAuth cannot be asked, the tool is refused.
    Requests without OAuth (stdio, in-memory) are not checked, as FastMCP's
    own ``AuthMiddleware`` does.
    """

    def __init__(
        self,
        *,
        provider: Any = None,
        server_id: Optional[str] = None,
        org_id: Optional[str] = None,
        lumoauth_url: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        cache_ttl: float = 30.0,
        filter_list: bool = True,
        max_concurrency: int = 8,
        jit: Optional[Mapping[str, Any]] = None,
        client: Optional[LumoAuth] = None,
        delegated_calls: DelegatedCalls = "agent",
        force: bool = False,
        amount_of: Optional[Mapping[str, AmountOf]] = None,
    ) -> None:
        if delegated_calls not in ("agent", "both", "subject"):
            raise LumoAuthConfigError("delegated_calls must be 'agent', 'both' or 'subject'")
        self.delegated_calls = delegated_calls
        env = os.environ
        self.server_id = (
            server_id
            or getattr(provider, "server_id", None)
            or env.get("LUMOAUTH_MCP_SERVER_ID")
            or None
        )
        if not self.server_id:
            raise LumoAuthConfigError(
                "the tool policy needs the registered MCP server id (LUMOAUTH_MCP_SERVER_ID)"
            )
        self.filter_list = filter_list
        self.max_concurrency = max(1, max_concurrency)
        self.cache = DecisionCache(cache_ttl)
        #: Batch answers for ``tools/list``. LumoAuth writes no audit entry for
        #: them, so a ``tools/call`` never relies on this cache.
        self.list_cache = DecisionCache(cache_ttl)
        self._tokens: Optional[ClientCredentialsToken] = None
        self._jit: Dict[str, List[Dict[str, Any]]] = {}
        if jit:
            for tool_name, spec in jit.items():
                self._jit[tool_name] = _normalize_required_details(spec)
        self._amount_of: Dict[str, AmountOf] = {}
        for tool_name, source in (amount_of or {}).items():
            if not callable(source):
                raise LumoAuthConfigError(
                    f"amount_of[{tool_name!r}] must be a function of the call's arguments"
                )
            self._amount_of[tool_name] = source

        self._provider = provider
        #: The run-time client of a provider with a server key. It wins over
        #: client credentials; an explicit ``client=`` (tests) keeps the old path.
        self._runtime: Optional[RuntimeClient] = (
            getattr(provider, "_runtime_client", None) if client is None else None
        )
        self._force = bool(force)
        self._waiting_logged = False

        if client is None and self._runtime is None:
            org = org_id or getattr(provider, "org_id", None) or env.get("LUMOAUTH_ORG_ID") or None
            base = (
                lumoauth_url
                or getattr(provider, "lumoauth_url", None)
                or env.get("LUMOAUTH_URL")
                or None
            )
            cid = client_id or getattr(provider, "client_id", None) or env.get("LUMOAUTH_MCP_CLIENT_ID")
            secret = (
                checked_secret(client_secret, "client_secret")
                or getattr(provider, "client_secret", None)
                or env.get("LUMOAUTH_MCP_CLIENT_SECRET")
            )
            if not org:
                raise LumoAuthConfigError("the tool policy needs the organization (LUMOAUTH_ORG_ID)")
            if not cid or not secret:
                raise LumoAuthConfigError(
                    "the tool policy asks LumoAuth as the MCP server itself. Set "
                    "LUMOAUTH_MCP_SERVER_KEY to the server key from the MCP server's page in the "
                    "portal. Without a key, set LUMOAUTH_MCP_CLIENT_ID and "
                    "LUMOAUTH_MCP_CLIENT_SECRET to an OAuth client with the client_credentials "
                    "grant and the mcp:authorize scope, and select that client when you edit the MCP "
                    "server: step 'Who may connect and how', under 'Per-tool grants', 'Earlier "
                    "set-up'."
                )
            self._tokens = ClientCredentialsToken(LumoAuth(base_url=base, org_id=org), cid, secret)
            client = LumoAuth(base_url=base, org_id=org, token_provider=self._tokens)
        self._client = secure_client(client) if isinstance(client, LumoAuth) else client
        if provider is not None:
            provider._own_middleware = True

    # ── Decisions ─────────────────────────────────────────────────────

    async def is_allowed(self, caller: AccessTokenClaims, tool: str) -> bool:
        """Whether LumoAuth lets *caller* run *tool* (cached, fails closed).

        When an agent acts for someone else, the question is about the agent
        (see ``delegated_calls``).
        """
        return (await self._decision(caller, tool)).allowed

    async def _decision(
        self, caller: AccessTokenClaims, tool: str, *, approval: Optional[str] = None
    ) -> Decision:
        """LumoAuth's answer for a call of *tool* by *caller*: the first no, or the last yes."""
        tp = outbound_traceparent() or caller.traceparent or current_traceparent()
        decision = Decision(allowed=False)
        for question in _questions(caller, self.delegated_calls):
            decision = await self._ask(question, tool, tp, approval=approval)
            if not decision.allowed:
                break
        return decision

    async def _subject_is_allowed(
        self,
        subject_type: str,
        subject_id: str,
        tool: str,
        tp: Optional[str],
        *,
        approval: Optional[str] = None,
    ) -> bool:
        return (await self._ask(_Question(subject_type, subject_id), tool, tp, approval=approval)).allowed

    async def _ask(
        self,
        question: _Question,
        tool: str,
        tp: Optional[str],
        *,
        approval: Optional[str] = None,
    ) -> Decision:
        key = question.key(tool)
        # A decision that rests on an approval is asked for every call: the
        # approval is for one task, and each use belongs in the audit log.
        cached = self.cache.get(key) if approval is None else None
        if isinstance(cached, Decision):
            return cached
        try:
            decision = await anyio.to_thread.run_sync(
                partial(self._decide, question, tool, traceparent=tp, approval=approval)
            )
        except LumoAuthValidationError as exc:
            # A name LumoAuth cannot hold a policy for (too long, '/', ':' …).
            logger.warning(
                "LumoAuth cannot authorize tool %r: %s", visible_name(tool), plain_text(str(exc))
            )
            decision = Decision(allowed=False)
        except LumoAuthError as exc:
            logger.warning(
                "LumoAuth tool authorization failed for %r, refusing: %s",
                visible_name(tool),
                plain_text(str(exc)),
            )
            return Decision(allowed=False)
        if approval is None:
            if decision.allowed:
                # LumoAuth says for how long its yes may be used again. With
                # max_age 0 a limit counts this tool: every call is asked.
                self.cache.put(key, decision, ttl=decision.max_age)
            elif decision.reason != "limit_exceeded":
                # A limit can free up at any moment, so that no is never kept.
                self.cache.put(key, decision)
        return decision

    def _call_authorize_tool(
        self,
        subject_type: str,
        subject_id: str,
        tool: str,
        *,
        traceparent: Optional[str] = None,
    ) -> Any:
        if traceparent is not None:
            try:
                return self._client.mcp.authorize_tool(
                    self.server_id, subject_type, subject_id, tool, traceparent=traceparent
                )
            except TypeError:
                pass
        return self._client.mcp.authorize_tool(self.server_id, subject_type, subject_id, tool)

    def _decide(
        self,
        question: _Question,
        tool: str,
        *,
        traceparent: Optional[str] = None,
        approval: Optional[str] = None,
    ) -> Decision:
        subject_type, subject_id = question.subject_type, question.subject_id
        if self._runtime is not None:
            return self._runtime.authorize(
                subject_type,
                subject_id,
                tool,
                approval=approval,
                on_behalf_of=question.on_behalf_of,
                actor={"type": "agent", "id": question.actor} if question.actor else None,
                traceparent=traceparent,
            )
        # Without a server key: the SDK's call. It carries the subject and the
        # tool only, and its answer is a yes or a no.
        try:
            decision = self._call_authorize_tool(
                subject_type, subject_id, tool, traceparent=traceparent
            )
        except LumoAuthAuthenticationError:
            # The cached server token was revoked or rotated: fetch a new one once.
            if self._tokens is None:
                raise
            self._tokens.invalidate()
            decision = self._call_authorize_tool(
                subject_type, subject_id, tool, traceparent=traceparent
            )
        return Decision(allowed=bool(decision.allowed))

    async def _batch_allowed(self, caller: AccessTokenClaims, names: Sequence[str]) -> Set[str]:
        """The tools of *names* that every subject of the call may run (for ``tools/list``)."""
        assert self._runtime is not None
        allowed: Set[str] = set(names)
        tp = outbound_traceparent()
        for question in _questions(caller, self.delegated_calls):
            subject_type, subject_id = question.subject_type, question.subject_id
            known: Dict[str, bool] = {}
            unknown: List[str] = []
            for name in names:
                answer = self.cache.get(question.key(name))
                cached = answer.allowed if isinstance(answer, Decision) else None
                if cached is None:
                    cached = self.list_cache.get((subject_type, subject_id, name))
                if cached is None:
                    unknown.append(name)
                else:
                    known[name] = bool(cached)
            for start in range(0, len(unknown), MAX_BATCH):
                chunk = unknown[start : start + MAX_BATCH]
                try:
                    decisions = await anyio.to_thread.run_sync(
                        partial(
                            self._runtime.authorize_batch,
                            subject_type,
                            subject_id,
                            chunk,
                            traceparent=tp,
                        )
                    )
                except LumoAuthError as exc:
                    # Fail closed: the tools of this chunk stay hidden, and nothing is cached.
                    logger.warning("LumoAuth could not be asked about the tool list, hiding tools: %s", exc)
                    continue
                for name in chunk:
                    decision = decisions.get(name)
                    # A tool that only a limit refuses now stays in the list:
                    # the caller may run it again once the limit frees up.
                    verdict = isinstance(decision, Mapping) and (
                        decision.get("allowed") is True or decision.get("reason") == "limit_exceeded"
                    )
                    known[name] = verdict
                    self.list_cache.put((subject_type, subject_id, name), verdict)
            allowed &= {name for name, verdict in known.items() if verdict}
        return allowed

    # ── What the registration says ────────────────────────────────────

    def _config(self) -> Optional[RuntimeConfig]:
        provider = self._provider
        return provider.runtime_config() if provider is not None else None

    def _policy_applies(self, config: Optional[RuntimeConfig]) -> bool:
        """Whether the per-tool policy decides now.

        Without a server key: always (the middleware was added on purpose).
        With one: when the registration has the switch on, or with ``force``.
        """
        if self._runtime is None:
            return True
        return self._force or (config is not None and config.policy_enabled)

    @staticmethod
    def _effect(name: str, config: Optional[RuntimeConfig]) -> str:
        """``block``, ``everyone``, ``grant`` or ``ask`` for one tool.

        A tool that the registration does not list needs a grant, and so does
        every tool while the registration's switch is off (``force``) or
        without a server key.
        """
        if config is None or not config.policy_enabled:
            return "grant"
        rule = config.tools.get(name)
        return rule.effect if rule is not None else "grant"

    def _approval_requirement(self, name: str, config: Optional[RuntimeConfig]) -> List[Dict[str, Any]]:
        """The ``authorization_details`` entry an agent needs for an ``ask`` tool."""
        rule = config.tools.get(name) if config is not None else None
        if rule is not None and rule.approval:
            try:
                return _normalize_required_details(rule.approval)
            except ValueError:
                pass
        resource = getattr(self._provider, "resource", None)
        return _normalize_required_details(
            {"type": "mcp_tool", "actions": [name], "locations": [resource] if resource else None}
        )

    def _record(self, reason: str, tool: Optional[str]) -> None:
        record = getattr(self._provider, "_record", None)
        if record is not None and self._runtime is not None:
            record(reason, tool)

    @staticmethod
    def _server_of(context: MiddlewareContext[Any]) -> Any:
        fastmcp_context = context.fastmcp_context
        return fastmcp_context.fastmcp if fastmcp_context is not None else None

    async def _current_tool(self, context: MiddlewareContext[mt.CallToolRequestParams]) -> Optional[Tool]:
        """The tool that this call would run, as FastMCP resolves it for this caller."""
        call = current_call.get()
        return await (_resolve_tool(context) if call is None else _resolve_call(context, call))

    # ── The decision for one tools/call ───────────────────────────────

    async def _authorize_call(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        name: str,
        arguments: Mapping[str, Any],
    ) -> None:
        """Decide one ``tools/call``. Returns when the tool may run, raises when not.

        Every entry point for a tool call ends here, and the steps run in
        this order:

        1. **Caller**: a verified caller exists.
        2. **Pin**: under ``enforce``, the tool's current definition is the
           approved one.
        3. **Stop check**: LumoAuth confirms the token; strict unless the
           tool is known to be read-only.
        4. **Policy**: the tool's effect on the registration (``block``,
           ``everyone``, ``grant``, ``ask``), when the per-tool policy applies.
        5. **Local rules**: the ``jit=`` option of this middleware. (Scopes
           and ``require_user`` / ``require_agent`` are checks of the tool
           itself, which FastMCP runs.)
        6. **Redeem**: :meth:`_redeem` asks LumoAuth to redeem the approval
           for this exact call, when the call needed one.
        """
        call = current_call.get()
        #: Every approval rule that this call had to meet, and did.
        rules: List[Sequence[Mapping[str, Any]]] = []
        shown = visible_name(name)
        # 1. Caller
        caller = current_caller()
        if caller is None:
            if not _has_http_request() and not _in_background_task():
                return  # stdio and in-memory clients have no OAuth step
            raise AuthorizationError(f"Authorization failed for tool '{shown}': no verified caller")

        def decided(step: str) -> bool:
            """Whether *step* was done for this call; it is from now on."""
            if call is None or self._provider is None:
                return False
            done = (id(self._provider), step) in call.decided
            call.decided.add((id(self._provider), step))
            return done

        config: Optional[RuntimeConfig] = None
        if self._runtime is not None:
            provider = self._provider
            config = self._config()
            if config is None:
                # LumoAuth has not said yet what applies to this server: refuse.
                reason, message = provider._config_refusal()
                if reason:
                    self._record(reason, name)
                raise AuthorizationError(message)
        tool = await self._current_tool(context)
        if tool is not None:
            name = tool.name
            shown = visible_name(name)
        if self._runtime is not None and not decided("definition and token"):
            server = self._server_of(context)
            entry: Optional[ToolEntry] = (
                tool_entry(tool, dereference=uses_dereference(server)) if tool is not None else None
            )
            pins = provider._pins

            # 2. Pin
            if entry is not None:
                pins.observe(entry)
                # The inventory is the list of the server that clients reach,
                # also when a mounted server asks here.
                await pins.sync(getattr(provider, "_server", None) or server)
                unapproved = pins.withheld_reason(entry)
                if unapproved is not None:
                    pins.note_unapproved(entry, unapproved)
                    if pins.enforcing:
                        self._record("tool_not_approved", name)
                        raise AuthorizationError(
                            f"Tool '{shown}' is not approved yet: its definition is new or "
                            "changed. An administrator approves it in LumoAuth."
                        )
            elif pins.enforcing:
                # No definition, so nothing that could have been approved.
                raise AuthorizationError(f"Unknown tool: {shown!r}")

            # 3. Stop check
            stop = provider._stop
            if stop is not None:
                access_token = get_access_token()
                if access_token is None:
                    raise AuthorizationError(
                        f"Authorization failed for tool '{shown}': no verified caller"
                    )
                strict = not pins.read_only(name, entry)
                result = await anyio.to_thread.run_sync(
                    partial(
                        stop.check,
                        access_token.token,
                        strict=strict,
                        token_exp=caller.exp,
                        traceparent=outbound_traceparent(),
                    )
                )
                if not result.allowed:
                    if result.verdict == INACTIVE:
                        self._record("token_inactive", name)
                        raise AuthorizationError(
                            f"Authorization failed for tool '{shown}': the access token is no "
                            "longer active"
                        )
                    if result.verdict == NOT_CONFIGURED:
                        raise AuthorizationError(NOT_CONFIGURED_MESSAGE)
                    self._record("lumoauth_unreachable", name)
                    raise AuthorizationError(UNREACHABLE_MESSAGE)

        # 4. Policy
        if self._policy_applies(config) and not decided("policy"):
            effect = self._effect(name, config)
            if effect == "block":
                self._record("tool_blocked", name)
                raise AuthorizationError(
                    f"Authorization failed for tool '{shown}': blocked by policy"
                )
            if effect == "ask" and _acts_as_agent(caller):
                # An agent needs a person's approval for this tool. The refusal
                # has the shape of require_jit, so the agent learns what to ask for.
                requirement = self._approval_requirement(name, config)
                self._require_details(caller, name, requirement)
                rules.append(requirement)
                decision = await self._decision(caller, name, approval="verified")
                if not decision.allowed:
                    raise self._policy_refusal(name, decision)
                self._allowed_by(decision, call)
            elif effect != "everyone":
                # 'grant', and 'ask' for a person who calls directly.
                decision = await self._decision(caller, name)
                if not decision.allowed:
                    raise self._policy_refusal(name, decision)
                self._allowed_by(decision, call)

        # 5. Local rules
        try:
            jit_required = self._jit.get(name)
            if jit_required:
                self._require_details(caller, name, jit_required)
                rules.append(jit_required)

            # 6. Redeem
            if tool is None and self._server_of(context) is not None:
                # FastMCP has no such tool for this caller and would say so
                # next. Saying it here spends no approval on a call that
                # cannot run, and no tool runs that this step did not see.
                raise NotFoundError(f"Unknown tool: {shown!r}")
            await self._redeem(caller, name, arguments, rules=rules, tool_object=tool)
        except (AuthorizationError, NotFoundError) as exc:
            self._not_run(call, exc)
            raise

    def _policy_refusal(self, name: str, decision: Decision) -> AuthorizationError:
        """The error for a call that LumoAuth's policy answer refuses."""
        if decision.reason == "limit_exceeded":
            # A limit in LumoAuth: the client gets LumoAuth's sentence and the wait.
            self._record("limit_exceeded", name)
            return ToolRefusedError(
                limit_text(decision.message, decision.retry_after),
                reason="limit_exceeded",
                retry_after=decision.retry_after,
                limit_id=decision.limit_id,
            )
        return AuthorizationError(
            f"Authorization failed for tool '{visible_name(name)}': LumoAuth policy does not allow this caller"
        )

    @staticmethod
    def _allowed_by(decision: Decision, call: Optional[CallState]) -> None:
        """Keep the action id of the answer that allowed the call (the last one asked)."""
        if call is not None:
            call.action_id = decision.action_id

    def _not_run(self, call: Optional[CallState], exc: BaseException) -> None:
        """LumoAuth allowed the call and a later step refused it: report that the tool did not run."""
        events = getattr(self._provider, "_outcomes", None)
        if events is None or call is None or call.action_id is None:
            return
        events.outcome(
            call.action_id,
            call.name,
            "not_run",
            error_code=_refusal_code(exc, call),
            traceparent=outbound_traceparent(),
        )
        call.action_id = None  # reported: the run step reports nothing more

    def _require_details(
        self, caller: AccessTokenClaims, name: str, required: Sequence[Mapping[str, Any]]
    ) -> None:
        """Refuse the call unless the caller holds every required JIT approval.

        Only the JIT token of the ``X-LumoAuth-Jit-Token`` header counts.
        ``authorization_details`` of the access token itself are a standing
        consent from the sign-in: they cannot be spent or bound to a call.
        """
        missing = missing_authorization_details(required, approval_details(caller))
        if not missing:
            return
        err = InsufficientAuthorizationDetailsError(missing, jit_token_error=jit_token_error(caller))
        state = current_request_state()
        if state is not None:
            state.jit_failure = err
        self._record("approval_required", name)
        call = current_call.get()
        if call is not None:
            call.refusal = "approval_required"
        raise err

    async def _redeem(
        self,
        caller: AccessTokenClaims,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        rules: Sequence[Sequence[Mapping[str, Any]]] = (),
        tool_object: Optional[Tool] = None,
    ) -> None:
        """Step 6 of a tool call: LumoAuth redeems the approval for this exact call.

        *rules* are the approval rules that the call met in the steps before:
        a tool that LumoAuth marks "ask", and the ``jit=`` option. The
        ``require_jit`` checks of the tool itself are added here.

        A call that needed no approval is not redeemed. For the others the
        method asks LumoAuth once, with the JIT token of the approval as
        bearer, the digest of the call, and the amount when ``amount_of``
        gives one. The caller's access token is never sent.
        It returns only when LumoAuth answered that the approval is redeemed.
        Any other answer, and no answer, raises: the tool does not run.
        """
        call = current_call.get()
        if call is None:
            call = CallState(tool, arguments)
        if tool_object is not None and not call.tools:
            call.tools = [tool_object]
        tool_rules, tool_sources = _call_approval_rules(call)
        sources: List[AmountOf] = []
        if tool in self._amount_of:
            sources.append(self._amount_of[tool])
        sources += tool_sources
        call.amount_sources = list(sources)
        await _redeem_for_call(self._provider, caller, call, [*rules, *tool_rules], sources)

    # ── FastMCP middleware hooks ──────────────────────────────────────

    async def on_list_tools(
        self,
        context: MiddlewareContext[mt.ListToolsRequest],
        call_next: CallNext[mt.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        tools = await _list_tools(context, call_next)
        if self._runtime is None:
            return await self._legacy_filter(tools)

        caller = current_caller()
        if caller is None:
            return tools if not _has_http_request() else []
        provider = self._provider
        config = self._config()
        if config is None:
            if not self._waiting_logged:
                self._waiting_logged = True
                logger.warning(
                    "No tools are listed: LumoAuth has not sent the runtime configuration of %s yet.",
                    self.server_id,
                )
            return []
        self._waiting_logged = False

        # Tool pinning: a definition that is not approved is not shown under enforce.
        pins = provider._pins
        dereference = uses_dereference(self._server_of(context))
        entries = [tool_entry(tool, dereference=dereference) for tool in tools]
        for entry in entries:
            pins.observe(entry)
        await pins.sync(getattr(provider, "_server", None) or self._server_of(context))
        shown: List[Tool] = []
        for tool, entry in zip(tools, entries):
            unapproved = pins.withheld_reason(entry)
            if unapproved is not None:
                pins.note_unapproved(entry, unapproved)
                if pins.enforcing:
                    continue
            shown.append(tool)

        if not self.filter_list or not self._policy_applies(config):
            return shown

        # The per-tool policy, by the effect of each tool.
        agent = _acts_as_agent(caller)
        effects = {tool.name: self._effect(tool.name, config) for tool in shown}
        need_grant = [
            name
            for name, effect in effects.items()
            if effect == "grant" or (effect == "ask" and not agent)
        ]
        granted = await self._batch_allowed(caller, need_grant) if need_grant else set()
        result: List[Tool] = []
        for tool in shown:
            effect = effects[tool.name]
            if effect == "block":
                continue
            if effect == "everyone" or (effect == "ask" and agent) or tool.name in granted:
                result.append(tool)
        return result

    async def _legacy_filter(self, tools: Sequence[Tool]) -> Sequence[Tool]:
        """``tools/list`` without a server key: one question per tool, as in earlier releases."""
        if not self.filter_list:
            return tools
        caller = current_caller()
        if caller is None:
            return tools if not _has_http_request() else []

        allowed: List[bool] = [False] * len(tools)
        limiter = anyio.Semaphore(self.max_concurrency)

        async def decide(index: int, tool: Tool) -> None:
            async with limiter:
                allowed[index] = await self.is_allowed(caller, tool.name)

        async with anyio.create_task_group() as group:
            for index, tool in enumerate(tools):
                group.start_soon(decide, index, tool)
        return [tool for tool, ok in zip(tools, allowed) if ok]

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        _refuse_without_key(self._provider)
        call = _call_state(context)
        token = current_call.set(call)
        try:
            call.deferred = True
            await self._authorize_call(context, call.name, call.arguments)
            call.deferred = False
            return await _run_and_report(self._provider, call, lambda: call_next(context))
        finally:
            current_call.reset(token)
