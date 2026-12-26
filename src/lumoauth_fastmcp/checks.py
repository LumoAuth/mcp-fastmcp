"""Authorization checks for FastMCP components, with LumoAuth semantics.

They plug into FastMCP's ``auth=`` argument of ``@mcp.tool`` /
``@mcp.resource`` / ``@mcp.prompt`` and into ``AuthMiddleware``::

    from fastmcp.server.middleware import AuthMiddleware
    from lumoauth_fastmcp import require_scopes, require_agent

    @mcp.tool(auth=require_scopes("invoices:refund"))
    def refund(invoice_id: str) -> str: ...

    mcp = FastMCP(..., middleware=[AuthMiddleware(auth=require_scopes("mcp:read"))])

Differences from FastMCP's own ``require_scopes``:

- LumoAuth's one wildcard rule applies: a granted scope that ends in
  ``:*`` covers the scopes under that prefix (``invoices:*`` covers
  ``invoices:refund`` and ``invoices:refund:partial``). Every other scope
  compares exactly, so ``invoices.*`` is an ordinary scope. Prefer narrow
  scopes: the MCP security best practices list wildcard scopes as a
  common mistake.
- A shortfall raises :class:`fastmcp.exceptions.InsufficientScopeError`
  naming the missing scopes. Through ``AuthMiddleware`` that becomes an
  ``insufficient_scope`` step-up; as a component-level ``auth=`` check,
  FastMCP hides the component instead.
"""

from __future__ import annotations

import base64
import json
import logging
from functools import partial
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

import anyio
from fastmcp.exceptions import AuthorizationError, InsufficientScopeError
from fastmcp.server.dependencies import get_access_token
from fastmcp.utilities.authorization import AuthCheck, AuthContext
from lumoauth.capabilities import any_capability_covers

from lumoauth_fastmcp._asgi import current_request_state
from lumoauth_fastmcp._redeem import (
    MESSAGES,
    NEW_APPROVAL_HELPS,
    NOT_CONFIRMED,
    AmountOf,
    CallState,
    RedeemAnswer,
    ToolRefusedError,
    approval_details,
    current_call,
    digest_of,
    limit_text,
    listing_tools,
    read_amount,
    token_key,
)
from lumoauth_fastmcp._runtime import plain_text, visible_name
from lumoauth_fastmcp.caller import current_caller, lumo_claims

logger = logging.getLogger("lumoauth.fastmcp")

__all__ = [
    "InsufficientAuthorizationDetailsError",
    "authorization_detail_covered",
    "build_authorization_detail",
    "capability_covered",
    "ensure_jit",
    "ensure_jit_async",
    "missing_authorization_details",
    "missing_scopes",
    "require_agent",
    "require_jit",
    "require_scopes",
    "require_user",
    "scope_covered",
]

def scope_covered(required: str, granted: Iterable[str]) -> bool:
    """``True`` when *required* is granted exactly or by a ``prefix:*`` scope.

    The same rule as LumoAuth's ``McpAuthorizationController::scopeCovered``.
    """
    for scope in granted:
        if scope == required:
            return True
        if scope.endswith(":*"):
            prefix = scope[:-1]  # keeps the trailing ':'
            if prefix != ":" and required.startswith(prefix) and len(required) > len(prefix):
                return True
    return False


def missing_scopes(required: Iterable[str], granted: Iterable[str]) -> List[str]:
    """The entries of *required* that *granted* does not cover, in order."""
    granted_list = list(granted)
    return [scope for scope in required if not scope_covered(scope, granted_list)]


def capability_covered(required: str, granted: Iterable[str]) -> bool:
    """LumoAuth's agent capability match (``AgentCapability::covers``).

    Capabilities are written ``<resource>:<action>`` and compare in the
    server's canonical form: trimmed, ASCII letters in lower case, ``.`` read
    as ``:``. A ``-`` is part of a name, so ``users-delete`` is not
    ``users:delete``. ``*`` covers everything, and ``users:*`` covers
    ``users:delete`` but not ``users`` itself. The rules come from
    :func:`lumoauth.any_capability_covers`, so they match the server's
    contract cases. Entries of *granted* that are not strings are ignored.

    Agent capabilities are judged with these rules, unlike
    :func:`scope_covered`, which compares token scopes exactly.
    """
    return any_capability_covers(granted, required)


def require_scopes(*scopes: str) -> AuthCheck:
    """Require every listed scope; wildcards in the token count."""
    if not scopes:
        raise ValueError("require_scopes() needs at least one scope")
    required = tuple(scopes)

    def check(ctx: AuthContext) -> bool:
        if ctx.token is None:
            return False
        missing = missing_scopes(required, ctx.token.scopes)
        if missing:
            _note_refusal("missing_scope")
            raise InsufficientScopeError(missing)
        return True

    check.__name__ = f"require_scopes({', '.join(required)})"
    return check


def require_agent(*capabilities: str) -> AuthCheck:
    """Admit only AI agents (``is_agent`` tokens) holding every listed capability."""
    required = tuple(capabilities)

    def check(ctx: AuthContext) -> bool:
        claims = lumo_claims(ctx.token)
        if claims is None or not claims.is_agent:
            return False
        return all(capability_covered(c, claims.capabilities) for c in required)

    check.__name__ = f"require_agent({', '.join(required)})"
    return check


def require_user(*, allow_delegation: bool = False) -> AuthCheck:
    """Admit only human users.

    Args:
        allow_delegation: Also admit an agent that acts for a user (the
            token's ``sub`` is the user and ``act`` names the agent).
    """

    def check(ctx: AuthContext) -> bool:
        claims = lumo_claims(ctx.token)
        if claims is None or claims.is_agent:
            return False
        return allow_delegation or not claims.is_delegated

    check.__name__ = "require_user()"
    return check


# ── JIT / RFC 9396 Rich Authorization Requests (RAR) ─────────────────

#: Claim under which the provider records why the request's
#: ``X-LumoAuth-Jit-Token`` was not accepted (never a token claim).
JIT_TOKEN_ERROR_CLAIM = "_jit_token_error"


def jit_token_error(claims: Optional[Any]) -> Optional[str]:
    """Why the caller's ``X-LumoAuth-Jit-Token`` was refused, or ``None``."""
    raw = getattr(claims, "claims", None)
    value = raw.get(JIT_TOKEN_ERROR_CLAIM) if isinstance(raw, Mapping) else None
    return value if isinstance(value, str) and value else None


class InsufficientAuthorizationDetailsError(AuthorizationError):
    """Raised when a tool or route requires RFC 9396 ``authorization_details`` (JIT step-up).

    Matches LumoAuth's ``JitAuthorizationErrorSubscriber`` error format so
    self-escalating agents (via ``JITContext`` or ``agent.request_jit_permission``)
    can read ``hint`` / ``header_value`` and request human approval: the hint
    is ONE ``authorization_details`` object, which is what
    ``POST /jit/request`` takes. When several entries are missing, the hint is
    the first one and ``required_details`` lists them all; the agent asks for
    one approval at a time.
    """

    error: str = "insufficient_authorization_details"

    def __init__(
        self,
        required_details: Sequence[Mapping[str, Any]],
        *,
        message: Optional[str] = None,
        jit_token_error: Optional[str] = None,
    ) -> None:
        #: Every missing entry.
        self.required_details: List[Dict[str, Any]] = [dict(item) for item in required_details]
        #: The entry to ask for: ``authorization_details_hint``.
        self.hint: Dict[str, Any] = (
            dict(self.required_details[0]) if self.required_details else {"type": "unknown"}
        )
        hint_json = json.dumps(self.hint, separators=(",", ":"))
        self.header_value: str = base64.b64encode(hint_json.encode("utf-8")).decode("ascii")
        if message is None:
            types = ", ".join(str(d.get("type") or "unknown") for d in self.required_details)
            message = (
                f"Authorization failed: insufficient_authorization_details "
                f"(required: {types}; authorization_details_hint={hint_json})"
            )
        if len(self.required_details) > 1:
            message = f"{message} The hint is the first of {len(self.required_details)} missing approvals."
        #: Why the call was refused, as a short code. ``approval_required``
        #: when the approval is missing; another code when LumoAuth did not
        #: redeem an approval that was presented (``approval_used``, …).
        self.reason: str = "approval_required"
        #: Why the request's ``X-LumoAuth-Jit-Token`` was not accepted, if it was refused.
        self.jit_token_error = jit_token_error
        if jit_token_error:
            message = f"{message} The X-LumoAuth-Jit-Token header was not accepted: {jit_token_error}."
        super().__init__(message)

    def to_dict(self) -> Dict[str, Any]:
        """Structured RFC 9396 challenge body."""
        return {
            "error": self.error,
            "error_description": str(self),
            "authorization_details_hint": self.hint,
            "Insufficient-Authorization-Details": self.header_value,
        }


def build_authorization_detail(
    type: str,
    *,
    actions: Optional[Iterable[str]] = None,
    locations: Optional[Iterable[str]] = None,
    identifier: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a normalized RFC 9396 ``authorization_details`` requirement entry."""
    if not isinstance(type, str) or not type.strip():
        raise ValueError("authorization_details 'type' must be a non-empty string")
    detail: Dict[str, Any] = {"type": type.strip()}
    if actions is not None:
        act_list = [str(a).strip() for a in actions if str(a).strip()]
        if act_list:
            detail["actions"] = act_list
    if locations is not None:
        loc_list = [str(loc).strip() for loc in locations if str(loc).strip()]
        if loc_list:
            detail["locations"] = loc_list
    if identifier is not None and str(identifier).strip():
        detail["identifier"] = str(identifier).strip()
    return detail


def _normalize_required_details(
    type_or_details: Union[str, Mapping[str, Any], Iterable[Mapping[str, Any]]],
    *,
    actions: Optional[Iterable[str]] = None,
    locations: Optional[Iterable[str]] = None,
    identifier: Optional[str] = None,
) -> List[Dict[str, Any]]:
    if isinstance(type_or_details, str):
        return [
            build_authorization_detail(
                type_or_details, actions=actions, locations=locations, identifier=identifier
            )
        ]
    if isinstance(type_or_details, Mapping):
        return [
            build_authorization_detail(
                str(type_or_details.get("type") or ""),
                actions=type_or_details.get("actions"),
                locations=type_or_details.get("locations"),
                identifier=type_or_details.get("identifier"),
            )
        ]
    result = [
        build_authorization_detail(
            str(item.get("type") or ""),
            actions=item.get("actions"),
            locations=item.get("locations"),
            identifier=item.get("identifier"),
        )
        for item in type_or_details
        if isinstance(item, Mapping)
    ]
    if not result:
        raise ValueError("require_jit() needs at least one authorization_details entry")
    return result


def _entry_covers(required: Mapping[str, Any], granted: Mapping[str, Any]) -> bool:
    req_type = required.get("type")
    grant_type = granted.get("type")
    if not isinstance(req_type, str) or grant_type not in (req_type, "*"):
        return False

    req_actions = required.get("actions")
    if isinstance(req_actions, list) and req_actions:
        grant_actions = granted.get("actions")
        if not isinstance(grant_actions, list):
            return False
        grant_set = {str(a) for a in grant_actions}
        if "*" not in grant_set and not all(str(a) in grant_set for a in req_actions):
            return False

    req_locations = required.get("locations")
    if isinstance(req_locations, list) and req_locations:
        grant_locations = granted.get("locations")
        if not isinstance(grant_locations, list):
            return False
        grant_loc_set = {str(loc) for loc in grant_locations}
        if "*" not in grant_loc_set and not all(str(loc) in grant_loc_set for loc in req_locations):
            return False

    req_id = required.get("identifier")
    if isinstance(req_id, str) and req_id:
        grant_id = granted.get("identifier")
        if grant_id not in (req_id, "*"):
            return False

    return True


def authorization_detail_covered(
    required: Mapping[str, Any], granted: Iterable[Mapping[str, Any]]
) -> bool:
    """``True`` when at least one entry in *granted* covers *required*."""
    return any(_entry_covers(required, entry) for entry in granted if isinstance(entry, Mapping))


def missing_authorization_details(
    required: Iterable[Mapping[str, Any]], granted: Iterable[Mapping[str, Any]]
) -> List[Dict[str, Any]]:
    """Return the entries of *required* that *granted* does not cover."""
    granted_list = [entry for entry in granted if isinstance(entry, Mapping)]
    return [dict(req) for req in required if not authorization_detail_covered(req, granted_list)]


def _note_refusal(reason: str) -> None:
    """Keep why the tool call that is being served was refused (for the outcome report)."""
    call = current_call.get()
    if call is not None and call.refusal is None:
        call.refusal = reason


def _missing_approval(
    missing: Sequence[Mapping[str, Any]], claims: Optional[Any]
) -> InsufficientAuthorizationDetailsError:
    err = InsufficientAuthorizationDetailsError(missing, jit_token_error=jit_token_error(claims))
    state = current_request_state()
    if state is not None:
        state.jit_failure = err
    _note_refusal("approval_required")
    return err


def require_jit(
    type_or_details: Union[str, Mapping[str, Any], Iterable[Mapping[str, Any]]],
    *,
    actions: Optional[Iterable[str]] = None,
    locations: Optional[Iterable[str]] = None,
    identifier: Optional[str] = None,
    amount_of: Optional[AmountOf] = None,
) -> AuthCheck:
    """Require a task-bound JIT grant (RFC 9396 ``authorization_details``).

    The approval is a JIT token in the ``X-LumoAuth-Jit-Token`` header. When
    that token is absent or lacks a matching ``authorization_details`` entry,
    raises :class:`InsufficientAuthorizationDetailsError` with
    ``authorization_details_hint``. ``authorization_details`` of the access
    token itself are a standing consent from the sign-in and do not count.

    Before the tool runs, the package asks LumoAuth to redeem the approval
    for this exact call. The tool runs only when LumoAuth confirms.

    Args:
        amount_of: For an approval with an amount: a function from the
            arguments of the call to ``{"amount": "50.00", "currency": "USD"}``.
            LumoAuth refuses a call whose amount is above the approved one.
    """
    required = _normalize_required_details(
        type_or_details, actions=actions, locations=locations, identifier=identifier
    )
    if amount_of is not None and not callable(amount_of):
        raise ValueError("require_jit(amount_of=...) takes a function of the call's arguments")

    def check(ctx: AuthContext) -> bool:
        claims = lumo_claims(ctx.token)
        if claims is None:
            return False
        missing = missing_authorization_details(required, approval_details(claims))
        if missing:
            raise _missing_approval(missing, claims)
        if listing_tools.get():
            return True  # the tool is shown to a caller who holds the approval
        call = current_call.get()
        if call is not None:
            if not call.deferred:
                if not _is_tool_of_the_call(call, ctx.component):
                    # A tool that is about to run inside another tool, past the
                    # middleware. The approval of the outer call is not for it.
                    logger.error(
                        "Tool %r is refused: it needs an approval, and it was not called through "
                        "the middleware. Call it with ctx.fastmcp.call_tool(name, arguments).",
                        visible_name(getattr(ctx.component, "name", "")),
                    )
                    raise redeem_refusal(RedeemAnswer(False, NOT_CONFIRMED), required)
                # The check passes for a tool call, so the approval must be
                # redeemed for it. For a check of the tool itself the
                # middleware has done that, and nothing is asked here. A
                # check elsewhere (FastMCP's AuthMiddleware) is redeemed now.
                _redeem_in_tool(claims, required, [amount_of] if amount_of is not None else [])
            return True
        state = current_request_state()
        if state is not None and state.may_call_a_tool():
            # A tool call that this package's middleware did not see: nobody
            # redeems the approval, so the tool must not run on it.
            logger.error(
                "require_jit() cannot redeem the approval: this package's middleware did not "
                "see the call. Put auth.approval_redeemer() or auth.tool_policy() first in "
                "middleware=[...] of FastMCP(...)."
            )
            raise redeem_refusal(RedeemAnswer(False, NOT_CONFIRMED), required)
        return True

    check.__name__ = f"require_jit({', '.join(d['type'] for d in required)})"
    # The middleware of this package reads these two: it redeems the approval
    # for the call. The check itself also runs for a tool list, where there
    # is no call to redeem.
    setattr(check, "_lumo_jit_required", required)
    setattr(check, "_lumo_amount_of", amount_of)
    return check


def _is_tool_of_the_call(call: CallState, component: Any) -> bool:
    from fastmcp.server.dependencies import get_context

    try:
        server = get_context().fastmcp
    except RuntimeError:
        return False
    return call.runs(component, server)


def _ensure_details(
    type_or_details: Union[str, Mapping[str, Any], Iterable[Mapping[str, Any]]],
    actions: Optional[Iterable[str]],
    locations: Optional[Iterable[str]],
    identifier: Optional[str],
    caller: Optional[Any],
    amount_of: Any,
) -> Tuple[Any, List[Dict[str, Any]], List[AmountOf]]:
    """The local half of ``ensure_jit``: the caller holds the approval. Returns what to redeem."""
    required = _normalize_required_details(
        type_or_details, actions=actions, locations=locations, identifier=identifier
    )
    claims = caller if caller is not None else current_caller()
    if claims is None:
        _note_refusal("approval_required")
        raise InsufficientAuthorizationDetailsError(required)
    # Only the approval of the header JIT token counts (see approval_details).
    missing = missing_authorization_details(required, approval_details(claims))
    if missing:
        raise _missing_approval(missing, claims)
    sources: List[AmountOf] = []
    if amount_of is not None:
        if callable(amount_of):
            sources.append(amount_of)
        elif isinstance(amount_of, Mapping):
            stated = dict(amount_of)
            sources.append(lambda _arguments: stated)
        else:
            raise ValueError(
                "ensure_jit(amount_of=...) takes {'amount': ..., 'currency': ...} or a function "
                "of the call's arguments"
            )
    return claims, required, sources


def ensure_jit(
    type_or_details: Union[str, Mapping[str, Any], Iterable[Mapping[str, Any]]],
    *,
    actions: Optional[Iterable[str]] = None,
    locations: Optional[Iterable[str]] = None,
    identifier: Optional[str] = None,
    caller: Optional[Any] = None,
    amount_of: Optional[Union[AmountOf, Mapping[str, Any]]] = None,
) -> None:
    """Verify inside a tool body that the current caller holds a JIT grant.

    Useful when ``identifier`` or ``locations`` depend on runtime tool arguments
    (for example ``ensure_jit("payment", actions=["refund"], identifier=invoice_id)``).

    The approval is the JIT token of the ``X-LumoAuth-Jit-Token`` header;
    ``authorization_details`` of the access token itself do not count.

    The function then asks LumoAuth to redeem the approval for this exact
    call, unless an earlier step of the same call redeemed it. It returns
    only when LumoAuth confirmed. The question to LumoAuth blocks for up to
    5 seconds: in an ``async def`` tool, use :func:`ensure_jit_async`.

    Args:
        amount_of: For an approval with an amount: the amount of this call as
            ``{"amount": "50.00", "currency": "USD"}``, or a function from the
            call's arguments to that.
    """
    _redeem_in_tool(*_ensure_details(type_or_details, actions, locations, identifier, caller, amount_of))


async def ensure_jit_async(
    type_or_details: Union[str, Mapping[str, Any], Iterable[Mapping[str, Any]]],
    *,
    actions: Optional[Iterable[str]] = None,
    locations: Optional[Iterable[str]] = None,
    identifier: Optional[str] = None,
    caller: Optional[Any] = None,
    amount_of: Optional[Union[AmountOf, Mapping[str, Any]]] = None,
) -> None:
    """:func:`ensure_jit` for an ``async def`` tool: the question to LumoAuth does not block the server."""
    plan = _redeem_plan(*_ensure_details(type_or_details, actions, locations, identifier, caller, amount_of))
    if plan is not None:
        await anyio.to_thread.run_sync(plan)


# ── Redeeming an approval for the call ───────────────────────────────


def redeem_refusal(
    answer: RedeemAnswer,
    required: Sequence[Mapping[str, Any]],
    *,
    message: Optional[str] = None,
) -> AuthorizationError:
    """The error for a call whose approval LumoAuth did not redeem."""
    reason = answer.reason or NOT_CONFIRMED
    if reason == "limit_exceeded":
        return ToolRefusedError(
            limit_text(answer.message, answer.retry_after),
            reason=reason,
            retry_after=answer.retry_after,
            limit_id=answer.limit_id,
        )
    text = message or MESSAGES.get(reason) or MESSAGES[NOT_CONFIRMED]
    if reason in NEW_APPROVAL_HELPS and required:
        # A new approval helps: say which one, in the form of a missing approval.
        hint = json.dumps(dict(required[0]), separators=(",", ":"))
        err = InsufficientAuthorizationDetailsError(
            required, message=f"{text} (authorization_details_hint={hint})"
        )
        err.reason = reason
        state = current_request_state()
        if state is not None:
            state.jit_failure = err
        return err
    return ToolRefusedError(text, reason=reason)


def redeem_approvals(
    provider: Any,
    caller: Any,
    call: CallState,
    rules: Sequence[Sequence[Mapping[str, Any]]],
    sources: Sequence[AmountOf],
    *,
    jit_token: Optional[str],
    traceparent: Optional[str],
) -> None:
    """Ask LumoAuth to redeem the approval behind *rules* for *call*. Blocks.

    The approval is the JIT token of the request's ``X-LumoAuth-Jit-Token``
    header, and that token is the bearer. The caller's access token is never
    sent. Returns when LumoAuth redeemed the token (once for a call). Raises
    when LumoAuth did not, and when anything stands in the way of the
    question: the tool must not run.
    """
    if not rules:
        return
    required_all: List[Mapping[str, Any]] = [entry for required in rules for entry in required]

    def refuse(answer: RedeemAnswer, *, message: Optional[str] = None, log: Optional[str] = None) -> None:
        if log:
            logger.warning("Tool %r is refused: %s", visible_name(call.name), plain_text(log))
        reason = answer.reason or NOT_CONFIRMED
        call.refusal = reason
        record = getattr(provider, "_record", None)
        if record is not None:
            record("limit_exceeded" if reason == "limit_exceeded" else "approval_not_redeemed", call.name)
        raise redeem_refusal(answer, required_all, message=message)

    # Every rule must rest on the header JIT token. The callers checked this
    # already; here it is checked again, next to the request that spends it.
    granted = approval_details(caller)
    missing = [entry for required in rules for entry in missing_authorization_details(required, granted)]
    if missing:
        call.refusal = "approval_required"
        raise _missing_approval(missing, caller)
    if not isinstance(jit_token, str) or not jit_token:
        refuse(RedeemAnswer(False, NOT_CONFIRMED), log="the JIT token of the approval is not at hand")
        return
    if token_key(jit_token) in call.redeemed:
        return

    redeemer = getattr(provider, "_redeemer", None)
    if redeemer is None:
        refuse(RedeemAnswer(False, NOT_CONFIRMED), log="no LumoAuthProvider serves this request")
        return
    digest = digest_of(call)
    if digest is None:
        refuse(RedeemAnswer(False, NOT_CONFIRMED))
        return

    amount: Optional[Tuple[str, str]] = None
    for source in sources:
        try:
            stated = read_amount(source, call.arguments)
        except ValueError as exc:
            refuse(
                RedeemAnswer(False, "approval_amount_required"),
                message=(
                    "This MCP server could not state the amount of the call, so the approval was "
                    "not redeemed and the tool was not run. For the developer: amount_of= must "
                    "return {'amount': '50.00', 'currency': 'USD'}."
                ),
                log=f"amount_of= gave no usable amount ({exc})",
            )
            return
        if stated is None:
            continue
        if amount is not None and stated != amount:
            refuse(
                RedeemAnswer(False, NOT_CONFIRMED),
                log="two amount_of= functions state different amounts for this call",
            )
            return
        amount = stated

    answer = redeemer.redeem(jit_token, digest, amount=amount, traceparent=traceparent)
    if not answer.redeemed:
        refuse(answer)
        return
    call.redeemed.add(token_key(jit_token))


def _redeem_plan(
    claims: Any, required: List[Dict[str, Any]], sources: List[AmountOf]
) -> Optional[Callable[[], None]]:
    """What ``ensure_jit`` still has to ask LumoAuth, as a function to run. ``None``: nothing."""
    state = current_request_state()
    call = current_call.get()
    if call is None:
        if state is None:
            if get_access_token() is None:
                # No MCP request over HTTP (a unit test, a script): nothing to redeem.
                return None
            # A background task: the request that carried the approval is over.
            logger.error(
                "ensure_jit() cannot redeem an approval inside a background task. Guard the tool "
                "with require_jit() or with tool_policy(jit=...): both redeem the approval before "
                "the task starts."
            )
            raise redeem_refusal(RedeemAnswer(False, NOT_CONFIRMED), required)
        # A tool call that this package's middleware did not see: the call
        # and its arguments are unknown, so the approval cannot be redeemed.
        logger.error(
            "ensure_jit() cannot redeem the approval: this package's middleware did not see "
            "the call. Put auth.approval_redeemer() or auth.tool_policy() first in "
            "middleware=[...] of FastMCP(...)."
        )
        err = redeem_refusal(RedeemAnswer(False, NOT_CONFIRMED), required)
        raise err
    return partial(
        redeem_approvals,
        state.provider if state is not None else None,
        claims,
        call,
        [required],
        [*sources, *call.amount_sources],
        jit_token=state.jit_token if state is not None else None,
        traceparent=state.outbound_traceparent if state is not None else None,
    )


def _redeem_in_tool(claims: Any, required: List[Dict[str, Any]], sources: List[AmountOf]) -> None:
    plan = _redeem_plan(claims, required, sources)
    if plan is not None:
        plan()
