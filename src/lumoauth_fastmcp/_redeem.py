"""Redeeming an approval before the tool runs, and the state of one tool call.

A person's approval (a JIT token) can be for one use, for one exact call, or
for an amount. Only LumoAuth knows how often an approval was used, so the
package asks LumoAuth to redeem it for the call that is about to run
(``POST /jit/redeem``, with the JIT token as bearer). The caller's access
token is never sent there.

The tool runs only after LumoAuth answered ``200`` with ``"redeemed": true``.
Every other answer, a timeout, a network error or a body that is not JSON
refuses the call. There is one attempt and no grace period: a second attempt
could spend two uses.

One call redeems the JIT token at most once, whoever asks: the per-tool policy,
a ``require_jit`` check of the tool, or ``ensure_jit`` in the tool's body.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from fastmcp.exceptions import AuthorizationError

from lumoauth_fastmcp._runtime import (
    Transport,
    _requests_transport,
    _retry_after,
    _whole_seconds,
    plain_text,
    visible_name,
)
from lumoauth_fastmcp.call_digest import CallDigestError, call_digest

__all__ = [
    "AmountOf",
    "CallState",
    "JIT_DETAILS_CLAIM",
    "RedeemAnswer",
    "Redeemer",
    "ToolRefusedError",
    "approval_details",
    "current_call",
    "format_amount",
    "limit_text",
    "listing_tools",
    "read_amount",
]

logger = logging.getLogger("lumoauth.fastmcp")

#: One attempt, and at most this long.
REDEEM_TIMEOUT = 5.0

#: A function from the arguments of a call to its amount:
#: ``{"amount": "50.00", "currency": "USD"}``, or ``None`` for a call without one.
AmountOf = Callable[[Mapping[str, Any]], Optional[Mapping[str, Any]]]

NOT_CONFIRMED = "approval_not_confirmed"

#: Reason -> the sentence for the MCP client.
MESSAGES: Dict[str, str] = {
    "approval_call_mismatch": (
        "The approval is for another call: the arguments differ from the approved ones. "
        "Ask for a new approval for this call."
    ),
    "approval_used": "This approval was used already. Ask for a new approval.",
    "approval_amount_mismatch": (
        "The approval does not cover this amount: the amount is above the approved one, or the "
        "currency differs. Ask for a new approval for this amount."
    ),
    "approval_amount_required": (
        "The approval is for an amount, and this MCP server did not state the amount of the call. "
        "For the developer: give the amount of this tool's call with amount_of=."
    ),
    "approval_not_active": "This approval is no longer active. Ask for a new approval.",
    NOT_CONFIRMED: "LumoAuth did not confirm the approval, so the tool was not run.",
}
#: Refusals after which the client can ask for a new approval the usual way.
NEW_APPROVAL_HELPS = frozenset({"approval_call_mismatch", "approval_used", "approval_not_active"})

_REFUSALS: Dict[Tuple[int, str], str] = {
    (409, "call_mismatch"): "approval_call_mismatch",
    (409, "grant_used"): "approval_used",
    (409, "amount_mismatch"): "approval_amount_mismatch",
    (400, "amount_required"): "approval_amount_required",
    (410, "grant_not_active"): "approval_not_active",
    (429, "limit_exceeded"): "limit_exceeded",
}

_AMOUNT = re.compile(r"^[0-9]+(\.[0-9]+)?$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")


class ToolRefusedError(AuthorizationError):
    """A tool call that LumoAuth or this package refused, with the reason as data.

    The MCP client receives the text. ``reason``, ``retry_after`` (seconds)
    and ``limit_id`` are for code that catches the error in the server.
    """

    def __init__(
        self,
        message: str,
        *,
        reason: str,
        retry_after: Optional[int] = None,
        limit_id: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.retry_after = retry_after
        self.limit_id = limit_id


def limit_text(message: Optional[str], retry_after: Optional[int]) -> str:
    """LumoAuth's sentence about a limit, and when to try again."""
    text = message or "A limit in LumoAuth does not allow this call now."
    if retry_after is not None:
        text = f"{text} Try again in {retry_after} second{'' if retry_after == 1 else 's'}."
    return text


@dataclass
class CallState:
    """One ``tools/call`` while it is decided and run."""

    name: str
    arguments: Mapping[str, Any]
    #: SHA-256 of every token that LumoAuth redeemed for this call. A mounted
    #: server that the same call is passed on to shares the set. A call that a
    #: tool makes itself has its own: an approval of one call never covers another.
    redeemed: Set[bytes] = field(default_factory=set)
    #: ``Lumo-Action-Id`` of the answer that allowed the call.
    action_id: Optional[str] = None
    #: Why a step after LumoAuth's yes refused the call.
    refusal: Optional[str] = None
    #: Amount sources of the rules that apply to the call, in order.
    amount_sources: List[AmountOf] = field(default_factory=list)
    #: ``True`` while the middleware resolves the tool: it redeems right after,
    #: off the event loop, so a ``require_jit`` check leaves the redeem to it.
    deferred: bool = False
    #: The tool name that the client sent, which is the one in the digest of
    #: the call. A mounted server knows the tool by another name.
    client_name: str = ""
    #: The tool name in the message that this server received.
    message_name: str = field(init=False, default="")
    #: The resolved tool, and behind a mounted server the tools that run it.
    tools: List[Any] = field(default_factory=list)
    #: The servers that serve the tools in :attr:`tools`.
    servers: List[Any] = field(default_factory=list)
    #: ``(server, tool name)`` of each mounted server that still has to
    #: receive this call.
    passed_on: List[Tuple[Any, str]] = field(default_factory=list)
    #: ``(provider, step)`` of the decisions that LumoAuth already made about
    #: this call. A mounted server under the same provider does not repeat them:
    #: LumoAuth knows the tool by the name that the client sent.
    decided: Set[Tuple[int, str]] = field(default_factory=set)
    #: The FastMCP context in which a server handles this call.
    dispatch: Any = None
    #: The tool made a call of its own, so its work had begun.
    made_calls: bool = False

    def __post_init__(self) -> None:
        self.client_name = self.client_name or self.name
        self.message_name = self.name

    def nested(self, server: Any, name: str, arguments: Mapping[str, Any]) -> Optional["CallState"]:
        """The state for this same call at a mounted server, or ``None`` when it is another call.

        Each mounted server receives the call once, with the same arguments.
        """
        for index, (mounted, tool_name) in enumerate(self.passed_on):
            if mounted is server and tool_name == name and dict(self.arguments) == dict(arguments):
                del self.passed_on[: index + 1]
                return CallState(
                    name,
                    arguments,
                    redeemed=self.redeemed,
                    client_name=self.client_name,
                    decided=self.decided,
                )
        return None

    def runs(self, component: Any, server: Any) -> bool:
        """Whether *component* of *server* is the tool of this call."""
        return any(known is server for known in self.servers) and any(
            tool.name == component.name for tool in self.tools
        )


#: The tool call that is being served. Set by the middleware of this package.
current_call: ContextVar[Optional[CallState]] = ContextVar("lumoauth_fastmcp_call", default=None)
#: Set while a tool list is read: a check then decides what is shown, and no tool runs.
listing_tools: ContextVar[bool] = ContextVar("lumoauth_fastmcp_listing", default=False)


# ── The amount of a call ─────────────────────────────────────────────


def format_amount(value: Any) -> str:
    """Write an amount as a decimal string without an exponent.

    Raises:
        ValueError: The value is not an amount that can be written exactly.
    """
    if isinstance(value, bool):
        raise ValueError("an amount is a decimal string or a number")
    if isinstance(value, str):
        text = value.strip()
        if not _AMOUNT.match(text):
            raise ValueError("an amount is a decimal string such as '50.00'")
        return text
    if isinstance(value, int):
        number = Decimal(value)
    elif isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("an amount must be finite")
        number = Decimal(repr(value))
    elif isinstance(value, Decimal):
        number = value
    else:
        raise ValueError("an amount is a decimal string or a number")
    try:
        if not number.is_finite() or number < 0:
            raise ValueError("an amount is a finite number that is not negative")
        text = format(number, "f")
    except InvalidOperation as exc:  # pragma: no cover - defensive
        raise ValueError("the amount cannot be written exactly") from exc
    if not _AMOUNT.match(text) or len(text) > 64:
        raise ValueError("the amount cannot be written exactly")
    return text


def read_amount(source: AmountOf, arguments: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    """``(amount, currency)`` of a call, or ``None`` when the source gives none.

    Raises:
        ValueError: The source failed or gave a value that is not an amount.
    """
    try:
        value = source(dict(arguments))
    except Exception as exc:
        raise ValueError(f"amount_of raised {type(exc).__name__}") from exc
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ValueError("amount_of must return {'amount': ..., 'currency': ...} or None")
    currency = value.get("currency")
    currency = currency.strip().upper() if isinstance(currency, str) else ""
    if not _CURRENCY.match(currency):
        raise ValueError("amount_of must return a currency of three letters, such as 'USD'")
    return format_amount(value.get("amount")), currency


# ── The call to LumoAuth ─────────────────────────────────────────────


@dataclass(frozen=True)
class RedeemAnswer:
    """What became of one redemption."""

    redeemed: bool
    #: The refusal reason for the MCP client, when not redeemed.
    reason: Optional[str] = None
    message: Optional[str] = None
    retry_after: Optional[int] = None
    limit_id: Optional[str] = None


class Redeemer:
    """Posts redemptions to ``{api_base}/jit/redeem``.

    Args:
        api_base: Returns ``{lumoauth_url}/orgs/{org}/api/v1``.
        transport: Takes the place of the HTTP call (tests).
    """

    def __init__(
        self,
        api_base: Callable[[], str],
        *,
        verify_tls: bool = True,
        transport: Optional[Transport] = None,
        timeout: float = REDEEM_TIMEOUT,
    ) -> None:
        self._api_base = api_base
        self._transport = transport or _requests_transport(verify_tls)
        self._timeout = timeout

    def redeem(
        self,
        token: str,
        call_sha256: str,
        *,
        amount: Optional[Tuple[str, str]] = None,
        traceparent: Optional[str] = None,
    ) -> RedeemAnswer:
        """One attempt. Anything but a recorded yes is a no."""
        from lumoauth_fastmcp import __version__

        body: Dict[str, Any] = {"call_sha256": call_sha256}
        if amount is not None:
            body["amount"], body["currency"] = amount
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            # The JIT token of the approval. Never the caller's access token.
            "Authorization": f"Bearer {token}",
            "User-Agent": f"lumoauth-fastmcp/{__version__}",
        }
        if traceparent:
            headers["traceparent"] = traceparent
        try:
            url = self._api_base().rstrip("/") + "/jit/redeem"
            status, answer_headers, answer = self._transport("POST", url, headers, body, self._timeout)
        except Exception as exc:
            # The text of a transport error names the address, never a credential.
            logger.warning("LumoAuth could not be asked to redeem an approval: %s", str(exc)[:300])
            return RedeemAnswer(False, NOT_CONFIRMED)
        if not isinstance(answer, Mapping):
            return RedeemAnswer(False, NOT_CONFIRMED)
        if status == 200 and answer.get("redeemed") is True:
            return RedeemAnswer(True)
        error = answer.get("error")
        reason = _REFUSALS.get((status, error if isinstance(error, str) else ""), NOT_CONFIRMED)
        if reason != "limit_exceeded":
            return RedeemAnswer(False, reason)
        limit = answer.get("limit")
        limit_id = limit.get("limit_id") if isinstance(limit, Mapping) else None
        if isinstance(limit_id, int) and not isinstance(limit_id, bool):
            limit_id = str(limit_id)
        retry_after = _whole_seconds(answer.get("retry_after"))
        if retry_after is None:
            retry_after = _whole_seconds(_retry_after(answer_headers))
        return RedeemAnswer(
            False,
            reason,
            message=plain_text(answer.get("error_description")) or plain_text(answer.get("message")),
            retry_after=retry_after,
            limit_id=plain_text(limit_id, 128),
        )


# ── Where an approval comes from ─────────────────────────────────────

#: Private member of the verified claims: the ``authorization_details`` of
#: the JIT token in the ``X-LumoAuth-Jit-Token`` header, when it was accepted.
JIT_DETAILS_CLAIM = "_jit_authorization_details"


def approval_details(caller: Any) -> List[Mapping[str, Any]]:
    """The approvals that count for an approval rule: those of the header JIT token.

    An approval is a just-in-time grant. It arrives as a JIT token in the
    ``X-LumoAuth-Jit-Token`` header, and LumoAuth confirms it for each call.
    ``authorization_details`` that the access token itself carries are a
    standing consent from the sign-in. LumoAuth cannot spend them or bind
    them to one call, so they never satisfy an approval rule.
    """
    raw = getattr(caller, "claims", None)
    details = raw.get(JIT_DETAILS_CLAIM) if isinstance(raw, Mapping) else None
    return [entry for entry in details if isinstance(entry, Mapping)] if isinstance(details, list) else []


def token_key(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest()


def digest_of(call: CallState) -> Optional[str]:
    """``call_sha256`` of *call*, or ``None`` for a call that has no digest."""
    try:
        return call_digest(call.client_name, call.arguments)
    except CallDigestError as exc:
        logger.warning("The call of tool %r has no digest, so its approval is not redeemed: %s", visible_name(call.name), plain_text(str(exc)))
        return None
