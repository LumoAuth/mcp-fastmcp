"""What this MCP server asks LumoAuth at run time, as itself.

With a server key (``LUMOAUTH_MCP_SERVER_KEY``) the package calls five
endpoints below ``{lumoauth}/orgs/{org}/api/v1/mcp/servers/{id}``:

- ``GET  /runtime/config``: the registration as it is now (status, Require
  DPoP, scopes, the per-tool policy switch, the approved tool definitions);
- ``POST /runtime/tools``: the tools that this server serves, with their hashes;
- ``POST /runtime/token-status``: whether a caller's access token is still
  active (the stop check);
- ``POST /runtime/events``: counts of refused requests, for the audit log;
- ``POST /tools/authorize``: whether a caller may run a tool (one tool, or a
  batch for ``tools/list``).

Every call carries ``Authorization: Bearer <assertion>`` (see
:mod:`lumoauth_fastmcp._server_key`), has a timeout of 3 seconds and follows
no redirect. The caller's access token goes to ``runtime/token-status`` and
nowhere else.
"""

from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote

from lumoauth.errors import LumoAuthError, LumoAuthNetworkError

from lumoauth_fastmcp._http import SafeSession

__all__ = [
    "Clock",
    "RuntimeClient",
    "RuntimeConfig",
    "RuntimeRefused",
    "RuntimeUnreachable",
    "ToolRule",
    "Transport",
    "DEFAULT_STRICT_TTL",
    "DEFAULT_RELAXED_TTL",
    "DEFAULT_REFRESH_INTERVAL",
    "RUNTIME_TIMEOUT",
]

RUNTIME_TIMEOUT = 3.0
DEFAULT_STRICT_TTL = 5.0
DEFAULT_RELAXED_TTL = 60.0
DEFAULT_REFRESH_INTERVAL = 60.0
#: A registration is never re-read more often than this.
MIN_REFRESH_INTERVAL = 5.0

#: ``transport(method, url, headers, json_body, timeout) -> (status, headers, body)``.
#: ``body`` is the parsed JSON answer, or ``None`` when the answer is not JSON.
#: A network failure raises :class:`lumoauth.errors.LumoAuthNetworkError` or ``OSError``.
Transport = Callable[
    [str, str, Dict[str, str], Optional[Any], float], Tuple[int, Mapping[str, str], Any]
]


class Clock:
    """The two clocks the run-time checks read. Tests replace it."""

    def monotonic(self) -> float:
        return time.monotonic()

    def time(self) -> float:
        return time.time()


class RuntimeUnreachable(LumoAuthNetworkError):
    """LumoAuth cannot be reached: a network error, a timeout, HTTP 5xx or 429."""

    def __init__(self, message: str, *, retry_after: Optional[float] = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class RuntimeRefused(LumoAuthError):
    """LumoAuth answered and refused the call: the key, the server id or the request is wrong."""

    def __init__(
        self,
        message: str,
        *,
        status: int,
        error: Optional[str] = None,
        description: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.error = error
        #: LumoAuth's own sentence about the refusal, for example about the clock.
        self.description = description


_ACTION_ID = re.compile(r"^act_[0-9a-f]{24}$")


def header_value(headers: Any, name: str) -> Optional[str]:
    """One response header, whatever the case of its name."""
    try:
        value = headers.get(name)
        if value is None:
            wanted = name.lower()
            for key, candidate in headers.items():
                if isinstance(key, str) and key.lower() == wanted:
                    value = candidate
                    break
    except AttributeError:
        return None
    return value if isinstance(value, str) else None


def plain_text(value: Any, limit: int = 500) -> Optional[str]:
    """A sentence from LumoAuth, made safe to show: one line, bounded."""
    if not isinstance(value, str):
        return None
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in value).split())
    return text[:limit] or None


#: A tool name is cut here in a log line and in an error message.
MAX_SHOWN_NAME = 128


def visible_name(name: Any) -> str:
    """*name* on one bounded line: each character that does not print as a mark such as ``[U+000A]``.

    The caller of a tool chooses the name, so it must not start a new log
    line or fill the log.
    """
    text = name if isinstance(name, str) else str(name)
    shown = "".join(ch if ch.isprintable() else f"[U+{ord(ch):04X}]" for ch in text[:MAX_SHOWN_NAME])
    return shown if len(text) <= MAX_SHOWN_NAME else f"{shown}..."


def _whole_seconds(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value != value or value < 0 or value > 31 * 86400:
        return None
    return int(math.ceil(value))


@dataclass(frozen=True)
class Decision:
    """LumoAuth's answer about one tool call (the single form of ``tools/authorize``)."""

    allowed: bool
    reason: Optional[str] = None
    #: ``Lumo-Action-Id`` of an allowed answer: the id under which the
    #: outcome of the call is reported. ``None`` when LumoAuth sent none.
    action_id: Optional[str] = None
    #: Seconds for which an allowed answer may be used again. ``0``: ask for
    #: every call (a limit counts this tool). ``None``: LumoAuth did not say.
    max_age: Optional[float] = None
    #: For ``limit_exceeded``: LumoAuth's sentence, the wait and the limit.
    message: Optional[str] = None
    retry_after: Optional[int] = None
    limit_id: Optional[str] = None


def _requests_transport(verify_tls: bool) -> Transport:
    def send(
        method: str, url: str, headers: Dict[str, str], body: Optional[Any], timeout: float
    ) -> Tuple[int, Mapping[str, str], Any]:
        import requests

        try:
            with SafeSession() as session:
                response = session.request(
                    method,
                    url,
                    headers=headers,
                    json=body,
                    timeout=timeout,
                    verify=verify_tls,
                    # The assertion and a caller's token go to LumoAuth only.
                    allow_redirects=False,
                )
        except requests.RequestException as exc:
            # The text of a transport error names the address, never a credential.
            raise RuntimeUnreachable(f"cannot reach LumoAuth: {str(exc)[:300]}") from exc
        try:
            parsed = response.json()
        except ValueError:
            parsed = None
        return response.status_code, response.headers, parsed

    return send


def _retry_after(headers: Mapping[str, str]) -> Optional[float]:
    try:
        value = headers.get("Retry-After") or headers.get("retry-after")
    except AttributeError:
        return None
    try:
        seconds = float(value) if value is not None else None
    except (TypeError, ValueError):
        return None
    return seconds if seconds is not None and 0 <= seconds <= 3600 else None


class RuntimeClient:
    """HTTP client for the run-time endpoints of one MCP server."""

    def __init__(
        self,
        base_url: str,
        assertion: Callable[[], str],
        *,
        verify_tls: bool = True,
        transport: Optional[Transport] = None,
        timeout: float = RUNTIME_TIMEOUT,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        #: Called once for every request: LumoAuth accepts an assertion once.
        self._assertion = assertion
        self._transport = transport or _requests_transport(verify_tls)
        self._timeout = timeout

    @staticmethod
    def base_for(api_base: str, server_id: str) -> str:
        """``{api_base}/mcp/servers/{server_id}``."""
        return f"{api_base.rstrip('/')}/mcp/servers/{quote(server_id, safe='')}"

    # ── One request ───────────────────────────────────────────────────

    def _send(
        self,
        method: str,
        path: str,
        body: Optional[Any],
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> Tuple[int, Mapping[str, str], Any]:
        from lumoauth_fastmcp import __version__

        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._assertion()}",
            "User-Agent": f"lumoauth-fastmcp/{__version__}",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        try:
            return self._transport(method, self.base_url + path, headers, body, self._timeout)
        except RuntimeUnreachable:
            raise
        except (LumoAuthNetworkError, OSError) as exc:
            raise RuntimeUnreachable(f"cannot reach LumoAuth: {str(exc)[:300]}") from exc

    def _exchange(
        self,
        method: str,
        path: str,
        body: Optional[Any],
        headers: Optional[Mapping[str, str]] = None,
    ) -> Tuple[int, Mapping[str, str], Any]:
        # One attempt. A request is never sent again by itself: a second
        # send of a decision could count one tool call twice.
        return self._send(method, path, body, headers)

    @staticmethod
    def _refusal(status: int, answer_headers: Mapping[str, str], answer: Any, path: str) -> LumoAuthError:
        error = answer.get("error") if isinstance(answer, Mapping) else None
        error = error if isinstance(error, str) else None
        if status == 429 or status >= 500:
            return RuntimeUnreachable(
                f"LumoAuth answered HTTP {status} for {path}",
                retry_after=_retry_after(answer_headers),
            )
        description = plain_text(answer.get("error_description"), 300) if isinstance(answer, Mapping) else None
        # LumoAuth's sentence is shown as it is: it says, for example, that
        # the clock of this machine is wrong. It never holds a credential.
        return RuntimeRefused(
            f"LumoAuth answered HTTP {status}{' ' + error if error else ''} for {path}"
            + (f": {description}" if description else ""),
            status=status,
            error=error,
            description=description,
        )

    def _call(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        *,
        ok: Sequence[int] = (200,),
        headers: Optional[Mapping[str, str]] = None,
    ) -> Mapping[str, Any]:
        status, answer_headers, answer = self._exchange(method, path, body, headers)
        if status not in ok:
            raise self._refusal(status, answer_headers, answer, path)
        if not isinstance(answer, Mapping):
            raise RuntimeUnreachable(f"LumoAuth sent no JSON object for {path}")
        return answer

    # ── Endpoints ─────────────────────────────────────────────────────

    def config(self) -> Mapping[str, Any]:
        return self._call("GET", "/runtime/config")

    def report_tools(self, tools: Sequence[Mapping[str, Any]], *, complete: bool) -> Mapping[str, Any]:
        from lumoauth_fastmcp import __version__

        body = {
            "tools": list(tools),
            "complete": complete,
            "client": {"name": "lumoauth-fastmcp", "version": __version__},
        }
        return self._call("POST", "/runtime/tools", body)

    def token_status(self, token: str, *, traceparent: Optional[str] = None) -> Mapping[str, Any]:
        """Ask whether *token* is still active."""
        return self._call(
            "POST", "/runtime/token-status", {"token": token}, headers=_trace(traceparent)
        )

    def events(self, events: Sequence[Mapping[str, Any]]) -> None:
        self._call("POST", "/runtime/events", {"events": list(events)}, ok=(200, 202))

    def authorize(
        self,
        subject_type: str,
        subject_id: str,
        tool: str,
        *,
        approval: Optional[str] = None,
        on_behalf_of: Optional[str] = None,
        actor: Optional[Mapping[str, str]] = None,
        traceparent: Optional[str] = None,
    ) -> Decision:
        """One decision. LumoAuth writes an audit entry for it and counts it against limits.

        Args:
            on_behalf_of: The user for whom the agent in the subject acts.
            actor: The agent that makes the call, when the subject is the user.
        """
        body: Dict[str, Any] = {"subject": {"type": subject_type, "id": subject_id}, "tool": tool}
        if approval is not None:
            body["approval"] = approval
        if on_behalf_of is not None:
            body["on_behalf_of"] = on_behalf_of
        if actor is not None:
            body["actor"] = dict(actor)
        path = "/tools/authorize"
        status, answer_headers, answer = self._exchange("POST", path, body, _trace(traceparent))
        decided = isinstance(answer, Mapping) and isinstance(answer.get("allowed"), bool)
        reason = answer.get("reason") if decided and isinstance(answer.get("reason"), str) else None
        if status == 200 and decided and answer["allowed"] is True:
            action_id = header_value(answer_headers, "Lumo-Action-Id")
            max_age = answer.get("max_age")
            return Decision(
                allowed=True,
                reason=reason,
                action_id=action_id if action_id and _ACTION_ID.match(action_id) else None,
                max_age=(
                    float(max_age)
                    if isinstance(max_age, (int, float)) and not isinstance(max_age, bool) and max_age >= 0
                    else None
                ),
            )
        # A deny is HTTP 403 with the decision in the body.
        if status in (200, 403) and decided and answer["allowed"] is False:
            if reason != "limit_exceeded":
                return Decision(allowed=False, reason=reason)
            limit = answer.get("limit")
            limit_id = limit.get("limit_id") if isinstance(limit, Mapping) else None
            if isinstance(limit_id, int) and not isinstance(limit_id, bool):
                limit_id = str(limit_id)
            retry_after = _whole_seconds(answer.get("retry_after"))
            if retry_after is None:
                retry_after = _whole_seconds(_retry_after(answer_headers))
            return Decision(
                allowed=False,
                reason=reason,
                message=plain_text(answer.get("message")),
                retry_after=retry_after,
                limit_id=plain_text(limit_id, 128),
            )
        if status == 200:
            raise RuntimeUnreachable(f"LumoAuth sent no decision for {path}")
        raise self._refusal(status, answer_headers, answer, path)

    def authorize_batch(
        self,
        subject_type: str,
        subject_id: str,
        tools: Sequence[str],
        *,
        traceparent: Optional[str] = None,
    ) -> Dict[str, Mapping[str, Any]]:
        """Decisions for a ``tools/list`` (at most 200 names). LumoAuth writes no audit entries and counts nothing."""
        body = {"subject": {"type": subject_type, "id": subject_id}, "tools": list(tools)}
        answer = self._call("POST", "/tools/authorize", body, headers=_trace(traceparent))
        decisions = answer.get("decisions")
        if not isinstance(decisions, Mapping):
            raise RuntimeUnreachable("LumoAuth sent no decisions for the tool list")
        return {
            str(name): decision for name, decision in decisions.items() if isinstance(decision, Mapping)
        }


def _trace(traceparent: Optional[str]) -> Optional[Dict[str, str]]:
    return {"traceparent": traceparent} if traceparent else None


# ── The runtime configuration ────────────────────────────────────────

_EFFECTS = ("block", "everyone", "grant", "ask")
#: The six kinds of a tool. ``execute`` is also the kind of a tool that
#: LumoAuth does not recognise.
_TIERS = ("read", "write", "execute", "external", "destructive", "admin")
_UNKNOWN_TIER = "execute"
#: Stands for "the tool has no ``tier`` member".
_NO_TIER: Any = object()


def _tier(value: Any) -> Optional[str]:
    """The kind that LumoAuth sent for a tool.

    A kind that this release does not know (a later LumoAuth may add one) is
    read as ``execute``, never as "no kind": only ``read`` and "no kind" keep
    the relaxed stop check for a tool. A value that is no string, ``null``
    included, is read the same way. The caller passes ``_NO_TIER`` when the
    tool has no ``tier`` member at all, and only that gives ``None``.
    """
    if value is _NO_TIER:
        return None
    return value if isinstance(value, str) and value in _TIERS else _UNKNOWN_TIER


@dataclass(frozen=True)
class ToolRule:
    """What LumoAuth holds about one tool of this server."""

    name: str
    approved_hash: Optional[str] = None
    #: ``read``, ``write``, ``execute``, ``external``, ``destructive`` or
    #: ``admin``. A kind that this release does not know is read as
    #: ``execute``. ``None`` when LumoAuth sent no kind.
    tier: Optional[str] = None
    #: ``block``, ``everyone``, ``grant`` or ``ask``. An effect that this
    #: release does not know is read as ``block``.
    effect: str = "grant"
    #: The ``authorization_details`` entry an agent needs for an ``ask`` tool.
    approval: Optional[Mapping[str, Any]] = None


def _bounded(value: Any, default: float, *, floor: float = 0.0) -> float:
    """A check interval from the registration: an upper bound, never above the default."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return max(floor, min(default, float(value)))


@dataclass(frozen=True)
class RuntimeConfig:
    """The answer of ``GET /runtime/config``."""

    server_id: str
    status: str
    resource: Optional[str]
    require_dpop: bool
    scopes_supported: Tuple[str, ...]
    token_lifetime: Optional[int]
    strict_ttl: float
    relaxed_ttl: float
    refresh_interval: float
    policy_enabled: bool
    pinning_mode: str
    has_baseline: bool
    tools: Mapping[str, ToolRule] = field(default_factory=dict)
    review_url: Optional[str] = None

    @property
    def active(self) -> bool:
        return self.status == "active"

    @classmethod
    def from_document(cls, document: Any) -> "RuntimeConfig":
        """Read the document. A document that leaves a security setting open is refused.

        Raises:
            ValueError: A member that decides a refusal is missing or has
                another type. The caller then keeps the last good document.
        """
        if not isinstance(document, Mapping):
            raise ValueError("the runtime configuration is not a JSON object")
        status = document.get("status")
        if not isinstance(status, str) or not status:
            raise ValueError("the runtime configuration has no 'status'")
        require_dpop = document.get("require_dpop")
        if not isinstance(require_dpop, bool):
            raise ValueError("the runtime configuration has no 'require_dpop'")
        policy = document.get("tool_policy")
        if not isinstance(policy, Mapping) or not isinstance(policy.get("enabled"), bool):
            raise ValueError("the runtime configuration has no 'tool_policy.enabled'")
        pinning = document.get("tool_pinning")
        if not isinstance(pinning, Mapping):
            raise ValueError("the runtime configuration has no 'tool_pinning'")
        # Any mode that is not 'record' withholds unapproved tools.
        mode = "record" if pinning.get("mode") == "record" else "enforce"

        tools: Dict[str, ToolRule] = {}
        listed = document.get("tools")
        for item in listed if isinstance(listed, list) else []:
            if not isinstance(item, Mapping) or not isinstance(item.get("name"), str):
                continue
            approved = item.get("approved_hash")
            tier = item.get("tier", _NO_TIER)
            effect = item.get("effect")
            approval = item.get("approval")
            tools[item["name"]] = ToolRule(
                name=item["name"],
                approved_hash=approved if isinstance(approved, str) and approved else None,
                tier=_tier(tier),
                effect=effect if effect in _EFFECTS else ("grant" if effect is None else "block"),
                approval=dict(approval) if isinstance(approval, Mapping) else None,
            )

        checks = document.get("checks")
        checks = checks if isinstance(checks, Mapping) else {}
        scopes = document.get("scopes_supported")
        resource = document.get("resource")
        lifetime = document.get("token_lifetime")
        review = document.get("review_url")
        server_id = document.get("server_id")
        return cls(
            server_id=server_id if isinstance(server_id, str) else "",
            status=status,
            resource=resource if isinstance(resource, str) and resource else None,
            require_dpop=require_dpop,
            scopes_supported=tuple(s for s in scopes if isinstance(s, str) and s)
            if isinstance(scopes, list)
            else (),
            token_lifetime=lifetime
            if isinstance(lifetime, int) and not isinstance(lifetime, bool)
            else None,
            strict_ttl=_bounded(checks.get("strict_ttl"), DEFAULT_STRICT_TTL),
            relaxed_ttl=_bounded(checks.get("relaxed_ttl"), DEFAULT_RELAXED_TTL),
            refresh_interval=_bounded(
                checks.get("refresh_interval"), DEFAULT_REFRESH_INTERVAL, floor=MIN_REFRESH_INTERVAL
            ),
            policy_enabled=policy["enabled"],
            pinning_mode=mode,
            has_baseline=pinning.get("baseline_at") is not None,
            tools=tools,
            review_url=review if isinstance(review, str) and review else None,
        )


def backoff(streak: int, *, first: float = 5.0, cap: float = 60.0) -> float:
    """Seconds to wait after the *streak*-th failure in a row: 5, 10, 20, 40, 60."""
    return min(cap, first * (2 ** max(0, min(streak, 10) - 1)))


def describe_tools(names: List[str], limit: int = 5) -> str:
    shown = ", ".join(visible_name(name) for name in names[:limit])
    return shown if len(names) <= limit else f"{shown} and {len(names) - limit} more"
