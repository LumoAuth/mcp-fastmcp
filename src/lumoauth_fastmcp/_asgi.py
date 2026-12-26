"""HTTP layer: DPoP-scheme requests and precise ``WWW-Authenticate`` challenges.

FastMCP's bearer middleware only understands ``Authorization: Bearer``, and
a token verifier only receives the token string. LumoAuth tokens can be
DPoP-bound (RFC 9449), whose check needs the request method, URL and
``DPoP`` proof. This middleware runs first:

1. It records the request facts for the DPoP check in a context variable
   that :meth:`LumoAuthProvider.verify_token` reads.
2. It presents a ``DPoP`` scheme credential to FastMCP as ``Bearer`` so the
   standard machinery runs; the verifier still insists on the DPoP scheme
   for a bound token, because it sees the original scheme.
3. On a 401/403 it rewrites the challenge: the ``DPoP`` scheme with
   ``algs`` when the server requires DPoP, and the real reason a token was
   refused instead of a generic message.
4. When the signing keys cannot be read, it answers 503 in place of the 401:
   no token is accepted, and the cause is in the log, not in the answer.
5. It lets the provider read the JSON-RPC body of a POST before the request
   goes on, so that the stop check knows whether a tool is about to run. The
   body is read only after the token passed local verification, at most
   1 MiB of it is held, and the request then gets the same bytes again. A GET
   (an SSE stream) is never read.
6. It re-reads the registration when that is due, refuses requests while the
   MCP server is switched off in LumoAuth, and counts refused requests for
   LumoAuth's audit log.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from collections import deque
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Deque, Dict, List, Optional, Tuple

from lumoauth.errors import LumoAuthConfigError, LumoAuthTokenError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

if TYPE_CHECKING:  # pragma: no cover
    from lumoauth_fastmcp.provider import LumoAuthProvider

__all__ = [
    "RequestAuth",
    "RpcPeek",
    "current_request_auth",
    "current_request_state",
    "current_traceparent",
    "outbound_traceparent",
    "child_traceparent",
    "current_trace_id",
    "LumoAuthHttpMiddleware",
    "parse_authorization",
    "parse_traceparent",
]

logger = logging.getLogger("lumoauth.fastmcp")

#: The key under which the request's :class:`RequestAuth` is kept in the ASGI scope.
SCOPE_KEY = "lumoauth.request_auth"
#: At most this much of a request body is held to read its JSON-RPC method.
PEEK_LIMIT = 1024 * 1024

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_ZERO_TRACE_ID = "0" * 32
_ZERO_SPAN_ID = "0" * 16


def parse_traceparent(value: Optional[str]) -> Optional[Tuple[str, str]]:
    """Validate a W3C ``traceparent`` header and return ``(traceparent, trace_id)``."""
    if not value or not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    match = _TRACEPARENT_RE.match(normalized)
    if not match:
        return None
    trace_id, span_id, _flags = match.group(1), match.group(2), match.group(3)
    if trace_id == _ZERO_TRACE_ID or span_id == _ZERO_SPAN_ID:
        return None
    return normalized, trace_id


def child_traceparent(incoming: Optional[str]) -> str:
    """The ``traceparent`` for this server's calls to LumoAuth for one request.

    A valid incoming value gives the same trace id with a new span id (a
    child span) and the same flags. Without one, a new trace starts here:
    a random trace id, a random span id and the flags ``01``.
    """
    parsed = parse_traceparent(incoming)
    if parsed is not None:
        return f"00-{parsed[1]}-{_span_id()}-{parsed[0][-2:]}"
    trace_id = secrets.token_hex(16)
    while trace_id == _ZERO_TRACE_ID:  # pragma: no cover - one chance in 2**128
        trace_id = secrets.token_hex(16)
    return f"00-{trace_id}-{_span_id()}-01"


def _span_id() -> str:
    span_id = secrets.token_hex(8)
    while span_id == _ZERO_SPAN_ID:  # pragma: no cover - one chance in 2**64
        span_id = secrets.token_hex(8)
    return span_id


@dataclass(frozen=True)
class RpcPeek:
    """What the body of a request says about tool calls.

    ``known`` is ``False`` when the body could not be read or understood; the
    request is then treated as one that may run any tool.
    """

    known: bool
    #: The tool of each ``tools/call`` in the body (``None``: the name is unreadable).
    tool_calls: Tuple[Optional[str], ...] = ()
    #: The body is exactly one ``tools/call`` request with a readable name.
    single_tool_call: bool = False


#: A request without a JSON-RPC body (GET, DELETE): it runs no tool.
NO_RPC = RpcPeek(known=True)
UNKNOWN_RPC = RpcPeek(known=False)


def _reject_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            # Two parsers may pick different members: do not guess.
            raise ValueError("duplicate member name")
        result[key] = value
    return result


def parse_rpc(body: bytes) -> RpcPeek:
    """Read the JSON-RPC method (and tool name) of a request body, without trusting it."""
    try:
        document = json.loads(body.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (ValueError, RecursionError):
        return UNKNOWN_RPC
    messages = document if isinstance(document, list) else [document]
    calls: List[Optional[str]] = []
    for message in messages:
        if not isinstance(message, dict):
            return UNKNOWN_RPC
        if "method" not in message:
            continue  # an answer to a request of the server: it runs no tool
        method = message["method"]
        if not isinstance(method, str):
            return UNKNOWN_RPC
        if method == "tasks/update":
            # The next step of a background task: its tool runs again.
            calls.append(None)
            continue
        if method != "tools/call":
            continue
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        calls.append(name if isinstance(name, str) and name else None)
    single = isinstance(document, dict) and len(calls) == 1 and calls[0] is not None
    return RpcPeek(known=True, tool_calls=tuple(calls), single_tool_call=single)


class _Body:
    """Reads the start of a request body once and hands the same messages on."""

    def __init__(self, receive: Receive, method: str, headers: List[Tuple[bytes, bytes]]) -> None:
        self._receive = receive
        self._method = method.upper()
        self._headers = headers
        self._buffer: Deque[Message] = deque()
        self._peek: Optional[RpcPeek] = None

    async def receive(self) -> Message:
        """The ``receive`` of the request that goes on: buffered messages first."""
        if self._buffer:
            return self._buffer.popleft()
        return await self._receive()

    async def peek(self) -> RpcPeek:
        if self._peek is None:
            self._peek = await self._read()
        return self._peek

    async def _read(self) -> RpcPeek:
        if self._method in ("GET", "HEAD", "OPTIONS", "DELETE"):
            return NO_RPC
        declared = _header(self._headers, b"content-length")
        if declared is not None:
            try:
                if int(declared) > PEEK_LIMIT:
                    return UNKNOWN_RPC
            except ValueError:
                return UNKNOWN_RPC
        chunks: List[bytes] = []
        size = 0
        while True:
            message = await self._receive()
            self._buffer.append(message)
            if message["type"] != "http.request":
                return UNKNOWN_RPC  # the client went away
            chunk = message.get("body") or b""
            size += len(chunk)
            if size > PEEK_LIMIT:
                return UNKNOWN_RPC  # the rest goes on unread
            chunks.append(chunk)
            if not message.get("more_body"):
                break
        return parse_rpc(b"".join(chunks))


@dataclass
class RequestAuth:
    """What the verifier needs to know about the request it verifies."""

    method: str
    url: str
    proof: Optional[str] = field(repr=False)
    scheme: Optional[str]
    failure: Optional[LumoAuthTokenError] = None
    traceparent: Optional[str] = None
    trace_id: Optional[str] = None
    #: The ``traceparent`` that goes on this server's calls to LumoAuth for
    #: this request: a child span of the client's trace, or a new trace.
    outbound_traceparent: Optional[str] = None
    #: The provider that serves the request.
    provider: Optional[Any] = field(default=None, repr=False, compare=False)
    jit_token: Optional[str] = field(default=None, repr=False)
    jit_failure: Optional[Any] = None
    #: ``(status, error, description)`` that replaces the 401 of a request the
    #: provider refuses for another reason than the token.
    refusal: Optional[Tuple[int, str, str]] = None
    #: Whether a credential came with the request.
    has_credentials: bool = False
    body: Optional[_Body] = field(default=None, repr=False, compare=False)

    async def read_rpc(self) -> RpcPeek:
        """What the request body says about tool calls (read once, then replayed)."""
        if self.body is None:
            return UNKNOWN_RPC
        return await self.body.peek()

    def may_call_a_tool(self) -> bool:
        """Whether the request may hold a ``tools/call``, as far as it was read.

        ``True`` unless the body was read and holds no tool call: a request
        that was not read, or that cannot be read, may hold one.
        """
        peek = self.body._peek if self.body is not None else None
        return peek is None or not peek.known or bool(peek.tool_calls)


current_request_auth: ContextVar[Optional[RequestAuth]] = ContextVar(
    "lumoauth_fastmcp_request_auth", default=None
)


def current_request_state() -> Optional[RequestAuth]:
    """The :class:`RequestAuth` of the HTTP request that is being served.

    In a stateful session a tool runs in the task of the session, where the
    context variable still holds the request that opened the session. FastMCP
    knows the current request, and its ASGI scope holds the right state.
    """
    try:
        from fastmcp.server.dependencies import get_http_request

        state = get_http_request().scope.get(SCOPE_KEY)
        if isinstance(state, RequestAuth):
            return state
    except Exception:
        pass
    return current_request_auth.get()


def current_traceparent() -> Optional[str]:
    """The validated W3C ``traceparent`` header of the active HTTP request, if any."""
    state = current_request_state()
    return state.traceparent if state is not None else None


def outbound_traceparent() -> Optional[str]:
    """The ``traceparent`` for a call to LumoAuth that the active request causes.

    Every such call of one request carries the same value. ``None`` outside
    an HTTP request.
    """
    state = current_request_state()
    return state.outbound_traceparent if state is not None else None


def current_trace_id() -> Optional[str]:
    """The 32-hex W3C trace ID of the active HTTP request, if any."""
    state = current_request_state()
    return state.trace_id if state is not None else None


def parse_authorization(value: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Split an ``Authorization`` value into ``("Bearer" | "DPoP", token)``."""
    if not value:
        return None, None
    parts = value.strip().split(None, 1)
    if len(parts) != 2 or not parts[1].strip():
        return None, None
    scheme = parts[0].lower()
    if scheme == "bearer":
        return "Bearer", parts[1].strip()
    if scheme == "dpop":
        return "DPoP", parts[1].strip()
    return None, None


def _header(headers: List[Tuple[bytes, bytes]], name: bytes) -> Optional[str]:
    for key, value in headers:
        if key.lower() == name:
            return value.decode("latin-1")
    return None


_PARAM = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)="((?:[^"\\]|\\.)*)"')
_PARAM_ORDER = ("error", "error_description", "scope", "resource_metadata", "algs")


def _quoted(value: str) -> str:
    # RFC 6750 §3: no '"' or '\' inside a quoted value, single line.
    cleaned = value.replace("\\", "").replace('"', "'")
    return " ".join(cleaned.split())


def rewrite_challenge(
    original: str,
    *,
    failure: Optional[LumoAuthTokenError],
    require_dpop: bool,
    dpop_algs: Tuple[str, ...],
    status: int,
    scopes: Optional[List[str]] = None,
) -> str:
    """Rebuild a ``WWW-Authenticate`` value with LumoAuth's view of the failure.

    *scopes*, when given, are the scopes that the challenge asks for now: the
    registration is read again while the server runs, so they can differ from
    the ones FastMCP took when it built the app.
    """
    params: Dict[str, str] = {key: value for key, value in _PARAM.findall(original)}
    if scopes is not None:
        if scopes:
            params["scope"] = " ".join(scopes)
        else:
            params.pop("scope", None)
    if failure is not None and status == 401:
        params["error"] = failure.error
        params["error_description"] = failure.message
    dpop_failure = failure is not None and failure.scheme.lower() == "dpop"
    scheme = "DPoP" if (require_dpop or dpop_failure) else "Bearer"
    if scheme == "DPoP":
        params["algs"] = " ".join(dpop_algs)
    else:
        params.pop("algs", None)
    ordered = [key for key in _PARAM_ORDER if key in params] + [
        key for key in params if key not in _PARAM_ORDER
    ]
    if not ordered:
        return scheme
    return scheme + " " + ", ".join(f'{key}="{_quoted(params[key])}"' for key in ordered)


def _json_body(error: str, description: str) -> bytes:
    return json.dumps({"error": error, "error_description": description}).encode("utf-8")


_UNAVAILABLE = (503, "temporarily_unavailable", "The access token cannot be checked right now.")


_NOT_PROTECTED = (
    503,
    "server_not_configured",
    "This MCP server is not fully configured. The cause is in the server's log.",
)


async def _answer(send: Send, status: int, error: str, description: str) -> None:
    body = _json_body(error, description)
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class LumoAuthHttpMiddleware:
    """Pure ASGI middleware installed in front of FastMCP's authentication."""

    def __init__(self, app: ASGIApp, provider: "LumoAuthProvider") -> None:
        self.app = app
        self.provider = provider

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            try:
                self.provider._attach(scope.get("app"))
            except LumoAuthConfigError as exc:
                # The server's own start-up has not run. Without this message a
                # web server could take the error for "no lifespan" and serve.
                await receive()
                await send({"type": "lifespan.startup.failed", "message": str(exc)})
                raise
            await self.app(scope, receive, self._lifespan_send(send, scope))
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        provider = self.provider
        try:
            provider._attach(scope.get("app"))
        except LumoAuthConfigError as exc:
            # A server whose start-up did not run. Nothing is served unprotected.
            provider._log_not_attached(exc)
            await _answer(send, *_NOT_PROTECTED)
            return
        headers: List[Tuple[bytes, bytes]] = list(scope.get("headers") or [])
        scheme, token = parse_authorization(_header(headers, b"authorization"))

        # The registration is read again on a timer, with the request that finds it due.
        await provider._before_request()
        refusal = provider._request_refusal(scope, has_credentials=token is not None)
        if refusal is not None:
            await _answer(send, *refusal)
            return

        tp_parsed = parse_traceparent(_header(headers, b"traceparent"))
        jit_raw = _header(headers, b"x-lumoauth-jit-token")
        method = str(scope.get("method") or "GET")
        body = _Body(receive, method, headers)
        state = RequestAuth(
            method=method,
            url=provider.request_url(scope),
            proof=_header(headers, b"dpop"),
            scheme=scheme,
            traceparent=tp_parsed[0] if tp_parsed else None,
            trace_id=tp_parsed[1] if tp_parsed else None,
            outbound_traceparent=child_traceparent(tp_parsed[0] if tp_parsed else None),
            provider=provider,
            jit_token=jit_raw.strip() if jit_raw and jit_raw.strip() else None,
            has_credentials=token is not None,
            body=body,
        )
        scope = {**scope, SCOPE_KEY: state}
        # FastMCP passes the headers of a request on to a proxied server. The
        # approval is for this server, which holds it in the state from here on.
        rewritten = [(k, v) for (k, v) in headers if k.lower() != b"x-lumoauth-jit-token"]
        if scheme == "DPoP" and token:
            rewritten = [(k, v) for (k, v) in rewritten if k.lower() != b"authorization"]
            rewritten.append((b"authorization", b"Bearer " + token.encode("latin-1")))
        scope["headers"] = rewritten

        reset = current_request_auth.set(state)
        try:
            await self.app(scope, body.receive, self._send(send, state))
        finally:
            current_request_auth.reset(reset)

    def _lifespan_send(self, send: Send, scope: Scope) -> Send:
        provider = self.provider

        async def wrapped(message: Message) -> None:
            kind = message.get("type")
            try:
                if kind == "lifespan.startup.complete":
                    # The server's own lifespan has run: its tools are known now.
                    await provider._on_startup(scope.get("app"))
                elif kind == "lifespan.shutdown.complete":
                    provider._on_shutdown()
            except Exception as exc:  # start-up work must never stop the server
                logger.warning("LumoAuth start-up work failed: %s", exc)
            await send(message)

        return wrapped

    def _send(self, send: Send, state: RequestAuth) -> Send:
        provider = self.provider
        replaced = False

        async def wrapped(message: Message) -> None:
            nonlocal replaced
            if replaced:
                return  # the rest of the 401 that another answer stands in for
            starts = message["type"] == "http.response.start"
            status = int(message.get("status") or 0) if starts else 0
            if starts and status == 401:
                stand_in = state.refusal
                if (
                    stand_in is None
                    and state.failure is not None
                    and state.failure.code == "TOKEN_KEYS_UNAVAILABLE"
                ):
                    # Not a verdict about the token: a 401 would tell the client to drop a good one.
                    stand_in = _UNAVAILABLE
                if stand_in is not None:
                    replaced = True
                    dropped = (b"www-authenticate", b"content-type", b"content-length", b"cache-control")
                    kept = [(k, v) for (k, v) in message.get("headers") or [] if k.lower() not in dropped]
                    answer = _json_body(stand_in[1], stand_in[2])
                    own = [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(answer)).encode("ascii")),
                        (b"cache-control", b"no-store"),
                    ]
                    await send(
                        {"type": "http.response.start", "status": stand_in[0], "headers": kept + own}
                    )
                    await send({"type": "http.response.body", "body": answer})
                    return
            if starts and status in (401, 403):
                headers: List[Tuple[bytes, bytes]] = list(message.get("headers") or [])
                for index, (key, value) in enumerate(headers):
                    if key.lower() == b"www-authenticate":
                        original = value.decode("latin-1")
                        provider._count_refusal(status, original, state)
                        challenge = rewrite_challenge(
                            original,
                            failure=state.failure,
                            require_dpop=provider.require_dpop,
                            dpop_algs=provider.dpop_algs,
                            status=status,
                            scopes=provider.get_challenge_scopes() if status == 401 else None,
                        )
                        if state.jit_failure is not None and status == 403:
                            challenge = rewrite_challenge(
                                f'Bearer error="insufficient_authorization_details", '
                                f'error_description="{_quoted(str(state.jit_failure))}"',
                                failure=None,
                                require_dpop=provider.require_dpop,
                                dpop_algs=provider.dpop_algs,
                                status=403,
                            )
                        headers[index] = (b"www-authenticate", challenge.encode("latin-1"))
                        break
                if state.jit_failure is not None and status == 403:
                    hint_b64 = getattr(state.jit_failure, "header_value", None)
                    if isinstance(hint_b64, str) and hint_b64:
                        headers.append(
                            (b"insufficient-authorization-details", hint_b64.encode("latin-1"))
                        )
                message = {**message, "headers": headers}
            await send(message)

        return wrapped
