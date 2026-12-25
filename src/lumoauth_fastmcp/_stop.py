"""The stop check: is the caller's access token still active at LumoAuth?

A token that passes local verification can have been stopped since it was
issued: the agent was suspended, the user was blocked, the application was
disabled, the token was revoked or the MCP server was suspended. With a
server key the package asks LumoAuth (``POST /runtime/token-status``).

Two levels:

- **strict**, before a tool call that may change state: a positive answer is
  used again for at most 5 seconds;
- **relaxed**, for every other authenticated request: a positive answer is
  used again for at most 60 seconds.

A negative answer is final for that token. When LumoAuth cannot be reached, a
strict check passes only if the same token had a positive answer at most
``outage_grace`` seconds ago, and a relaxed check passes on the local
verification of the token.

The cache is keyed by the SHA-256 of the token; the token itself is not kept.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, List, Mapping, Optional, Tuple

from lumoauth_fastmcp._runtime import Clock, RuntimeRefused, RuntimeUnreachable

__all__ = ["StopChecks", "StopResult", "ACTIVE", "INACTIVE", "UNREACHABLE", "NOT_CONFIGURED"]

logger = logging.getLogger("lumoauth.fastmcp")

ACTIVE = "active"
INACTIVE = "inactive"
#: LumoAuth cannot be reached and the grace period does not cover the request.
UNREACHABLE = "unreachable"
#: LumoAuth refused the server key or does not know the server.
NOT_CONFIGURED = "not_configured"

#: After a failed call, LumoAuth is not asked again for this long. Requests in
#: that time get the answer of the failed call without waiting for a timeout.
OUTAGE_MEMO = 1.0
REFUSAL_MEMO = 5.0
_STRIPES = 64

INACTIVE_MESSAGE = "The access token is no longer active"
UNREACHABLE_MESSAGE = "LumoAuth cannot be reached, so this tool is refused. Try again shortly."
NOT_CONFIGURED_MESSAGE = "This MCP server is not fully configured"


@dataclass(frozen=True)
class StopResult:
    verdict: str
    #: LumoAuth's reason for an inactive token (``invalid``, ``subject_inactive``, …).
    reason: Optional[str] = None
    #: ``False`` when the request passes without a current answer of LumoAuth.
    confirmed: bool = True

    @property
    def allowed(self) -> bool:
        return self.verdict == ACTIVE


class _Entry:
    __slots__ = ("positive_at", "inactive_reason", "inactive_until")

    def __init__(self) -> None:
        self.positive_at: Optional[float] = None
        self.inactive_reason: Optional[str] = None
        self.inactive_until = 0.0


class StopChecks:
    """Asks LumoAuth about tokens and remembers the answers.

    Args:
        ask: ``ask(token) -> {"active": bool, …}``; raises
            :class:`RuntimeUnreachable` or :class:`RuntimeRefused`.
        clock: Supplies monotonic time (answer ages) and wall time (token expiry).
        ttls: ``ttls() -> (strict_ttl, relaxed_ttl)`` in seconds, read per check
            so that a changed registration applies at once.
        outage_grace: Seconds a strict check may rely on the last positive
            answer while LumoAuth cannot be reached. ``0`` refuses at once.
        max_entries: Bound of the cache (least recently used entries go first).
    """

    def __init__(
        self,
        ask: Callable[[str], Mapping[str, Any]],
        *,
        clock: Clock,
        ttls: Callable[[], Tuple[float, float]],
        outage_grace: float = 30.0,
        max_entries: int = 10_000,
    ) -> None:
        self._ask = ask
        self.clock = clock
        self._ttls = ttls
        self.outage_grace = max(0.0, float(outage_grace))
        self._max_entries = max_entries
        self._entries: "OrderedDict[bytes, _Entry]" = OrderedDict()
        self._lock = threading.Lock()
        self._stripes: List[threading.Lock] = [threading.Lock() for _ in range(_STRIPES)]
        self._unreachable_until = 0.0
        self._refused_until = 0.0
        self._outage_logged = False
        self._refusal_logged = False

    # ── Cache ─────────────────────────────────────────────────────────

    def _entry(self, key: bytes, *, create: bool) -> Optional[_Entry]:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                if not create:
                    return None
                entry = self._entries[key] = _Entry()
                while len(self._entries) > self._max_entries:
                    self._evict()
            self._entries.move_to_end(key)
            return entry

    def _evict(self) -> None:
        # A negative answer is final until the token expires: prefer to drop a
        # positive entry, which only costs one more question.
        now = self.clock.time()
        for key, entry in self._entries.items():
            if entry.inactive_reason is None or entry.inactive_until <= now:
                del self._entries[key]
                return
        self._entries.popitem(last=False)

    def _cached(self, key: bytes, ttl: float) -> Optional[StopResult]:
        entry = self._entry(key, create=False)
        if entry is None:
            return None
        if entry.inactive_reason is not None:
            return StopResult(INACTIVE, entry.inactive_reason)
        if entry.positive_at is not None and self.clock.monotonic() - entry.positive_at <= ttl:
            return StopResult(ACTIVE)
        return None

    def __len__(self) -> int:
        return len(self._entries)

    # ── The check ─────────────────────────────────────────────────────

    def check(
        self,
        token: str,
        *,
        strict: bool,
        token_exp: Optional[float] = None,
        traceparent: Optional[str] = None,
    ) -> StopResult:
        """Whether *token* may be used now. Blocks for one call to LumoAuth at most.

        *traceparent* goes on the question to LumoAuth, when one is asked.
        """
        strict_ttl, relaxed_ttl = self._ttls()
        ttl = strict_ttl if strict else relaxed_ttl
        key = hashlib.sha256(token.encode("utf-8", "surrogatepass")).digest()

        cached = self._cached(key, ttl)
        if cached is not None:
            return cached
        # One question per token at a time; the others wait and read the answer.
        with self._stripes[key[0] % _STRIPES]:
            cached = self._cached(key, ttl)
            if cached is not None:
                return cached
            return self._ask_lumoauth(
                token, key, strict=strict, token_exp=token_exp, traceparent=traceparent
            )

    def _ask_lumoauth(
        self,
        token: str,
        key: bytes,
        *,
        strict: bool,
        token_exp: Optional[float],
        traceparent: Optional[str] = None,
    ) -> StopResult:
        now = self.clock.monotonic()
        if now < self._refused_until:
            return StopResult(NOT_CONFIGURED)
        if now < self._unreachable_until:
            return self._outage(key, strict)
        asked_at = now
        try:
            answer = self._ask(token, traceparent=traceparent) if traceparent else self._ask(token)
        except RuntimeUnreachable as exc:
            self._unreachable_until = self.clock.monotonic() + OUTAGE_MEMO
            if not self._outage_logged:
                self._outage_logged = True
                logger.warning(
                    "LumoAuth cannot be reached for the stop check (%s). Requests that change "
                    "nothing continue on the local verification of the token. A tool call "
                    "that may change state is refused once the token's last positive answer "
                    "is older than %g s.",
                    exc,
                    self.outage_grace,
                )
            return self._outage(key, strict)
        except RuntimeRefused as exc:
            self._refused_until = self.clock.monotonic() + REFUSAL_MEMO
            if not self._refusal_logged:
                self._refusal_logged = True
                logger.error(
                    "LumoAuth refused the stop check (%s), so requests are refused. Check "
                    "LUMOAUTH_MCP_SERVER_KEY and LUMOAUTH_MCP_SERVER_ID: copy the key again "
                    "from the MCP server's page in the portal (Server key).",
                    exc,
                )
            return StopResult(NOT_CONFIGURED)

        if self._outage_logged:
            logger.info("LumoAuth can be reached again for the stop check.")
        self._outage_logged = False
        self._refusal_logged = False
        entry = self._entry(key, create=True)
        assert entry is not None
        if answer.get("active") is True:
            # The answer describes the moment of the question, not of its arrival.
            entry.positive_at = asked_at
            return StopResult(ACTIVE)
        reason = answer.get("reason")
        entry.inactive_reason = reason if isinstance(reason, str) and reason else "invalid"
        entry.positive_at = None
        # Final for the token: kept until the token itself has expired.
        entry.inactive_until = (
            float(token_exp) if token_exp else self.clock.time() + 86400.0
        )
        return StopResult(INACTIVE, entry.inactive_reason)

    def _outage(self, key: bytes, strict: bool) -> StopResult:
        if not strict:
            return StopResult(ACTIVE, confirmed=False)
        entry = self._entry(key, create=False)
        if (
            self.outage_grace > 0
            and entry is not None
            and entry.positive_at is not None
            and self.clock.monotonic() - entry.positive_at <= self.outage_grace
        ):
            return StopResult(ACTIVE, confirmed=False)
        return StopResult(UNREACHABLE)
