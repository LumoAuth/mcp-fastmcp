"""What this server reports to LumoAuth's audit log: refusals and tool outcomes.

LumoAuth cannot see a request that this server refuses on its own (no token,
an expired token, a tool that is not approved), and it cannot see what became
of a tool call that it allowed. The package reports both with
``POST /runtime/events``.

**Refusals** are counts. The first refusal of a (reason, tool) pair is sent
at once, so that a first test shows up within a second or two. After that,
counts go out at most once every 60 seconds. A refusal because LumoAuth
cannot be reached always waits for the next interval. A count holds a reason,
a tool name and a number.

**Outcomes** are one event for each tool call that LumoAuth allowed with an
action id: whether the tool ran, whether it succeeded, how long it ran, a
short error class, and the trace context. They go out when 100 wait, every
5 seconds while one waits, and at shutdown. At most 1000 wait; beyond that
the oldest are dropped.

Sending never delays or fails a request: it runs on a daemon thread. A batch
that LumoAuth does not take is tried once more and then dropped. No event
holds a token, an address, an argument, a result or an error message.
"""

from __future__ import annotations

import logging
import re
import threading
from collections import OrderedDict, deque
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from lumoauth_fastmcp._runtime import Clock

__all__ = ["Events", "RefusalEvents", "REASONS", "OUTCOMES"]

logger = logging.getLogger("lumoauth.fastmcp")

REASONS = frozenset(
    {
        "missing_token",
        "invalid_token",
        "token_inactive",
        "insufficient_scope",
        "tool_not_approved",
        "tool_not_granted",
        "tool_blocked",
        "approval_required",
        "lumoauth_unreachable",
        "limit_exceeded",
        "approval_not_redeemed",
    }
)
OUTCOMES = frozenset({"succeeded", "failed", "not_run"})

FLUSH_INTERVAL = 60.0
OUTCOME_FLUSH_INTERVAL = 5.0
#: LumoAuth takes at most this many events in one call …
MAX_EVENTS_PER_CALL = 100
#: … of which at most this many are refusal counts.
MAX_REFUSALS_PER_CALL = 20
MAX_QUEUED_OUTCOMES = 1000
#: Calls for a first refusal, per minute. The rest of LumoAuth's allowance is
#: left for the counts and the outcomes.
MAX_FIRST_CALLS_PER_MINUTE = 6
_MAX_PAIRS = 2_000
_MAX_TOOL_LENGTH = 128
_MAX_RETRY_EVENTS = 1000

_ACTION_ID = re.compile(r"^act_[0-9a-f]{24}$")
_ERROR_CODE = re.compile(r"^[a-z0-9_]{1,64}$")
_TRACEPARENT = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")

Key = Tuple[str, Optional[str]]
Event = Dict[str, Any]


def _spawn(work: Callable[[], None]) -> None:
    threading.Thread(target=work, name="lumoauth-fastmcp-events", daemon=True).start()


def _defer(delay: float, work: Callable[[], None]) -> None:
    timer = threading.Timer(delay, work)
    timer.daemon = True
    timer.name = "lumoauth-fastmcp-events-timer"
    timer.start()


def _tool_name(tool: Optional[str]) -> Optional[str]:
    if not isinstance(tool, str) or not tool or len(tool) > _MAX_TOOL_LENGTH or not tool.isprintable():
        return None
    return tool


class Events:
    """Counts refusals, queues outcomes, and sends both without blocking.

    Args:
        send: ``send(events)`` posts one batch; any exception means that
            LumoAuth did not take it.
        clock: Monotonic time for the pacing.
        spawn: Runs a function off the request path (a daemon thread).
        defer: Runs a function after a delay (a daemon timer), for events
            that wait while no further request arrives.
    """

    def __init__(
        self,
        send: Callable[[Sequence[Mapping[str, Any]]], None],
        *,
        clock: Clock,
        spawn: Callable[[Callable[[], None]], None] = _spawn,
        defer: Optional[Callable[[float, Callable[[], None]], None]] = _defer,
    ) -> None:
        self._send = send
        self.clock = clock
        self._spawn = spawn
        self._defer = defer
        self._lock = threading.Lock()
        # Refusal counts.
        self._seen: "OrderedDict[Key, None]" = OrderedDict()
        self._pending: Dict[Key, int] = {}
        self._last_flush: Optional[float] = None
        self._first_calls: List[float] = []
        self._timer_set = False
        # Outcomes.
        self._outcomes: Deque[Event] = deque()
        self._outcomes_since: Optional[float] = None
        self._outcome_timer_set = False
        self._dropped = 0
        # Batches that LumoAuth did not take: one more try each.
        self._retry: List[List[Event]] = []
        self._retry_since: Optional[float] = None
        self._failure_logged = False

    # ── Refusals ──────────────────────────────────────────────────────

    def record(self, reason: str, tool: Optional[str] = None) -> None:
        """Count one refusal. Never raises and never waits."""
        try:
            self._record(reason, tool)
        except Exception:  # pragma: no cover - reporting must never break a request
            logger.debug("could not record a refusal event", exc_info=True)

    def _record(self, reason: str, tool: Optional[str]) -> None:
        if reason not in REASONS:
            return
        key: Key = (reason, _tool_name(tool) if tool is not None else None)
        now = self.clock.monotonic()
        batch: Optional[List[Event]] = None
        schedule: Optional[float] = None
        with self._lock:
            first = key not in self._seen
            if first:
                self._seen[key] = None
                while len(self._seen) > _MAX_PAIRS:
                    self._seen.popitem(last=False)
            self._pending[key] = self._pending.get(key, 0) + 1
            if len(self._pending) > _MAX_PAIRS:
                # Too many distinct pairs to hold: drop the oldest counts.
                self._pending.pop(next(iter(self._pending)))
            # A refusal because LumoAuth cannot be reached is not sent at once:
            # the call would fail for the same reason. It waits for the next
            # interval, when LumoAuth may answer again.
            hold = reason == "lumoauth_unreachable"
            if hold and self._last_flush is None:
                self._last_flush = now
            due = not hold and (
                self._last_flush is None or now - self._last_flush >= FLUSH_INTERVAL
            )
            if due:
                batch = self._take_counts(now)
            elif first and not hold and self._may_send_first(now):
                batch = [self._count(key, self._pending.pop(key))]
            elif not self._timer_set and self._defer is not None:
                self._timer_set = True
                last = self._last_flush if self._last_flush is not None else now
                schedule = max(0.0, FLUSH_INTERVAL - (now - last))
            if batch:
                # A call that goes out anyway takes waiting outcomes along.
                batch += self._take_outcomes(MAX_EVENTS_PER_CALL - len(batch))
        if batch:
            self._dispatch(batch)
        if schedule is not None and self._defer is not None:
            self._defer(schedule, self._count_timer_fired)

    def _may_send_first(self, now: float) -> bool:
        self._first_calls = [at for at in self._first_calls if now - at < 60.0]
        if len(self._first_calls) >= MAX_FIRST_CALLS_PER_MINUTE:
            return False
        self._first_calls.append(now)
        return True

    @staticmethod
    def _count(key: Key, count: int) -> Event:
        event: Event = {"type": "request_refused", "reason": key[0], "count": count}
        if key[1] is not None:
            event["tool"] = key[1]
        return event

    def _take_counts(self, now: float) -> List[Event]:
        """Up to 20 pending counts; the rest waits for the next interval."""
        self._last_flush = now
        keys = list(self._pending)[:MAX_REFUSALS_PER_CALL]
        return [self._count(key, self._pending.pop(key)) for key in keys]

    def _count_timer_fired(self) -> None:
        with self._lock:
            self._timer_set = False
            batch = self._take_counts(self.clock.monotonic()) if self._pending else []
            if batch:
                batch += self._take_outcomes(MAX_EVENTS_PER_CALL - len(batch))
        if batch:
            self._dispatch(batch)

    # ── Outcomes ──────────────────────────────────────────────────────

    def outcome(
        self,
        action_id: Optional[str],
        tool: str,
        outcome: str,
        *,
        duration_ms: Optional[float] = None,
        error_code: Optional[str] = None,
        traceparent: Optional[str] = None,
    ) -> None:
        """Queue the outcome of one tool call that LumoAuth allowed. Never raises and never waits.

        Nothing is queued without an action id: then there is no record at
        LumoAuth that the outcome could belong to.
        """
        try:
            self._outcome(action_id, tool, outcome, duration_ms, error_code, traceparent)
        except Exception:  # pragma: no cover - reporting must never break a request
            logger.debug("could not queue a tool outcome", exc_info=True)

    def _outcome(
        self,
        action_id: Optional[str],
        tool: str,
        outcome: str,
        duration_ms: Optional[float],
        error_code: Optional[str],
        traceparent: Optional[str],
    ) -> None:
        name = _tool_name(tool)
        if (
            not isinstance(action_id, str)
            or not _ACTION_ID.match(action_id)
            or name is None
            or outcome not in OUTCOMES
        ):
            return
        event: Event = {"type": "tool_outcome", "action_id": action_id, "tool": name, "outcome": outcome}
        if outcome != "not_run" and isinstance(duration_ms, (int, float)) and not isinstance(duration_ms, bool):
            if 0 <= duration_ms < 1e12:
                event["duration_ms"] = int(duration_ms)
        if outcome != "succeeded" and isinstance(error_code, str) and _ERROR_CODE.match(error_code):
            event["error_code"] = error_code
        if isinstance(traceparent, str) and _TRACEPARENT.match(traceparent):
            event["traceparent"] = traceparent

        now = self.clock.monotonic()
        batch: Optional[List[Event]] = None
        schedule = False
        dropped = 0
        with self._lock:
            self._outcomes.append(event)
            while len(self._outcomes) > MAX_QUEUED_OUTCOMES:
                self._outcomes.popleft()
                self._dropped += 1
                dropped = self._dropped
            if self._outcomes_since is None:
                self._outcomes_since = now
            if len(self._outcomes) >= MAX_EVENTS_PER_CALL:
                batch = self._take_outcomes(MAX_EVENTS_PER_CALL)
            elif not self._outcome_timer_set and self._defer is not None:
                self._outcome_timer_set = True
                schedule = True
        if dropped:
            logger.debug("dropped %d tool outcome(s): more than %d waited", dropped, MAX_QUEUED_OUTCOMES)
        if batch:
            self._dispatch(batch)
        if schedule and self._defer is not None:
            self._defer(OUTCOME_FLUSH_INTERVAL, self._outcome_timer_fired)

    def _take_outcomes(self, limit: int) -> List[Event]:
        taken: List[Event] = []
        while self._outcomes and len(taken) < limit:
            taken.append(self._outcomes.popleft())
        self._outcomes_since = self.clock.monotonic() if self._outcomes else None
        return taken

    def _outcome_timer_fired(self) -> None:
        again = False
        with self._lock:
            self._outcome_timer_set = False
            retries, self._retry = self._retry, []
            batch = self._take_outcomes(MAX_EVENTS_PER_CALL)
            if self._outcomes and self._defer is not None:
                self._outcome_timer_set = True
                again = True
        for retry in retries:
            self._dispatch(retry, final=True)
        if batch:
            self._dispatch(batch)
        if again and self._defer is not None:
            self._defer(OUTCOME_FLUSH_INTERVAL, self._outcome_timer_fired)

    # ── Sending ───────────────────────────────────────────────────────

    def tick(self) -> None:
        """Send what is due. Cheap; call it for every request."""
        if not self._pending and not self._outcomes and not self._retry:
            return
        now = self.clock.monotonic()
        batches: List[Tuple[List[Event], bool]] = []
        with self._lock:
            outcomes_due = (
                self._outcomes_since is not None
                and now - self._outcomes_since >= OUTCOME_FLUSH_INTERVAL
            )
            counts_due = bool(self._pending) and (
                self._last_flush is None or now - self._last_flush >= FLUSH_INTERVAL
            )
            retry_due = (
                bool(self._retry)
                and self._retry_since is not None
                and now - self._retry_since >= OUTCOME_FLUSH_INTERVAL
            )
            if (outcomes_due or counts_due or retry_due) and self._retry:
                retries, self._retry = self._retry, []
                batches += [(retry, True) for retry in retries]
            batch: List[Event] = self._take_counts(now) if counts_due else []
            if outcomes_due or counts_due:
                batch += self._take_outcomes(MAX_EVENTS_PER_CALL - len(batch))
            if batch:
                batches.append((batch, False))
        for events, final in batches:
            self._dispatch(events, final=final)

    def flush(self, *, inline: bool = False) -> None:
        """Send everything that waits now (shutdown).

        With *inline* the calls are made on this thread, one after the other,
        and the first one that LumoAuth does not take ends the flush: a
        shutdown must not wait for a LumoAuth that cannot be reached.
        """
        batches: List[Tuple[List[Event], bool]] = []
        with self._lock:
            retries, self._retry = self._retry, []
            batches += [(retry, True) for retry in retries]
            now = self.clock.monotonic()
            while self._pending or self._outcomes:
                batch = self._take_counts(now) if self._pending else []
                batch += self._take_outcomes(MAX_EVENTS_PER_CALL - len(batch))
                # Nothing is tried again after a shutdown.
                batches.append((batch, True))
        if inline:
            for events, _final in batches:
                try:
                    self._send(events)
                except Exception as exc:
                    logger.info("LumoAuth did not take the last events (%s). They are dropped.", exc)
                    return
            return
        for events, final in batches:
            self._dispatch(events, final=final)

    def _dispatch(self, batch: List[Event], *, final: bool = False) -> None:
        def work() -> None:
            try:
                self._send(batch)
                self._failure_logged = False
            except Exception as exc:
                self._failed(batch, exc, final)

        try:
            self._spawn(work)
        except Exception:  # pragma: no cover - for example at interpreter shutdown
            logger.debug("could not send events", exc_info=True)

    def _failed(self, batch: List[Event], exc: Exception, final: bool) -> None:
        """LumoAuth did not take *batch*: keep it for one more try, then drop it."""
        schedule = False
        kept = False
        if not final:
            with self._lock:
                waiting = sum(len(item) for item in self._retry)
                if waiting + len(batch) <= _MAX_RETRY_EVENTS:
                    self._retry.append(batch)
                    self._retry_since = self.clock.monotonic()
                    kept = True
                    if not self._outcome_timer_set and self._defer is not None:
                        self._outcome_timer_set = True
                        schedule = True
        if not self._failure_logged:
            self._failure_logged = True
            logger.info(
                "LumoAuth did not take %d event(s) (%s). %s",
                len(batch),
                exc,
                "They are sent once more." if kept else "They are dropped.",
            )
        if schedule and self._defer is not None:
            self._defer(OUTCOME_FLUSH_INTERVAL, self._outcome_timer_fired)

    # ── For tests and the summary ─────────────────────────────────────

    @property
    def pending(self) -> Dict[Key, int]:
        with self._lock:
            return dict(self._pending)

    @property
    def waiting_outcomes(self) -> int:
        with self._lock:
            return len(self._outcomes)


#: The name of this class before it also carried outcomes.
RefusalEvents = Events
