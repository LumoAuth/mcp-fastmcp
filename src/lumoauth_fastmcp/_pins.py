"""Tool inventory and pinning.

The package hashes the definition of every tool that the server serves
(:mod:`lumoauth_fastmcp.tool_hash`) and reports the list to LumoAuth
(``POST /runtime/tools``). LumoAuth keeps, per tool, the hash of the
definition that an administrator approved; the first report becomes the
baseline.

In the mode ``enforce`` a tool whose current definition is not the approved
one is withheld: it is left out of ``tools/list`` and a call to it is
refused, until an administrator approves the new definition. In the mode
``record`` the package only reports.

While LumoAuth cannot be reached, the last known approvals stay in force: a
tool whose hash equals a known approved hash stays callable, and every other
tool stays withheld under ``enforce``.
"""

from __future__ import annotations

import logging
import threading
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

import anyio

from lumoauth_fastmcp._runtime import (
    Clock,
    RuntimeClient,
    RuntimeConfig,
    RuntimeRefused,
    RuntimeUnreachable,
    backoff,
)
from lumoauth_fastmcp.tool_hash import (
    ToolDefinitionError,
    canonical_json,
    tool_definition_hash,
    wire_definition,
)

__all__ = ["ToolEntry", "ToolPins", "list_all_tools", "tool_entry", "uses_dereference"]

logger = logging.getLogger("lumoauth.fastmcp")

MAX_REPORTED_TOOLS = 500
MAX_DEFINITION_BYTES = 64 * 1024
MAX_REPORT_BYTES = 2 * 1024 * 1024

#: A grant and a per-tool check name a tool in at most this many BYTES of
#: UTF-8, without the characters below and without a control character
#: (LumoAuth's rule; the cases are in
#: ``sdk-contract/vectors/tool-names.json``). LumoAuth still records a tool
#: with another name, and never approves or grants it.
MAX_GRANTABLE_NAME_BYTES = 80
RESERVED_NAME_CHARACTERS = ("/", ":", "#", "*")

#: LumoAuth's reason codes for a name that cannot be granted.
NAME_TOO_LONG = "name_too_long"
NAME_HAS_RESERVED_CHARACTER = "name_has_reserved_character"
NAME_HAS_CONTROL_CHARACTER = "name_has_control_character"


def _is_control(character: str) -> bool:
    """Unicode category Cc: U+0000 to U+001F, U+007F, U+0080 to U+009F."""
    return unicodedata.category(character) == "Cc"


def grant_refusal(name: str) -> Optional[str]:
    """Why LumoAuth can never grant or check a tool of this name, or ``None``.

    The answer is LumoAuth's reason code, and the checks run in LumoAuth's
    order: ``name_too_long``, then ``name_has_reserved_character``, then
    ``name_has_control_character``.

    Bytes are counted, not characters: 40 times ``ä`` fits, 41 times does not.
    """
    if len(name.encode("utf-8", "surrogatepass")) > MAX_GRANTABLE_NAME_BYTES:
        return NAME_TOO_LONG
    if any(character in name for character in RESERVED_NAME_CHARACTERS):
        return NAME_HAS_RESERVED_CHARACTER
    if any(_is_control(character) for character in name):
        return NAME_HAS_CONTROL_CHARACTER
    return None


def visible_name(name: str) -> str:
    """*name* for a log line: each control character as a mark such as ``[U+000A]``."""
    return "".join(
        f"[U+{ord(character):04X}]" if _is_control(character) else character for character in name
    )


def _refusal_text(name: str, reason: str) -> str:
    """The sentence part of the warning for a reason code of :func:`grant_refusal`."""
    if reason == NAME_TOO_LONG:
        size = len(name.encode("utf-8", "surrogatepass"))
        return f"its name is longer than {MAX_GRANTABLE_NAME_BYTES} bytes ({size} bytes of UTF-8)"
    if reason == NAME_HAS_RESERVED_CHARACTER:
        found = next(character for character in RESERVED_NAME_CHARACTERS if character in name)
        return f"its name holds the character {found!r}"
    marks = sorted({f"U+{ord(character):04X}" for character in name if _is_control(character)})
    return f"its name holds a control character ({', '.join(marks)})"
#: LumoAuth is told about the tool list at most this often.
MIN_REPORT_INTERVAL = 5.0
#: The whole tool list is read again at most this often when a definition changed …
MIN_RELIST_INTERVAL = 5.0
#: … and at least this often while requests arrive, to notice removed tools.
RELIST_INTERVAL = 300.0
#: A definition seen only in a ``tools/list`` answer is forgotten after this time.
OBSERVED_LIFETIME = 600.0


@dataclass(frozen=True)
class ToolEntry:
    """One tool as this server serves it now."""

    name: str
    #: ``None`` when the definition has no canonical form.
    hash: Optional[str]
    definition: Optional[Mapping[str, Any]]
    read_only_hint: bool = False
    error: Optional[str] = None


def uses_dereference(server: Any) -> bool:
    """Whether *server* replaces ``$ref`` in schemas before it sends them (the FastMCP default)."""
    for middleware in getattr(server, "middleware", None) or []:
        if type(middleware).__name__ == "DereferenceRefsMiddleware":
            return True
    return False


def tool_entry(tool: Any, *, dereference: bool = True) -> ToolEntry:
    """Hash the wire form of a FastMCP tool."""
    name = str(getattr(tool, "name", "") or "")
    try:
        definition = wire_definition(tool, dereference=dereference)
        digest = tool_definition_hash(definition)
    except ToolDefinitionError as exc:
        return ToolEntry(name=name, hash=None, definition=None, error=str(exc))
    annotations = definition.get("annotations")
    read_only = isinstance(annotations, Mapping) and annotations.get("readOnlyHint") is True
    return ToolEntry(name=name, hash=digest, definition=definition, read_only_hint=read_only)


async def list_all_tools(server: Any) -> Tuple[List[Any], bool]:
    """Every enabled tool of *server*, whoever the caller is.

    FastMCP hides a tool with a component-level ``auth=`` check from callers
    who fail the check. The inventory needs the whole list, so the tools are
    read the way FastMCP reads them for a local (stdio) server, where those
    checks do not apply. Returns ``(tools, complete)``; ``complete`` is
    ``False`` when this FastMCP release offers no such way and the list may
    lack tools.
    """
    complete = True
    try:
        from fastmcp.server.context import reset_transport, set_transport
    except ImportError:  # pragma: no cover - another FastMCP release
        tools = list(await server.list_tools(run_middleware=False))
        complete = False
    else:
        marker = set_transport("stdio")
        try:
            tools = list(await server.list_tools(run_middleware=False))
        finally:
            reset_transport(marker)
    try:
        from fastmcp.utilities.versions import dedupe_with_versions

        tools = dedupe_with_versions(tools, lambda tool: tool.name)
    except ImportError:  # pragma: no cover - another FastMCP release
        tools = list({tool.name: tool for tool in tools}.values())
    return tools, complete


class ToolPins:
    """The tools of this server, their hashes, and what LumoAuth approved.

    Args:
        client: The run-time client, or ``None`` without a server key (the
            inventory is then kept for the read-only test only).
        clock: Monotonic time for the pacing.
        after_report: Called with the tool names of a report that LumoAuth
            took (in the thread that sent it). The provider reads the
            registration again when it does not list one of them yet, so
            that the tier and the effect of a new tool are known at once.
    """

    def __init__(
        self,
        *,
        clock: Clock,
        client: Optional[RuntimeClient] = None,
        after_report: Optional[Callable[[Set[str]], None]] = None,
    ) -> None:
        self.clock = clock
        self._client = client
        self._after_report = after_report
        self._lock = threading.Lock()
        # What the server serves.
        self._base: Dict[str, ToolEntry] = {}
        self._observed: Dict[str, Tuple[ToolEntry, float]] = {}
        self._complete = True
        self._listed_at: Optional[float] = None
        self._dirty = False
        self._syncing = False
        # What LumoAuth holds.
        self.mode = "enforce"
        self.baseline = False
        self.review_url: Optional[str] = None
        self._approved: Dict[str, Optional[str]] = {}
        self._tiers: Dict[str, Optional[str]] = {}
        self._lumo_hash: Dict[str, str] = {}
        self._approvals_as_of = float("-inf")
        # Reports.
        self._reported: Optional[FrozenSet[Tuple[str, Optional[str]]]] = None
        self._next_report_at = float("-inf")
        self._report_streak = 0
        self._report_failure_logged = False
        # One log line per tool and cause.
        self._warned: Set[Tuple[str, Optional[str], str]] = set()
        self._name_warned: Set[str] = set()
        self._mismatch_logged: Set[str] = set()
        self._rejected_logged: Set[Tuple[str, str]] = set()

    # ── What LumoAuth holds ───────────────────────────────────────────

    def apply_config(self, config: RuntimeConfig, *, asked_at: float) -> None:
        """Take the approvals of a runtime configuration that was asked for at *asked_at*."""
        with self._lock:
            self.mode = config.pinning_mode
            self.review_url = config.review_url or self.review_url
            self._tiers = {name: rule.tier for name, rule in config.tools.items()}
            # A tool report that was sent later than this question is newer.
            if asked_at < self._approvals_as_of:
                return
            self._approvals_as_of = asked_at
            self.baseline = config.has_baseline or self._reported is not None
            self._approved = {name: rule.approved_hash for name, rule in config.tools.items()}

    def _effective(self, local_hash: str) -> str:
        return self._lumo_hash.get(local_hash, local_hash)

    def is_approved(self, entry: ToolEntry) -> bool:
        """Whether the definition in *entry* is the one that LumoAuth approved."""
        if entry.hash is None:
            return False
        with self._lock:
            approved = self._approved.get(entry.name)
            return approved is not None and approved == self._effective(entry.hash)

    @property
    def enforcing(self) -> bool:
        """Whether unapproved tools are withheld now.

        Without a baseline LumoAuth has no inventory yet: nothing is withheld,
        and the first report becomes the baseline.
        """
        return self.mode == "enforce" and self.baseline

    def withheld_reason(self, entry: ToolEntry) -> Optional[str]:
        """Why *entry* is not approved, or ``None`` when it is."""
        if self.is_approved(entry):
            return None
        if entry.hash is None:
            return "its definition cannot be hashed"
        with self._lock:
            known = self._approved.get(entry.name) is not None
        return "changed since it was approved" if known else "new"

    def note_unapproved(self, entry: ToolEntry, reason: str) -> None:
        """One log line per tool and definition: a warning when it is withheld."""
        key = (entry.name, entry.hash, self.mode)
        with self._lock:
            if key in self._warned:
                return
            if len(self._warned) > 5_000:
                self._warned.clear()
            self._warned.add(key)
            review = self.review_url
            enforcing = self.enforcing
        where = f" at {review}" if review else " on the MCP server's page in the LumoAuth portal"
        detail = f" ({entry.error})" if entry.error else ""
        if enforcing:
            logger.warning(
                "Tool %r is withheld: it is %s%s. An administrator approves it%s.",
                entry.name,
                reason,
                detail,
                where,
            )
        else:
            logger.info(
                "Tool %r is not approved: it is %s%s. It is served because tool pinning only "
                "records. An administrator approves it%s.",
                entry.name,
                reason,
                detail,
                where,
            )

    def tier(self, name: str) -> Optional[str]:
        with self._lock:
            return self._tiers.get(name)

    def read_only(self, name: str, entry: Optional[ToolEntry] = None) -> bool:
        """Whether a call of *name* is known to change nothing.

        The current definition must say ``readOnlyHint: true``, and LumoAuth's
        kind for the tool must be ``read``, or LumoAuth sent no kind for it.
        Every other kind gives ``False``, also one that this release does not
        know: the answer selects the relaxed stop check, so a wrong ``True``
        delays a stop.
        """
        with self._lock:
            if entry is None:
                observed = self._observed.get(name)
                entry = observed[0] if observed is not None else self._base.get(name)
            tier = self._tiers.get(name)
        return entry is not None and entry.read_only_hint is True and (tier is None or tier == "read")

    # ── What the server serves ────────────────────────────────────────

    def _merged(self) -> Dict[str, ToolEntry]:
        merged = dict(self._base)
        for name, (entry, _seen) in self._observed.items():
            merged[name] = entry
        return merged

    def observe(self, entry: ToolEntry) -> None:
        """Note a definition that was just served or called.

        A definition that the inventory does not hold yet (a new tool, a
        changed one, one that a middleware rewrote) is added, and the next
        :meth:`sync` reports it.
        """
        now = self.clock.monotonic()
        with self._lock:
            base = self._base.get(entry.name)
            if base is not None and base.hash == entry.hash:
                if self._observed.pop(entry.name, None) is not None:
                    self._dirty = True
                return
            current = self._observed.get(entry.name)
            if current is None or current[0].hash != entry.hash:
                self._dirty = True
            self._observed[entry.name] = (entry, now)

    def set_inventory(self, entries: Sequence[ToolEntry], *, complete: bool) -> None:
        now = self.clock.monotonic()
        self._warn_ungrantable(entry.name for entry in entries if entry.name)
        with self._lock:
            self._base = {entry.name: entry for entry in entries if entry.name}
            self._complete = complete
            self._listed_at = now
            self._dirty = False
            for name, (entry, seen) in list(self._observed.items()):
                base = self._base.get(name)
                if (base is not None and base.hash == entry.hash) or now - seen > OBSERVED_LIFETIME:
                    del self._observed[name]

    def _warn_ungrantable(self, names: Any) -> None:
        """One warning per tool whose name LumoAuth can never grant or check.

        Written when the tool list is first read (the start-up) and for a
        tool that is registered later. The tool is still reported, so that
        the portal shows it with the same reason.
        """
        for name in names:
            reason = grant_refusal(name)
            if reason is None:
                continue
            with self._lock:
                if name in self._name_warned:
                    continue
                if len(self._name_warned) > 5_000:
                    self._name_warned.clear()
                self._name_warned.add(name)
            # The name is written with its control characters as marks, so
            # that a line feed in a name cannot start a new log line.
            logger.warning(
                "Tool %r cannot be granted: %s. LumoAuth records the tool and never "
                "approves or grants it, so it is withheld under tool pinning and refused "
                "under per-tool grants. Rename the tool: at most %d bytes of UTF-8, "
                "without '/', ':', '#' and '*', and without control characters.",
                visible_name(name),
                _refusal_text(name, reason),
                MAX_GRANTABLE_NAME_BYTES,
            )

    @property
    def listed(self) -> bool:
        return self._listed_at is not None

    def entries(self) -> Dict[str, ToolEntry]:
        with self._lock:
            return self._merged()

    def knows(self, name: str) -> bool:
        """Whether *name* is a tool of this server or of its registration."""
        with self._lock:
            return name in self._base or name in self._observed or name in self._tiers

    def counts(self) -> Tuple[int, List[str]]:
        """``(approved, names of unapproved tools)`` of the current inventory."""
        merged = self.entries()
        unapproved = sorted(name for name, entry in merged.items() if not self.is_approved(entry))
        return len(merged) - len(unapproved), unapproved

    async def sync(
        self, server: Any, *, force: bool = False, max_age: float = RELIST_INTERVAL
    ) -> None:
        """Read the tool list when it is due, and report it when it changed.

        The list is read when it was never read, when it is older than
        *max_age*, or when a definition was seen that it does not hold (then
        at most once in 5 seconds). Runs in the event loop of a request (or of
        the start-up). At most one run at a time; a request that arrives
        meanwhile uses the state as it is.
        """
        if self._syncing:
            return
        self._syncing = True
        try:
            now = self.clock.monotonic()
            age = None if self._listed_at is None else now - self._listed_at
            if (
                age is None
                or force
                or age >= max_age
                or (self._dirty and age >= MIN_RELIST_INTERVAL)
            ):
                dereference = uses_dereference(server)
                tools, complete = await list_all_tools(server)
                self.set_inventory(
                    [tool_entry(tool, dereference=dereference) for tool in tools], complete=complete
                )
            if self.report_due():
                await anyio.to_thread.run_sync(self.report)
        except Exception as exc:  # the inventory must never break a request
            logger.warning("The tool list could not be read for LumoAuth: %s", exc)
        finally:
            self._syncing = False

    # ── Reports ───────────────────────────────────────────────────────

    def _signature(self) -> FrozenSet[Tuple[str, Optional[str]]]:
        return frozenset((name, entry.hash) for name, entry in self._merged().items())

    def report_due(self) -> bool:
        if self._client is None or self._listed_at is None:
            return False
        with self._lock:
            if self._signature() == self._reported:
                return False
            return self.clock.monotonic() >= self._next_report_at

    def report(self) -> bool:
        """Send the tool list to LumoAuth (blocking). Returns whether LumoAuth took it."""
        client = self._client
        if client is None:
            return False
        asked_at = self.clock.monotonic()
        with self._lock:
            merged = self._merged()
            signature = self._signature()
            complete = self._complete
            # Never more than one report in 5 seconds, whatever the outcome.
            self._next_report_at = asked_at + MIN_REPORT_INTERVAL

        payload: List[Dict[str, Any]] = []
        sent: Dict[str, str] = {}
        size = 0
        for name in sorted(merged):
            entry = merged[name]
            if entry.hash is None or entry.definition is None:
                continue  # no canonical form: withheld under enforce, with its own warning
            definition_size = len(canonical_json(entry.definition).encode("utf-8"))
            if definition_size > MAX_DEFINITION_BYTES:
                self._log_rejected(name, "definition_too_large")
                continue
            if len(payload) >= MAX_REPORTED_TOOLS or size + definition_size > MAX_REPORT_BYTES - 65_536:
                complete = False
                self._log_rejected(name, "too_many_tools")
                continue
            size += definition_size + 256
            payload.append({"definition": dict(entry.definition), "hash": entry.hash})
            sent[name] = entry.hash

        try:
            answer = client.report_tools(payload, complete=complete)
        except (RuntimeUnreachable, RuntimeRefused) as exc:
            with self._lock:
                self._report_streak += 1
                wait = backoff(self._report_streak)
                retry_after = getattr(exc, "retry_after", None)
                if retry_after is not None:
                    wait = max(wait, retry_after)
                self._next_report_at = self.clock.monotonic() + wait
                first = not self._report_failure_logged
                self._report_failure_logged = True
            if first:
                logger.warning(
                    "The tool list could not be reported to LumoAuth (%s). The last known "
                    "approvals stay in force, and the report is sent again.",
                    exc,
                )
            return False

        mismatches: List[Tuple[str, str, str]] = []
        with self._lock:
            self._report_streak = 0
            self._report_failure_logged = False
            self._reported = signature
            mode = answer.get("mode")
            if mode in ("enforce", "record"):
                self.mode = mode
            review = answer.get("review_url")
            if isinstance(review, str) and review:
                self.review_url = review
            # A stored inventory exists from now on, whoever created it.
            self.baseline = True
            # An answer to a question that was asked before the approvals now held
            # were asked for is older than they are: it must not bring back an
            # approval that an administrator has withdrawn since.
            newer = asked_at >= self._approvals_as_of
            if newer:
                self._approvals_as_of = asked_at
            listed = answer.get("tools")
            for item in listed if isinstance(listed, list) else []:
                if not isinstance(item, Mapping) or not isinstance(item.get("name"), str):
                    continue
                name = item["name"]
                local = sent.get(name)
                theirs = item.get("hash")
                if local is not None and isinstance(theirs, str) and theirs:
                    if theirs != local:
                        self._lumo_hash[local] = theirs
                        if name not in self._mismatch_logged:
                            self._mismatch_logged.add(name)
                            mismatches.append((name, local, theirs))
                    else:
                        self._lumo_hash.pop(local, None)
                if newer:
                    approved = item.get("approved_hash")
                    self._approved[name] = approved if isinstance(approved, str) and approved else None
            if len(self._lumo_hash) > 5_000:
                self._lumo_hash.clear()
        for name, local, theirs in mismatches:
            logger.error(
                "LumoAuth computed another hash for tool %r (%s here, %s there). The two must "
                "be equal: please report this as a bug. The tool is judged by LumoAuth's hash.",
                name,
                local,
                theirs,
            )
        rejected = answer.get("rejected")
        for item in rejected if isinstance(rejected, list) else []:
            if isinstance(item, Mapping):
                self._log_rejected(str(item.get("name") or "?"), str(item.get("reason") or "rejected"))
        if self._after_report is not None:
            self._after_report(set(sent))
        return True

    def _log_rejected(self, name: str, reason: str) -> None:
        key = (name, reason)
        with self._lock:
            if key in self._rejected_logged:
                return
            if len(self._rejected_logged) > 5_000:
                self._rejected_logged.clear()
            self._rejected_logged.add(key)
        logger.warning(
            "LumoAuth cannot pin tool %r (%s), so it stays unapproved. Limits: 500 tools, "
            "64 KiB per definition, names of 1 to 128 characters without control characters.",
            name,
            reason,
        )
