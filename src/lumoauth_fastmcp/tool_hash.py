"""The hash that pins an MCP tool definition (``lumoauth-tool-hash-1``).

LumoAuth approves a tool by the hash of its definition. A definition that
changes after the approval gets another hash, so the change is noticed
before a client reads the new text.

The hashed object holds the members ``name``, ``title``, ``description``,
``inputSchema``, ``outputSchema`` and ``annotations`` of the tool as a
``tools/list`` result carries it. A member that is absent or ``null`` is left
out, and no other member is part of the pin. The object is written as
canonical JSON, and the hash is ``sha256:`` plus the lower-case hexadecimal
SHA-256 of the UTF-8 bytes.

Canonical JSON: no white space; member names sorted by Unicode code point at
every depth; arrays in order; strings with the shortest JSON escapes and
nothing else escaped; numbers as ECMAScript's ``Number.prototype.toString``
writes them. LumoAuth, ``@lumoauth/mcp`` and this package share one vector
file (``tests/vectors/tool-definition-hash.json``).
"""

from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal
from typing import Any, Callable, Dict, Mapping

__all__ = [
    "HASH_FORM",
    "PINNED_MEMBERS",
    "ToolDefinitionError",
    "canonical_json",
    "pinned_view",
    "tool_definition_hash",
    "tool_hash",
    "wire_definition",
]

#: The name of this hash form.
HASH_FORM = "lumoauth-tool-hash-1"

#: The members of a ``tools/list`` entry that the pin covers.
PINNED_MEMBERS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")

_MAX_DEPTH = 64
_SAFE_INTEGER = 2**53


class ToolDefinitionError(ValueError):
    """A tool definition that has no canonical form, and so no hash.

    The causes are an unpaired surrogate in a string, a number that is not
    finite, nesting deeper than 64 levels, a value that JSON cannot hold, and
    a missing name.
    """


def _number(value: float, error: type = ToolDefinitionError, what: str = "the tool definition") -> str:
    """Write a double as ECMAScript's ``Number.prototype.toString`` does."""
    if math.isnan(value) or math.isinf(value):
        raise error(f"a number in {what} is not finite")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    parts = Decimal(repr(abs(value))).as_tuple()
    digits = "".join(map(str, parts.digits)).lstrip("0") or "0"
    exponent = int(parts.exponent)
    stripped = digits.rstrip("0")
    exponent += len(digits) - len(stripped)
    digits = stripped
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    exponent_text = ("-" if e < 0 else "+") + str(abs(e))
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return sign + mantissa + "e" + exponent_text


def _string(value: str, error: type = ToolDefinitionError, what: str = "the tool definition") -> str:
    text = json.dumps(value, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise error(f"a string in {what} has an unpaired surrogate") from exc
    return text


def _code_points(name: str) -> bytes:
    """Sort key: Unicode code points (UTF-8 bytes compare alike)."""
    return name.encode("utf-8")


def _utf16_units(name: str) -> bytes:
    """Sort key: UTF-16 code units, the order of RFC 8785."""
    return name.encode("utf-16-be")


def _canonical(
    value: Any,
    depth: int,
    *,
    sort_key: Callable[[str], bytes],
    error: type,
    what: str,
) -> str:
    """Canonical JSON with the member order of *sort_key*.

    The two forms of this package differ only in that order: the tool hash
    sorts member names by code point, RFC 8785 (the call digest) by UTF-16
    code unit. Numbers and strings are written alike, as ECMAScript does.
    """
    if depth > _MAX_DEPTH:
        raise error(f"{what} is nested deeper than 64 levels")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value) if abs(value) <= _SAFE_INTEGER else _number(float(value), error, what)
    if isinstance(value, float):
        return _number(value, error, what)
    if isinstance(value, str):
        return _string(value, error, what)
    if isinstance(value, Mapping):
        members = []
        for key, member in value.items():
            if not isinstance(key, str):
                raise error(f"a member name in {what} is not a string")
            # A lone surrogate cannot be encoded: refuse it here, with the
            # message of a string, before the sort needs its bytes.
            members.append((_string(key, error, what), key, member))
        members.sort(key=lambda item: sort_key(item[1]))
        return (
            "{"
            + ",".join(
                text + ":" + _canonical(member, depth + 1, sort_key=sort_key, error=error, what=what)
                for text, _key, member in members
            )
            + "}"
        )
    if isinstance(value, (list, tuple)):
        return (
            "["
            + ",".join(
                _canonical(item, depth + 1, sort_key=sort_key, error=error, what=what) for item in value
            )
            + "]"
        )
    raise error(f"a value of type {type(value).__name__} in {what} is not JSON")


def canonical_json(value: Any, _depth: int = 0) -> str:
    """Write *value* as the canonical JSON of the tool hash.

    Raises:
        ToolDefinitionError: The value has no canonical form.
    """
    return _canonical(
        value, _depth, sort_key=_code_points, error=ToolDefinitionError, what="the tool definition"
    )


def pinned_view(tool: Mapping[str, Any]) -> Dict[str, Any]:
    """The members of a ``tools/list`` entry that the pin covers.

    Raises:
        ToolDefinitionError: *tool* is not an object with a name.
    """
    if not isinstance(tool, Mapping):
        raise ToolDefinitionError("a tool definition must be a JSON object")
    view = {member: tool[member] for member in PINNED_MEMBERS if tool.get(member) is not None}
    name = view.get("name")
    if not isinstance(name, str) or not name:
        raise ToolDefinitionError("a tool definition needs a name")
    return view


def tool_definition_hash(tool: Mapping[str, Any]) -> str:
    """The pin of a tool definition: ``sha256:<hex>``.

    *tool* is the tool as a ``tools/list`` result carries it, with the wire
    names (``inputSchema``, ``outputSchema``). Members outside the pin are
    ignored.

    Raises:
        ToolDefinitionError: The definition has no canonical form.
    """
    canonical = canonical_json(pinned_view(tool))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


#: The short name of :func:`tool_definition_hash`.
tool_hash = tool_definition_hash


def _has_ref(schema: Any) -> bool:
    """FastMCP's own test for "this schema still holds a ``$ref``"."""
    if "$ref" in schema:
        return True
    for value in schema.values():
        if isinstance(value, dict) and _has_ref(value):
            return True
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and _has_ref(item):
                    return True
    return False


def wire_definition(tool: Any, *, dereference: bool = True) -> Dict[str, Any]:
    """The pinned members of a FastMCP tool as ``tools/list`` sends them.

    FastMCP builds a ``tools/list`` entry with ``Tool.to_mcp_tool()`` and
    writes it by alias without ``null`` members. A server created with
    ``dereference_schemas=True`` (the default) also replaces every ``$ref`` in
    the two schemas before it sends them; pass ``dereference=False`` for a
    server that was created without it. For a client on an MCP version before
    2026-07-28, FastMCP wraps an output schema that is not an object; the pin
    covers the schema of the tool itself.

    Raises:
        ToolDefinitionError: The tool cannot be written in the wire form.
    """
    try:
        entry = tool.to_mcp_tool(name=tool.name).model_dump(
            mode="json", by_alias=True, exclude_none=True
        )
    except Exception as exc:  # a tool that FastMCP itself cannot serialize
        raise ToolDefinitionError(f"the tool cannot be written in the wire form: {exc}") from exc
    if dereference:
        from fastmcp.utilities.json_schema import dereference_refs

        for member in ("inputSchema", "outputSchema"):
            schema = entry.get(member)
            if isinstance(schema, dict) and ("$defs" in schema or _has_ref(schema)):
                try:
                    entry[member] = dereference_refs(schema)
                except RecursionError as exc:
                    raise ToolDefinitionError("the tool's schema is nested too deeply") from exc
    return pinned_view(entry)
