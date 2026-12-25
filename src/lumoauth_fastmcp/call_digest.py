"""The digest of one exact tool call (``call_sha256``).

An approval can be bound to one call: this tool, with these arguments. The
person approves the call, LumoAuth keeps its digest, and the MCP server sends
the digest of the call that it is about to run when it redeems the approval.
A call with other arguments has another digest, and LumoAuth refuses it.

``call_sha256`` is the lower-case hexadecimal SHA-256 over the UTF-8 bytes of
the RFC 8785 form (JSON Canonicalization Scheme) of the object
``{"arguments": A, "name": N}``. ``N`` is the tool name exactly as the server
received it. ``A`` is the arguments object of the call, and ``{}`` for a call
without arguments.

RFC 8785 sorts member names by UTF-16 code unit, which is the one difference
from the canonical JSON of the tool hash (:mod:`lumoauth_fastmcp.tool_hash`).
LumoAuth, the LumoAuth SDKs and this package share one vector file
(``tests/vectors/call-digest.json``).
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping, Optional

from lumoauth_fastmcp.tool_hash import _canonical, _utf16_units

__all__ = ["CallDigestError", "call_digest", "jcs"]


class CallDigestError(ValueError):
    """A call that has no digest.

    The causes are arguments that are not a JSON object, an unpaired surrogate
    in a string, a number that is not finite, nesting deeper than 64 levels,
    and a tool name that is not a string.
    """


def jcs(value: Any) -> str:
    """Write *value* in the RFC 8785 form (JSON Canonicalization Scheme).

    Raises:
        CallDigestError: The value has no canonical form.
    """
    return _canonical(value, 0, sort_key=_utf16_units, error=CallDigestError, what="the call")


def call_digest(name: str, arguments: Optional[Mapping[str, Any]] = None) -> str:
    """``call_sha256`` of the call of tool *name* with *arguments*.

    Pass the arguments as the server received them, before any conversion.

    Raises:
        CallDigestError: The call has no digest.
    """
    if not isinstance(name, str):
        raise CallDigestError("the tool name of the call is not a string")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        raise CallDigestError("the arguments of the call are not a JSON object")
    canonical = jcs({"arguments": arguments, "name": name})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
