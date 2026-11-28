"""Verification of the JIT token that LumoAuth issues for an approved request.

The agent gets it from ``POST /orgs/{org}/api/v1/jit/request/{id}/token``
and sends it next to its MCP access token, in the ``X-LumoAuth-Jit-Token``
header. It is not an access token for this server: its ``typ`` is ``JWT``
and its ``aud`` is the organization. The rules (kept the same as in
``@lumoauth/mcp`` and the SDKs):

1. A compact JWS: three base64url parts, header and payload JSON objects.
2. Header ``typ`` is ``JWT`` (any case). ``at+jwt``, another value or none:
   refused.
3. Header ``alg`` is RS256/384/512, PS256/384/512 or ES256/384/512, and
   ``kid`` is set.
4. The key with that ``kid`` comes from the organization's JWKS (through
   ``{issuer}/.well-known/openid-configuration``); its ``use`` is ``sig`` or
   absent, its ``kty`` fits the ``alg``, its ``alg`` (when set) is the
   header's. The signature verifies with it.
5. ``iss`` is the organization issuer (a trailing ``/`` ignored on both sides).
6. ``aud`` is the organization slug, or a list that contains it.
7. ``jit`` is the boolean ``true``.
8. ``exp`` is a number and ``now - skew < exp``; ``nbf`` and ``iat``, when
   present, are numbers and not later than ``now + skew`` (skew 60 s).
9. ``sub`` is a non-empty string; ``permissions`` is an object whose
   ``agent_id`` is a non-empty string and whose ``authorization_details`` has
   at least one object with a string ``type``. Those objects are the approval.
10. It belongs to the caller of the request (the verified access token): its
    ``sub`` is the caller's ``sub``, and ``agent_`` + ``permissions.agent_id``
    is the caller's agent: ``act.sub`` of a delegated access token, else its
    ``sub``. When ``permissions.act.sub`` is present, it is that agent too.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import unquote

from lumoauth._jose import public_key_from_jwk, split_jws, verify as verify_signature
from lumoauth.errors import LumoAuthTokenError, LumoAuthValidationError
from lumoauth.verify import AccessTokenClaims, JwksCache

__all__ = ["JitTokenClaims", "org_id_from_issuer", "verify_jit_token"]

_ALGS = {
    "RS256": ("RSA", None),
    "RS384": ("RSA", None),
    "RS512": ("RSA", None),
    "PS256": ("RSA", None),
    "PS384": ("RSA", None),
    "PS512": ("RSA", None),
    "ES256": ("EC", "P-256"),
    "ES384": ("EC", "P-384"),
    "ES512": ("EC", "P-521"),
}
_ISSUER_SLUG = re.compile(r"/orgs/([^/]+)/api/v1/?$")


@dataclass(frozen=True)
class JitTokenClaims:
    """A verified JIT token."""

    #: The approved RFC 9396 entries (``permissions.authorization_details``).
    authorization_details: Tuple[Dict[str, Any], ...]
    #: ``sub`` of the token: the user, or ``agent_agt_…`` for an agent on its own.
    subject: str
    #: The agent the approval was issued to (``agt_…``).
    agent_id: str
    exp: int
    task_id: Optional[str] = None
    request_id: Optional[str] = None
    claims: Dict[str, Any] = field(default_factory=dict)


def _refuse(message: str, code: str = "JIT_TOKEN_INVALID") -> LumoAuthTokenError:
    return LumoAuthTokenError(message, code)


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _caller_agent(caller: AccessTokenClaims) -> str:
    act = caller.act
    if isinstance(act, Mapping) and isinstance(act.get("sub"), str) and act.get("sub"):
        return str(act["sub"])
    return caller.sub


def org_id_from_issuer(issuer: str) -> Optional[str]:
    """The organization slug of an issuer of the form ``…/orgs/{slug}/api/v1``."""
    match = _ISSUER_SLUG.search(issuer)
    return unquote(match.group(1)) if match else None


def verify_jit_token(
    token: str,
    *,
    issuer: str,
    org_id: str,
    jwks: JwksCache,
    caller: Optional[AccessTokenClaims] = None,
    clock_skew: float = 60,
    now: Optional[float] = None,
) -> JitTokenClaims:
    """Verify a LumoAuth JIT token; raise :class:`LumoAuthTokenError` when it is not acceptable.

    Without *caller*, rule 10 (the approval belongs to the caller) is not checked.
    """
    try:
        header, payload, signing_input, signature = split_jws(token)
    except LumoAuthValidationError as exc:
        raise _refuse("the JIT token is not a JWT") from exc

    typ = header.get("typ")
    if not isinstance(typ, str) or typ.lower() != "jwt":
        raise _refuse(f"the JIT token's typ must be JWT, got {typ!r}")
    alg = header.get("alg")
    spec = _ALGS.get(alg) if isinstance(alg, str) else None
    if spec is None:
        raise _refuse(f"the JIT token's alg {alg!r} is not allowed")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise _refuse("the JIT token has no kid")

    expected_issuer = issuer.rstrip("/")
    iss = payload.get("iss")
    if not isinstance(iss, str) or iss.rstrip("/") != expected_issuer:
        raise _refuse("the JIT token comes from another issuer")

    try:
        key = jwks.key_for(kid)
    except LumoAuthTokenError as exc:
        if exc.code == "TOKEN_UNKNOWN_KEY":
            raise _refuse(f"no signing key with kid {kid!r} in the organization's keys") from exc
        raise _refuse(f"cannot read the organization's signing keys: {exc.message}", exc.code) from exc
    if key.get("use") not in (None, "sig"):
        raise _refuse("the signing key is not a signature key")
    kty, crv = spec
    if key.get("kty") != kty or (crv is not None and key.get("crv") != crv):
        raise _refuse(f"the signing key does not fit alg {alg}")
    if key.get("alg") is not None and key.get("alg") != alg:
        raise _refuse(f"the signing key is for alg {key.get('alg')}")
    try:
        valid = verify_signature(public_key_from_jwk(key), alg, signing_input, signature)
    except LumoAuthValidationError as exc:
        raise _refuse("the signing key cannot be read") from exc
    if not valid:
        raise _refuse("the JIT token signature is invalid")

    aud = payload.get("aud")
    audiences = (aud,) if isinstance(aud, str) else tuple(aud) if isinstance(aud, list) else ()
    if org_id not in audiences:
        raise _refuse("the JIT token is for another organization")
    if payload.get("jit") is not True:
        raise _refuse("the token is not a JIT token (jit is not true)")

    current = time.time() if now is None else now
    exp = payload.get("exp")
    if not _number(exp) or current - clock_skew >= exp:
        raise _refuse("the JIT token has expired")
    for name in ("nbf", "iat"):
        value = payload.get(name)
        if value is not None and (not _number(value) or value > current + clock_skew):
            raise _refuse(f"the JIT token is not valid yet ({name})")

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise _refuse("the JIT token has no sub")
    permissions = payload.get("permissions")
    if not isinstance(permissions, dict):
        raise _refuse("the JIT token has no permissions")
    agent_id = permissions.get("agent_id")
    if not isinstance(agent_id, str) or not agent_id:
        raise _refuse("the JIT token names no agent")
    raw_details = permissions.get("authorization_details")
    details = tuple(
        dict(item)
        for item in (raw_details if isinstance(raw_details, list) else [])
        if isinstance(item, dict) and isinstance(item.get("type"), str)
    )
    if not details:
        raise _refuse("the JIT token approves nothing (no authorization_details)")

    if caller is not None:
        agent = _caller_agent(caller)
        act = permissions.get("act")
        delegated_agent = act.get("sub") if isinstance(act, dict) else None
        if (
            sub != caller.sub
            or f"agent_{agent_id}" != agent
            or (delegated_agent is not None and delegated_agent != agent)
        ):
            raise _refuse("the JIT token was issued to another caller", "JIT_TOKEN_NOT_FOR_CALLER")

    task_id = permissions.get("task_id")
    request_id = permissions.get("jit_request_id")
    return JitTokenClaims(
        authorization_details=details,
        subject=sub,
        agent_id=agent_id,
        exp=int(exp),
        task_id=task_id if isinstance(task_id, str) else None,
        request_id=request_id if isinstance(request_id, str) else None,
        claims=dict(payload),
    )
