"""The MCP server key: the one credential with which this server asks LumoAuth.

The key is an Ed25519 seed that LumoAuth shows once, as ``lmsk_`` plus the
base64url form of its 32 bytes. LumoAuth stores only the public half.

The key itself is never sent. Each call to LumoAuth carries a short signed
assertion (a compact JWS, ``typ: lumoauth-mcp-server+jwt``) that names the
MCP server and the organization's issuer. One assertion expires after 60
seconds and is sent with one request only: every request gets a new one.

Neither the key nor an assertion is ever written to a log or put in an
error message.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from typing import Callable, Optional

from lumoauth._jose import b64url_decode, b64url_encode
from lumoauth.errors import LumoAuthConfigError, LumoAuthValidationError

__all__ = ["KEY_PREFIX", "ASSERTION_TYPE", "ServerKey", "ServerAssertions"]

KEY_PREFIX = "lmsk_"
ASSERTION_TYPE = "lumoauth-mcp-server+jwt"
ASSERTION_LIFETIME = 60

_KEY_SHAPE = re.compile(r"^lmsk_[A-Za-z0-9_-]{43}$")

_WHERE = (
    "Copy the key from the MCP server's page in the LumoAuth portal (AI Agents > MCP servers, "
    "then 'Server key') and set LUMOAUTH_MCP_SERVER_KEY to it."
)


class ServerKey:
    """A parsed server key. ``repr`` and ``str`` never show the secret."""

    __slots__ = ("_private", "kid")

    def __init__(self, private_key: object, kid: str) -> None:
        self._private = private_key
        #: The key id: the first 16 hexadecimal characters of SHA-256 over
        #: the raw public key.
        self.kid = kid

    @classmethod
    def parse(cls, text: str) -> "ServerKey":
        """Read ``lmsk_…``.

        Raises:
            LumoAuthConfigError: The value does not have the shape of a
                server key. The message never repeats the value.
        """
        value = text.strip() if isinstance(text, str) else ""
        if not _KEY_SHAPE.match(value):
            raise LumoAuthConfigError(
                "LUMOAUTH_MCP_SERVER_KEY is not a server key: a key starts with 'lmsk_' and "
                f"has 48 characters. {_WHERE}"
            )
        try:
            seed = b64url_decode(value[len(KEY_PREFIX) :])
        except LumoAuthValidationError:
            seed = b""
        if len(seed) != 32:
            raise LumoAuthConfigError(
                f"LUMOAUTH_MCP_SERVER_KEY is not a server key: it does not hold 32 bytes. {_WHERE}"
            )
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError as exc:  # pragma: no cover - lumoauth[verify] brings it
            raise LumoAuthConfigError(
                "the server key needs the 'cryptography' package: pip install \"lumoauth[verify]\""
            ) from exc
        private = Ed25519PrivateKey.from_private_bytes(seed)
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return cls(private, hashlib.sha256(public).hexdigest()[:16])

    def sign(self, data: bytes) -> bytes:
        return self._private.sign(data)  # type: ignore[attr-defined]

    def assertion(self, *, server_id: str, issuer: str, now: Optional[float] = None) -> str:
        """Mint one assertion for *server_id* at the organization *issuer*."""
        issued = int(time.time() if now is None else now)
        header = {"alg": "EdDSA", "typ": ASSERTION_TYPE, "kid": self.kid}
        claims = {
            "iss": server_id,
            "sub": server_id,
            "aud": issuer,
            "iat": issued,
            "exp": issued + ASSERTION_LIFETIME,
            "jti": secrets.token_hex(16),
        }
        head = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        body = b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signature = self.sign(f"{head}.{body}".encode("ascii"))
        return f"{head}.{body}.{b64url_encode(signature)}"

    def __repr__(self) -> str:
        return f"ServerKey(kid={self.kid!r})"

    __str__ = __repr__


class ServerAssertions:
    """Signs a new assertion for every request to LumoAuth.

    LumoAuth accepts an assertion once for the calls that change something
    (a tool report, an event report, a decision for one tool call). An
    assertion that was sent before is refused there, so none is used twice,
    also not for a retry.
    """

    def __init__(
        self,
        key: ServerKey,
        *,
        server_id: str,
        issuer: str,
        now: Callable[[], float] = time.time,
    ) -> None:
        self._key = key
        self._server_id = server_id
        self._issuer = issuer
        self._now = now

    def __call__(self) -> str:
        return self._key.assertion(server_id=self._server_id, issuer=self._issuer, now=self._now())

    def __repr__(self) -> str:
        return f"ServerAssertions(kid={self._key.kid!r}, server_id={self._server_id!r})"
