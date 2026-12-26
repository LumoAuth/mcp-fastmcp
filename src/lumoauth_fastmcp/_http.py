"""The HTTP sender of this package: one origin, a bounded answer, one deadline.

Every request to LumoAuth goes through :class:`SafeSession`, also the ones
that the ``lumoauth`` SDK builds (its releases differ in how they treat a
redirect). The session

- never follows a redirect, because a request holds a credential;
- reads at most a fixed number of bytes, counted after decompression;
- applies the timeout to the whole answer, not only to its first byte;
- never replaces the ``Authorization`` header with an entry of ``~/.netrc``.
"""

from __future__ import annotations

import re
import time
from typing import Any, Iterator, Optional
from urllib.parse import quote, urljoin, urlsplit

import requests
import urllib3
from lumoauth.errors import LumoAuthApiError, LumoAuthConfigError, LumoAuthNetworkError, LumoAuthValidationError

__all__ = [
    "MAX_METADATA_BYTES",
    "MAX_RESPONSE_BYTES",
    "SafeSession",
    "checked_secret",
    "get_document",
    "path_segment",
    "read_json_document",
    "secure_client",
]

#: The most bytes of an answer, after decompression.
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
#: The same for a discovery document, a key set and other metadata.
MAX_METADATA_BYTES = 1024 * 1024
#: How often a read of a public document follows a redirect on its own origin.
MAX_REDIRECTS = 5

_REDIRECTS = (301, 302, 303, 307, 308)
_PRINTABLE = re.compile(r"[\x20-\x7e]+")


def _keep_headers(request: Any) -> Any:
    """An ``auth`` that changes nothing. Without one ``requests`` reads ``~/.netrc``."""
    return request


class SafeSession(requests.Session):
    """A :class:`requests.Session` for requests that hold a credential."""

    def __init__(self, max_bytes: int = MAX_RESPONSE_BYTES) -> None:
        super().__init__()
        self.auth = _keep_headers  # type: ignore[assignment]
        self._max_bytes = max_bytes

    def get_redirect_target(self, resp: Any) -> Optional[str]:
        """No answer has a next address: a redirect is returned as it is."""
        return None

    def send(self, request: Any, **kwargs: Any) -> requests.Response:
        started = time.monotonic()
        kwargs["stream"] = True
        kwargs["allow_redirects"] = False
        response = super().send(request, **kwargs)
        _read_body(response, self._max_bytes, kwargs.get("timeout"), started)
        return response


def _read_body(response: requests.Response, limit: int, timeout: Any, started: float) -> None:
    """Read the body into *response*, so that ``content``, ``text`` and ``json()`` work."""
    if getattr(response, "_content", False) is not False:
        return
    deadline = started + timeout if isinstance(timeout, (int, float)) else None
    chunks, size = [], 0
    try:
        for chunk in _parts(response):
            size += len(chunk)
            if size > limit:
                raise requests.RequestException(f"the answer is larger than {limit} bytes")
            if deadline is not None and time.monotonic() > deadline:
                raise requests.Timeout(f"the answer did not arrive within {timeout:g} seconds")
            chunks.append(chunk)
    except (urllib3.exceptions.HTTPError, OSError) as exc:
        # requests.RequestException is an OSError.
        response.close()
        if isinstance(exc, requests.RequestException):
            raise
        raise requests.ConnectionError(f"the answer could not be read: {exc}") from exc
    response._content = b"".join(chunks)
    response._content_consumed = True  # type: ignore[attr-defined]


def _parts(response: requests.Response) -> Iterator[bytes]:
    read1 = getattr(response.raw, "read1", None)
    if read1 is None:  # urllib3 1.x: small parts, so that the time is checked often
        yield from response.iter_content(1024)
        return
    while True:
        # What has arrived. A read of a fixed size would wait for all of it.
        part = read1(16384, decode_content=True)
        if not part:
            return
        yield part


def _origin(url: str) -> tuple[str, str, Optional[int]]:
    parts = urlsplit(url)
    port = parts.port or {"http": 80, "https": 443}.get(parts.scheme.lower())
    return parts.scheme.lower(), (parts.hostname or "").lower(), port


def get_document(url: str, *, timeout: float, verify_tls: bool) -> requests.Response:
    """GET a public document of LumoAuth. Sends no credential.

    A redirect is followed only on the origin of *url*.

    Raises:
        requests.RequestException: No usable answer.
    """
    with SafeSession(MAX_METADATA_BYTES) as session:
        for _ in range(MAX_REDIRECTS + 1):
            response = session.get(
                url, headers={"Accept": "application/json"}, timeout=timeout, verify=verify_tls
            )
            location = response.headers.get("Location")
            if response.status_code not in _REDIRECTS or not location:
                return response
            target = urljoin(url, location)
            try:
                same = _origin(target) == _origin(url)
            except ValueError:
                same = False
            if not same:
                raise requests.TooManyRedirects(
                    "the answer is a redirect to another origin, which is not followed. "
                    "Configure the final address of LumoAuth"
                )
            url = target
        raise requests.TooManyRedirects(f"more than {MAX_REDIRECTS} redirects")


def read_json_document(url: str, *, timeout: float = 10.0, verify_tls: bool = True) -> Any:
    """The parsed JSON of a public document.

    The errors are the ones that the key cache of the SDK reads as "the keys
    are not available now".

    Raises:
        LumoAuthNetworkError: LumoAuth cannot be reached, or the answer cannot be used.
        LumoAuthApiError: LumoAuth answered with another status than 200.
    """
    try:
        response = get_document(url, timeout=timeout, verify_tls=verify_tls)
    except requests.RequestException as exc:
        raise LumoAuthNetworkError(f"cannot reach LumoAuth at {url}: {exc}", exc) from exc
    if response.status_code != 200:
        raise LumoAuthApiError(
            f"LumoAuth answered HTTP {response.status_code} for {url}", status_code=response.status_code
        )
    try:
        return response.json()
    except ValueError as exc:
        raise LumoAuthNetworkError(f"LumoAuth sent invalid JSON for {url}", exc) from exc


def secure_client(client: Any) -> Any:
    """Give an SDK client a :class:`SafeSession`, with the settings of the session that it has.

    Raises:
        LumoAuthConfigError: This release of the SDK has no session to
            replace. The client would send credentials on its own terms, so
            it is not used.
    """
    http: Any = getattr(client, "_http", None)
    current = getattr(http, "session", None)
    if isinstance(current, SafeSession):
        return client
    if not isinstance(current, requests.Session):
        raise LumoAuthConfigError(
            "this release of the lumoauth package cannot be used with lumoauth-fastmcp: "
            "its HTTP session cannot be set. Install another release of lumoauth."
        )
    session = SafeSession()
    for name in ("headers", "proxies", "params", "verify", "cert", "cookies", "adapters", "trust_env"):
        setattr(session, name, getattr(current, name))
    session.auth = current.auth or session.auth
    http.session = session
    return client


def checked_secret(value: Any, name: str, *, given: bool = True) -> Optional[str]:
    """*value* when it can be sent as a credential. The error never repeats the value.

    Args:
        given: The caller named the value. An empty one is then an error. An
            empty environment variable counts as "not set" and gives ``None``.
    """
    if value is None or (not given and value == ""):
        return None
    if not isinstance(value, str) or not value.strip():
        raise LumoAuthConfigError(f"{name} is empty. Leave it out when there is none.")
    if _PRINTABLE.fullmatch(value) is None:
        raise LumoAuthConfigError(
            f"{name} holds a line break, another control character or a character outside ASCII. "
            "Check how the value was read, for example a line break at the end of a file."
        )
    return value


def path_segment(value: str, name: str) -> str:
    """*value* as one segment of a path.

    Raises:
        LumoAuthValidationError: The value is ``.`` or ``..``, which an
            address resolves away also when it is percent-encoded.
    """
    if value in (".", ".."):
        raise LumoAuthValidationError(f"{name} is not a valid value")
    return quote(value, safe="")
