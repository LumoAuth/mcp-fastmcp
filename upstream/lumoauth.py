"""LumoAuth authentication provider for FastMCP.

Example:
    ```python
    from fastmcp import FastMCP
    from fastmcp.server.auth.providers.lumoauth import LumoAuthProvider

    auth = LumoAuthProvider(
        organization="your-org-slug",
        base_url="https://your-fastmcp-server.com",
    )

    mcp = FastMCP("My App", auth=auth)
    ```
"""

from __future__ import annotations

from pydantic import AnyHttpUrl
from starlette.routing import Route

from fastmcp.server.auth import AccessToken, RemoteAuthProvider, TokenVerifier
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.utilities.auth import parse_scopes
from fastmcp.utilities.logging import get_logger

logger = get_logger(__name__)


class _LumoAuthJWTVerifier(JWTVerifier):
    """Rejects sender-constrained tokens, whose proof this provider does not check.

    A token with a `cnf` claim is bound to a key of the client (RFC 9449).
    Accepting it as a plain bearer token would remove that protection.
    """

    async def verify_token(self, token: str) -> AccessToken | None:
        access_token = await super().verify_token(token)
        if access_token is not None and access_token.claims.get("cnf") is not None:
            logger.debug("LumoAuth token rejected: it is DPoP-bound")
            return None
        return access_token


class LumoAuthProvider(RemoteAuthProvider):
    """LumoAuth resource server provider.

    LumoAuth signs users and agents in and issues JWT access tokens for one
    MCP server at a time (RFC 8707). This provider publishes the protected
    resource metadata and validates the tokens locally. MCP clients that have
    a Client ID Metadata Document connect without a registration.

    Setup:
        1. Create an organization at https://app.lumoauth.dev
        2. Register this MCP server there. Its Resource URI is the public URL
           of the MCP endpoint, for example https://your-fastmcp-server.com/mcp

    The token audience must be the Resource URI. By default that is `base_url`
    joined with the MCP path, so register that address.

    For per-tool grants, approvals and revocation checks, use the
    `lumoauth-fastmcp` package. See
    https://docs.lumoauth.dev/quickstarts/mcp-server.
    """

    def __init__(
        self,
        *,
        organization: str,
        base_url: AnyHttpUrl | str,
        lumoauth_url: AnyHttpUrl | str = "https://app.lumoauth.dev",
        issuer: AnyHttpUrl | str | None = None,
        required_scopes: list[str] | None = None,
        scopes_supported: list[str] | None = None,
        resource_name: str | None = None,
        resource_documentation: AnyHttpUrl | None = None,
        token_verifier: TokenVerifier | None = None,
    ):
        """Initialize the LumoAuth provider.

        Args:
            organization: Slug of the LumoAuth organization.
            base_url: Public URL of this FastMCP server.
            lumoauth_url: Base URL of the LumoAuth region.
            issuer: Issuer of the organization. Only needed for an organization
                with a custom domain.
            required_scopes: Scopes that every token must have.
            scopes_supported: Scopes to advertise to clients. Defaults to
                `required_scopes`.
            resource_name: Optional name for the protected resource metadata.
            resource_documentation: Optional documentation URL.
            token_verifier: Optional custom verifier. By default tokens are
                validated with the keys of the organization.
        """
        if issuer is not None:
            self.issuer = str(issuer).rstrip("/")
        else:
            host = str(lumoauth_url).rstrip("/")
            self.issuer = f"{host}/orgs/{organization}/api/v1"

        self._binds_audience = token_verifier is None
        if token_verifier is None:
            token_verifier = _LumoAuthJWTVerifier(
                jwks_uri=f"{self.issuer}/.well-known/jwks.json",
                issuer=self.issuer,
                algorithm="RS256",
                required_scopes=(
                    parse_scopes(required_scopes)
                    if required_scopes is not None
                    else None
                ),
            )

        super().__init__(
            token_verifier=token_verifier,
            authorization_servers=[AnyHttpUrl(self.issuer)],
            base_url=base_url,
            scopes_supported=scopes_supported,
            resource_name=resource_name,
            resource_documentation=resource_documentation,
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        # The audience is known once the server knows its path (set_mcp_path).
        # Without it, a token for another MCP server would pass.
        if self._binds_audience and getattr(self.token_verifier, "audience", None) is None:
            logger.warning("LumoAuth token rejected: the resource URL is not set")
            return None
        return await super().verify_token(token)

    def set_mcp_path(self, mcp_path: str | None) -> None:
        super().set_mcp_path(mcp_path)
        if self._binds_audience and isinstance(self.token_verifier, JWTVerifier):
            resource = self._get_resource_url(mcp_path)
            self.token_verifier.audience = str(resource) if resource else None

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        self.set_mcp_path(mcp_path)
        return super().get_routes(mcp_path)
