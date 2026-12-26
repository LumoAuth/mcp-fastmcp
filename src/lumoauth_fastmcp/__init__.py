"""LumoAuth for FastMCP.

Protect a FastMCP server with LumoAuth in three lines::

    from fastmcp import FastMCP
    from lumoauth_fastmcp import LumoAuthProvider

    mcp = FastMCP("Invoices", auth=LumoAuthProvider())

Configuration comes from ``LUMOAUTH_ORG_ID`` and ``LUMOAUTH_MCP_SERVER_ID``;
the provider reads everything else from the server's registration.

With ``LUMOAUTH_MCP_SERVER_KEY`` the same three lines also confirm each
token with LumoAuth before a tool changes state, withhold tools whose
definition is new or changed, and apply the per-tool policy when the
registration has it switched on.

Add scope and caller checks with ``require_scopes`` / ``require_agent`` /
``require_user``, and read the verified caller with ``current_caller()``.
"""

from lumoauth_fastmcp._asgi import current_trace_id, current_traceparent, parse_traceparent
from lumoauth_fastmcp._redeem import ToolRefusedError
from lumoauth_fastmcp._registration import Registration
from lumoauth_fastmcp._resource import normalize_resource, same_resource
from lumoauth_fastmcp.call_digest import CallDigestError, call_digest
from lumoauth_fastmcp.caller import LumoAccessToken, current_caller, lumo_claims
from lumoauth_fastmcp.checks import (
    InsufficientAuthorizationDetailsError,
    authorization_detail_covered,
    build_authorization_detail,
    capability_covered,
    ensure_jit,
    ensure_jit_async,
    missing_authorization_details,
    missing_scopes,
    require_agent,
    require_jit,
    require_scopes,
    require_user,
    scope_covered,
)
from lumoauth_fastmcp.policy import ClientCredentialsToken, LumoToolPolicy
from lumoauth_fastmcp.provider import DEFAULT_LUMOAUTH_URL, LumoAuthProvider
from lumoauth_fastmcp.tool_hash import (
    ToolDefinitionError,
    canonical_json,
    pinned_view,
    tool_definition_hash,
)
from lumoauth_fastmcp.vault import LumoVaultClient, VaultToken, resolve_vault_user_id

__version__ = "3.0.0"

__all__ = [
    "DEFAULT_LUMOAUTH_URL",
    "CallDigestError",
    "ClientCredentialsToken",
    "InsufficientAuthorizationDetailsError",
    "LumoAccessToken",
    "LumoAuthProvider",
    "LumoToolPolicy",
    "LumoVaultClient",
    "Registration",
    "ToolDefinitionError",
    "ToolRefusedError",
    "VaultToken",
    "authorization_detail_covered",
    "build_authorization_detail",
    "call_digest",
    "canonical_json",
    "capability_covered",
    "current_caller",
    "current_trace_id",
    "current_traceparent",
    "ensure_jit",
    "ensure_jit_async",
    "lumo_claims",
    "missing_authorization_details",
    "missing_scopes",
    "normalize_resource",
    "parse_traceparent",
    "pinned_view",
    "require_agent",
    "require_jit",
    "require_scopes",
    "require_user",
    "resolve_vault_user_id",
    "same_resource",
    "scope_covered",
    "tool_definition_hash",
]
