<div align="center">

<a href="https://lumoauth.dev">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal-reversed.svg">
    <img src="https://docs.lumoauth.dev/img/lumoauth-logo-horizontal.svg" alt="LumoAuth" height="36">
  </picture>
</a>

# LumoAuth for FastMCP

**Add sign-in and per-tool access control to a FastMCP server in three lines.**

[![lumoauth-fastmcp on PyPI](https://img.shields.io/badge/pypi-lumoauth--fastmcp-111)](https://pypi.org/project/lumoauth-fastmcp/)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-111)](#requirements)
[![FastMCP 4.2.8+](https://img.shields.io/badge/fastmcp-4.2.8%2B-111)](https://gofastmcp.com)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-111)](#license)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Server key](#the-server-key) · [Stop checks](#how-fast-a-stop-takes-effect) · [Tool pinning](#tool-pinning) · [Who is calling](#who-is-calling) · [Scopes and callers](#scopes-and-callers) · [Step-up approval (JIT)](#step-up-approval-for-sensitive-tools-jit) · [Token Vault](#calling-third-party-apis-with-token-vault) · [Per-tool policy](#per-tool-policy-from-lumoauth) · [Tracing](#distributed-tracing-traceparent) · [Reports](#what-the-package-reports-to-lumoauth) · [Troubleshooting](#troubleshooting) · [Docs](https://docs.lumoauth.dev/mcp/)

</div>

---

```python
from fastmcp import FastMCP
from lumoauth_fastmcp import LumoAuthProvider

mcp = FastMCP("Invoices", auth=LumoAuthProvider())
```

Set `LUMOAUTH_ORG_ID`, `LUMOAUTH_MCP_SERVER_ID` and `LUMOAUTH_MCP_SERVER_KEY`, and that is the whole integration. [LumoAuth](https://lumoauth.dev) signs users in and issues the tokens. Your server checks each token and runs the tool.

With the server key, the same three lines also stop a revoked token within seconds, hide a tool whose definition changed, and apply the per-tool grants that you set in LumoAuth. See [The server key](#the-server-key).

<table>
<tr>
<td width="33%" valign="top">

**Standard discovery**<br>
MCP clients read one well-known address on your server to find LumoAuth. No custom handshakes.

</td>
<td width="33%" valign="top">

**Sign-in and consent**<br>
LumoAuth shows the sign-in and consent screens. Your server never handles a password.

</td>
<td width="33%" valign="top">

**Token checks on your server**<br>
Each request is checked locally: signature, issuer, audience, expiry and DPoP binding.

</td>
</tr>
<tr>
<td valign="top">

**The verified caller**<br>
`current_caller()` returns a person, an AI agent, or an agent that acts for a person.

</td>
<td valign="top">

**Rules per tool**<br>
Require a scope, a person or an agent capability with one argument.

</td>
<td valign="top">

**Policy in LumoAuth**<br>
Grant each tool to a person or an agent in LumoAuth. A change applies within 30 seconds, without a restart.

</td>
</tr>
<tr>
<td valign="top">

**Step-up approval (JIT)**<br>
Require human approval (`require_jit` / `ensure_jit`) before an agent can run a high-risk tool or touch a specific record. LumoAuth confirms the approval for the exact call.

</td>
<td valign="top">

**Token Vault for SaaS APIs**<br>
Fetch short-lived GitHub, Slack, or Jira tokens (`auth.vault_token(...)`) scoped automatically to the current caller.

</td>
<td valign="top">

**Trace correlation**<br>
Propagate W3C `traceparent` headers so every tool authorization and Vault call links to your agent trace in LumoAuth's audit log.

</td>
</tr>
<tr>
<td valign="top">

**A stop within seconds**<br>
After you suspend an agent or revoke a token, a tool call that changes state passes for 5 seconds at most.

</td>
<td valign="top">

**Tool pinning**<br>
A tool with a new or changed definition stays hidden until an administrator approves it.

</td>
<td valign="top">

**One server key**<br>
One environment value lets the server ask LumoAuth as itself. It needs no application and no client secret.

</td>
</tr>
</table>

## Quick start

You need Python 3.10 or later and a LumoAuth organization. [Create an organization](https://app.lumoauth.dev/register) if you do not have one yet.

### 1. Register your server

In the LumoAuth portal:

1. Open **AI Agents → MCP servers** and click **Register MCP server**.
2. Set **Server name** to `Invoices` and **Resource URI** to `http://localhost:8000/mcp`.
3. Click **Next** twice, then click **Register MCP server**.
4. The portal then opens the **Server key** page. It shows the line `export LUMOAUTH_MCP_SERVER_KEY=…` only once: copy it.
5. On the server's page, click **Edit**, then **Next**. Under **Scopes**, click **Use defaults**.
6. Click **Next**, then **Save changes**. Copy the **Server id** (`mcp_…`) from the top of the page.

The **Resource URI** is the exact URL that clients connect to. A token for one Resource URI does not work at another.

A newly registered server has **Per-tool grants** on, so the server key is part of the first run. Without the key, the server signs users in and rejects every tool call.

**Require DPoP sender-constrained tokens** is off for a new MCP server on every path: the portal wizard, the Get started page, the Admin API and the CLI. Switch it on when every client that connects sends DPoP proofs. Claude Code (tested with version 2.1.358) and the FastMCP client send none, so a server that requires DPoP refuses them. [MCP client compatibility](https://docs.lumoauth.dev/cli/mcp-client-compatibility) lists what is known about other clients.

### 2. Run the server

```bash
pip install lumoauth-fastmcp
```

Save this as `server.py`:

```python
from fastmcp import FastMCP
from lumoauth_fastmcp import LumoAuthProvider, current_caller

mcp = FastMCP("Invoices", auth=LumoAuthProvider())

@mcp.tool(annotations={"readOnlyHint": True})
def whoami() -> str:
    """Show who is calling."""
    return current_caller().sub

if __name__ == "__main__":
    mcp.run(transport="http", port=8000)
```

Start it with your organization's slug, and with the server id and the server key from step 1. The slug is the part after `/orgs/` in the portal's URL. For the third line, paste the line that you copied from the **Server key** page.

```bash
export LUMOAUTH_ORG_ID=acme
export LUMOAUTH_MCP_SERVER_ID=mcp_0123456789abcdef01234567
export LUMOAUTH_MCP_SERVER_KEY=lmsk_...
python server.py
```

For the EU region, also set `LUMOAUTH_URL=https://eu.app.lumoauth.dev`.

The server's log states in one line which protections are on:

```text
LumoAuth: server mcp_0123456789abcdef01234567 active; stop checks on (5 s / 60 s); tool pinning enforce (1 approved, 0 withheld); per-tool grants on; outcome reports on
```

To run without the key, switch **Per-tool grants** off on the MCP server's page. The server then signs users in and checks tokens, and the protections of [the server key](#the-server-key) are off.

### 3. Call it without a token

```console
$ curl -i http://localhost:8000/mcp
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer scope="mcp:read", resource_metadata="http://localhost:8000/.well-known/oauth-protected-resource/mcp"
```

Your server now rejects calls without a token. The `401` tells MCP clients where to find LumoAuth.

### 4. Sign in from a client

First, create an application for the client in the portal:

1. Open **Applications**, click **New application** and choose **Single-page or mobile app**.
2. Set **Application name** to `Local MCP client` and **Redirect URI** to `http://localhost:8765/callback`.
3. Click **Create application** and copy the **Client ID**.
4. On the **Configuration** tab, set **Scopes** to `openid profile email offline_access mcp:read`. Click **Save configuration**.

Next, allow the tool. With **Per-tool grants** on, a tool is denied until a rule or a grant allows it. Your server reported `whoami` when it started, so the tool is in the list on the MCP server's page. On that page, under **Per-tool grants**, set the rule for the kind `read` to **Everyone who can sign in**, or grant `whoami` to your user.

Then save this as `client.py`, with your client ID:

```python
import asyncio

from fastmcp import Client
from fastmcp.client.auth import OAuth

auth = OAuth(client_id="client_0123456789abcdef0123456789abcdef", callback_port=8765)

async def main():
    async with Client("http://localhost:8000/mcp", auth=auth) as client:
        result = await client.call_tool("whoami")
        print(result.data)

asyncio.run(main())
```

Run it in a second terminal:

```console
$ python client.py
01a18f7f-fe26-7f38-b46a-ac6bfabfbb78
```

Your browser opens on the LumoAuth sign-in page. After you sign in and approve, the script prints your user id. Your tool read that id from the verified token.

<details>
<summary><strong>Connect Claude Code instead</strong></summary>

<br>

Claude Code needs no application. It identifies itself with its [Client ID Metadata Document](https://docs.lumoauth.dev/mcp/client-id-metadata-documents), which LumoAuth reads when you sign in. This works while **Client ID metadata documents (CIMD)** is on for your organization, which is the default (**Security → Sign-in settings → Platform security**):

```bash
claude mcp add --transport http invoices http://localhost:8000/mcp

claude mcp login invoices
```

When your organization has CIMD off, use the application from above instead:

```bash
claude mcp add --transport http \
  --client-id client_0123456789abcdef0123456789abcdef \
  --callback-port 8765 \
  invoices http://localhost:8000/mcp

claude mcp login invoices
```

Your browser opens on the same sign-in page. Then `claude mcp list` shows the connection:

```console
invoices: http://localhost:8000/mcp (HTTP) - ✔ Connected
```

</details>

Other MCP clients connect the same way: with a metadata document, or with a client ID and a callback port. [Troubleshooting](#troubleshooting) explains the errors that you may see.

### Before you go to production

- Register a separate server with your public `https://` address. LumoAuth accepts plain `http://` only for `localhost`, `127.0.0.1` and `[::1]`.
- Under **Allowed clients**, choose **Only the clients I pick**.
- Switch on **Require DPoP sender-constrained tokens** if all your clients can send proofs. See [DPoP](#dpop).
- Read `LUMOAUTH_MCP_SERVER_KEY` from your secret store. Keep it secret: its holder can ask LumoAuth as this MCP server.
- Mark each tool that changes nothing with `annotations={"readOnlyHint": True}`. Every other tool gets the faster [stop check](#how-fast-a-stop-takes-effect).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/LumoAuth/mcp-fastmcp/main/assets/how-it-works-dark.svg">
    <img src="https://raw.githubusercontent.com/LumoAuth/mcp-fastmcp/main/assets/how-it-works.svg" alt="An MCP client calls your server without a token and gets a 401 that says where to sign in. The user signs in through LumoAuth, which issues a token for this server only. The client calls the tool with the token. Your server checks the token and runs the tool." width="720">
  </picture>
</p>

LumoAuth is the authorization server. It shows the consent screen and issues access tokens whose audience is your server's Resource URI. Your FastMCP server stays a resource server, and the provider gives it what the MCP specification asks of one:

- **Discovery.** The server publishes protected resource metadata at `/.well-known/oauth-protected-resource/...`. This document names your LumoAuth organization as the authorization server.
- **Challenges.** A request without a valid token gets `401` with a `WWW-Authenticate` header that points to that document. The challenge names the scopes that the registration advertises. It also states the real reason when a token is rejected: expired, wrong audience, replayed DPoP proof, and so on.
- **Outages.** When the signing keys cannot be read, no token is accepted. The answer is `503` `temporarily_unavailable`, and the cause is in your server's log.
- **Verification.** Tokens are verified locally: signature against the organization's keys, issuer, audience, expiry, `at+jwt` type, and no portal test tokens. A DPoP-bound token must arrive with the `DPoP` scheme and a fresh proof for this request.
- **Identity.** Tools get the verified caller: a user, an AI agent, or an agent acting for a user.

The provider reads the server's registration from LumoAuth at start-up and again every 60 seconds. The registration holds the Resource URI, the advertised scopes, and whether only DPoP-bound tokens are accepted. A change of the scopes or of **Require DPoP** applies within 60 seconds, without a restart. An argument that you pass to `LumoAuthProvider` still takes precedence over the registration.

When you switch the MCP server off in LumoAuth, the provider answers every request with `503` `server_disabled` until the server is active again. A changed Resource URI needs a restart at the new address.

Authentication applies to HTTP transports. A server that runs over stdio is started by the user's own MCP client and has no OAuth step.

## The server key

The server key lets your server ask LumoAuth as itself. Create it on the MCP server's page in the portal: open **Server key** and click **Create server key**. Then set it as `LUMOAUTH_MCP_SERVER_KEY`. LumoAuth shows the key once and keeps only its public part.

With the key, the three lines of the quick start get these protections:

| Protection | What it does |
| --- | --- |
| [Stop checks](#how-fast-a-stop-takes-effect) | LumoAuth confirms each token while it is in use, so a stop applies within seconds. |
| [Tool pinning](#tool-pinning) | A tool with a new or changed definition is hidden and rejected until an administrator approves it. |
| [Per-tool policy](#per-tool-policy-from-lumoauth) | The switch **Per-tool grants** on the registration turns the policy on and off. |
| Registration status | A server that you suspend in LumoAuth rejects every request within 60 seconds. |
| [Limits](#limits) | A call that would pass a limit of yours is rejected with LumoAuth's message and the time to try again. |
| Rejections in the audit log | Requests that your server rejects appear as counts in LumoAuth's audit log. |
| [Outcomes in the audit log](#what-the-package-reports-to-lumoauth) | LumoAuth records whether each tool call that it allowed ran, and whether it succeeded. |

None of these protections needs a line of code. The provider adds `auth.tool_policy()` to the FastMCP server by itself when a key is set. Write `middleware=[auth.tool_policy(...)]` only when you want to pass options.

Without a key, the server signs users in and checks tokens, and the protections above are off. Whether tools run then depends on the registration:

- **Per-tool grants** is off: every caller with a valid token may call every tool.
- **Per-tool grants** is on, which is the starting value of a new server: the registration needs the key. The server answers every tool call with `503` `server_not_configured`, also for a read-only tool. The answer and the server's log name the two ways out: set the key, or switch **Per-tool grants** off.
- An OAuth client of the server is selected on the registration, and the server has never used a key: the per-tool policy works with `middleware=[auth.tool_policy()]` and the client's credentials. See [Without a server key](#without-a-server-key).
- The server has used its key before: the registration needs the key from then on, whatever the other settings are. Remove the key on the **Server key** page to return to a set-up without one.

The package never sends the key. For each call to LumoAuth it signs a new short statement with the key. A statement expires after 60 seconds, and LumoAuth accepts it once.

The package sends a caller's token only to LumoAuth, which issued the token. The stop check sends the access token, and nothing else sends it. [Redeeming an approval](#one-approval-one-call) sends the JIT token of the approval, never the access token. No token goes to another address, and the package writes neither a token nor the key to a log.

The provider reads the key at start-up:

- A value that is not a server key stops the start-up. The error names the page with the key.
- A key that LumoAuth does not accept stops the start-up too.
- When LumoAuth cannot be reached at start-up, the server starts. It rejects tool calls until LumoAuth has answered, and it asks again after a few seconds.

To replace the key, click **Create server key** on the same page again and restart the server with the new key. The page states how long LumoAuth still accepts the earlier key.

## How fast a stop takes effect

A stop is one of these actions in LumoAuth: you suspend an agent, block a user, disable an application, revoke a token, or suspend the MCP server.

| Request | The stop applies after |
| --- | --- |
| A tool call that may change state | 5 seconds at most |
| The same call while LumoAuth cannot be reached | 30 seconds at most |
| A call of a read-only tool, a list, any other request | 60 seconds at most |
| Any request to a server without a server key | the token's expiry |

Without a server key, a token works until it expires. That is 10 minutes by default for a newly registered server, and 1 hour for servers registered earlier.

With a server key, the provider asks LumoAuth whether the token is still active before the request goes on. It reuses a positive answer for 5 seconds for a tool call that may change state. It reuses a positive answer for 60 seconds for every other request. A negative answer is final for that token: the caller gets `401` `invalid_token` with the text `The access token is no longer active`.

A tool call counts as read-only when both of these are true:

- The tool's definition says `readOnlyHint: true`.
- LumoAuth's kind for the tool is `read`, or LumoAuth holds no kind for the tool yet.

```python
@mcp.tool(annotations={"readOnlyHint": True})
def list_invoices() -> list[dict]: ...
```

Every other tool call gets the 5-second check. A tool with `readOnlyHint: true` gets it too when its [kind](#with-the-server-key) in LumoAuth is not `read`. So does a request whose JSON-RPC method the provider cannot read.

The registration can shorten the two intervals. It cannot make them longer. The check runs when a request arrives, so a response stream that is already open continues.

`LumoAuthProvider(stop_checks=False)` switches the checks off, and the server logs a warning at start-up. A stopped agent then keeps its access until its token expires.

### When LumoAuth cannot be reached

LumoAuth counts as unreachable after a network error, after 3 seconds without an answer, or after an answer with status `5xx` or `429`. An outage never turns a rejection into an allowance beyond the grace period below.

| What | During the outage |
| --- | --- |
| A list, a read-only tool, any request that changes nothing | Continues on the local verification of the token. |
| A tool call that may change state | Passes only when LumoAuth confirmed the same token at most 30 seconds earlier. After that the tool returns the error `LumoAuth cannot be reached, so this tool is refused. Try again shortly.` |
| A token that LumoAuth already reported as inactive | Stays rejected. |
| Tool pinning | The last known approvals stay in force. A new or changed tool stays hidden. |
| Per-tool grants | A decision that the provider cannot get is a rejection. Decisions from the last 30 seconds are reused. |
| The registration | The last answer stays in force, and the provider reads it again with a growing pause. |
| The signing keys | When they cannot be read, no token is accepted (`503` `temporarily_unavailable`). |

`outage_grace` (or `LUMOAUTH_MCP_OUTAGE_GRACE`) sets the 30 seconds, from `0` to `300`. With `0`, a tool call that may change state is rejected as soon as LumoAuth cannot be reached.

A request that the provider cannot read as one tool call gets `503` `temporarily_unavailable` in place of the tool error. A server that has not received its registration since start-up rejects every tool call and lists no tools.

## Tool pinning

The description and the schema of a tool tell the model how to use the tool. Tool pinning makes sure that clients receive only the definitions that an administrator approved. It needs the server key and no code.

1. At start-up the provider computes a hash of each tool definition, in the form that clients receive from `tools/list`. It reports the list to LumoAuth.
2. The first report becomes the baseline. Every tool in it is approved.
3. A tool that appears later is not approved, and neither is a tool whose definition changed. LumoAuth shows both in the section **Tools** of the MCP server's page. An administrator approves them there with **Approve this definition**, or all of them at once with **Approve all**.

The registration has one of two modes. You choose the mode in the section **Tools**:

| Mode | In the portal | A new or changed tool |
| --- | --- | --- |
| `enforce` | **Withhold it until an administrator approves it** | Is left out of `tools/list`. A call returns `Tool '…' is not approved yet: its definition is new or changed. An administrator approves it in LumoAuth.` |
| `record` | **Record changes only** | Is served as usual. LumoAuth records it for review. |

The server logs one warning for each tool that it withholds, with the reason and the address of the review page. A tool name that LumoAuth can grant has at most 80 bytes of UTF-8 and holds none of `/`, `:`, `#` and `*`. It also holds no control character, such as a line feed or a tab. A tool with another name is still reported, and the server logs one warning for it at start-up. The warning shows each control character of the name as a mark, for example `[U+000A]`. LumoAuth never approves or grants such a tool, so rename it. An approval applies within 60 seconds, without a restart. Only an administrator can approve a tool, in the portal or with the Admin API. The server key can report tools and cannot approve them.

The hash covers six members of the definition: `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations`. The provider computes it again whenever it serves the list and whenever a tool is called. A changed definition therefore never reaches a client under `enforce`, also when the change happens while the server runs.

Plan a release that changes a tool like this: deploy it, then approve the new definition on the server's page. While two versions of your server run side by side, only the approved definition of a changed tool is served.

One report holds up to 500 tools, and one definition up to 64 KiB. A tool beyond these limits is not approved, so `enforce` withholds it.

`tool_definition_hash` computes the same hash for a definition that you hold as a dictionary, for example in a test of your release:

```python
from lumoauth_fastmcp import tool_definition_hash

tool_definition_hash({"name": "refund", "description": "Refund an invoice.", "inputSchema": {"type": "object"}})
# 'sha256:…'
```

## Who is calling

`current_caller()` returns the verified claims of the current request as `lumoauth.verify.AccessTokenClaims`. This is the same object that `verify_access_token` in the LumoAuth Python SDK returns.

```python
from lumoauth_fastmcp import current_caller

@mcp.tool
def list_invoices() -> list[dict]:
    caller = current_caller()
    if caller.is_agent:
        log.info("agent %s", caller.agent_id)          # "agt_…"
    elif caller.is_delegated:
        log.info("agent %s for user %s", caller.actor, caller.sub)
    return invoices_for(caller.sub)
```

`current_caller()` returns `None` on transports without OAuth, such as stdio and in-memory clients.

| Property | Meaning |
| --- | --- |
| `caller.sub` | The user ID, or `agent_agt_…` for an autonomous agent |
| `caller.is_agent`, `caller.agent_id` | `True` for an AI agent, and its `agt_…` ID |
| `caller.is_delegated`, `caller.actor` | `True` when an agent acts on behalf of the user `caller.sub` |
| `caller.scopes`, `caller.capabilities` | Granted OAuth scopes and agent capabilities |
| `caller.is_dpop_bound`, `caller.dpop_thumbprint` | `True` when the token is bound to a DPoP key, and the key's JWK SHA-256 thumbprint (`cnf.jkt`, RFC 7638), else `None` |
| `caller.is_jit`, `caller.authorization_details` | `True` when the request carries an accepted JIT token, and the RFC 9396 details of both tokens of the request. An [approval rule](#how-clients-send-a-jit-token) reads the JIT token only. |
| `caller.traceparent`, `caller.trace_id` | The validated W3C `traceparent` header and 32-character trace ID of the request |

## Scopes and callers

Pass the checks to FastMCP's `auth=` argument or to `AuthMiddleware`:

```python
from fastmcp.server.middleware import AuthMiddleware
from lumoauth_fastmcp import require_agent, require_scopes, require_user

@mcp.tool(auth=require_scopes("invoices:refund"))
def refund(invoice_id: str) -> str: ...

@mcp.tool(auth=require_user())                       # people only, no agents
def change_bank_details(iban: str) -> str: ...

@mcp.tool(auth=require_agent("reminders:send"))   # agents with this capability
def send_reminder(invoice_id: str) -> str: ...
```

`require_user(allow_delegation=True)` also admits an agent that acts for a person.

Add a new scope in two places: the server's **Scopes**, and the **Scopes** of each application that may ask for it. The checks follow LumoAuth's rule: a granted scope that ends in `:*` (such as `invoices:*`) covers the scopes under it, such as `invoices:refund`. Every other scope compares exactly. Prefer narrow scopes, because the MCP security best practices list wildcard scopes as a common mistake.

A component-level check hides the component from callers who fail it. To get an `insufficient_scope` step-up instead, put the scope check in `AuthMiddleware`. The client can then ask the user for the missing scope.

```python
mcp = FastMCP(
    "Invoices",
    auth=LumoAuthProvider(),
    middleware=[AuthMiddleware(auth=require_scopes("invoices:read"))],
)
```

## Step-up approval for sensitive tools (JIT)

**Why it is useful:** Some tools—such as refunding an invoice, wiring money, or deleting a production database—are too risky for an AI agent to run with a standing token alone. With Just-in-Time (JIT) authorization (RFC 9396 Rich Authorization Requests), your tool requires a short-lived approval for that specific action or record. When an agent calls the tool without one, the server rejects the call with an `insufficient_authorization_details` hint telling the agent exactly what approval to ask a human for (for example, via Slack or mobile push).

The hint is one `authorization_details` object, the shape that `POST /jit/request` takes. The error carries it in `authorization_details_hint`, in the `Insufficient-Authorization-Details` value (base64 JSON) and in its text (`authorization_details_hint={…}`). When more than one approval is missing, the hint names the first one; the agent asks for it, calls again, and gets the next one.

### Guarding a tool with `require_jit` and `ensure_jit`

Use `require_jit()` on `@mcp.tool(auth=...)` for static action requirements, and `ensure_jit()` inside the tool body when the required `identifier` or `locations` depend on the runtime arguments passed to the tool:

```python
from lumoauth_fastmcp import ensure_jit, require_jit

# 1. Declarative check: hides the tool until the caller has a "payment_initiation" grant
@mcp.tool(auth=require_jit("payment_initiation", actions=["refund"]))
def refund(invoice_id: str) -> str:
    # 2. Argument-bound check: ensures the JIT approval covers THIS specific invoice_id
    ensure_jit("payment_initiation", actions=["refund"], identifier=invoice_id)
    return f"Refunded {invoice_id}"
```

In an `async def` tool, call `await ensure_jit_async(...)` with the same arguments. `ensure_jit` asks LumoAuth and blocks for up to 5 seconds, and the async form keeps the server free during that time.

### One approval, one call

A person approves one action, and the agent sends the approval as a JIT token in the `X-LumoAuth-Jit-Token` header. Before the tool runs, the package asks LumoAuth to redeem the approval for this exact call: the tool name and the arguments. The tool runs only after LumoAuth has confirmed. You write no code for this step. It applies to `require_jit`, `ensure_jit`, the `jit=` option and a tool with the effect `ask`.

LumoAuth rejects the redeem in these cases, and the tool does not run:

| What the MCP client reads | Why |
| --- | --- |
| `This approval was used already. Ask for a new approval.` | The approval allowed a number of uses, and they are spent. |
| `The approval is for another call: the arguments differ from the approved ones. Ask for a new approval for this call.` | The person approved one exact call, and this call has other arguments. |
| `This approval is no longer active. Ask for a new approval.` | The approval expired or was revoked. |
| `The approval does not cover this amount: …` | The amount of the call is above the approved amount, or the currency differs. |
| `The approval is for an amount, and this MCP server did not state the amount of the call. …` | The approval has an amount, and the tool has no `amount_of` (see below). |
| LumoAuth's own message about a limit | The call would pass one of your [limits](#limits). |
| `LumoAuth did not confirm the approval, so the tool was not run.` | LumoAuth gave no answer, or an answer that is not a confirmation. |

The first three messages end with the `authorization_details_hint`, so an agent can ask for a new approval at once. The package asks LumoAuth once for each call, with a timeout of 5 seconds. There is no grace period here. The tool does not run without a confirmation.

For an approval with an amount, name the amount of the call with `amount_of`. It is a function from the arguments of the call to an amount and a currency:

```python
def refund_amount(arguments: dict) -> dict:
    return {"amount": arguments["amount"], "currency": "USD"}

@mcp.tool(auth=require_jit("payment_initiation", actions=["refund"], amount_of=refund_amount))
def refund(invoice_id: str, amount: str) -> str:
    return f"Refunded {amount} for {invoice_id}"
```

Write the amount as a decimal string such as `"50.00"`. The package also accepts a number and writes it without an exponent. A value that is not an amount rejects the call before LumoAuth is asked. `ensure_jit` takes `amount_of` too, as a function or as the amount itself. `auth.tool_policy(amount_of={"refund": refund_amount})` sets it for a `jit=` rule and for a tool with the effect `ask`.

### When a tool calls another tool

A tool can call other tools of the server with `ctx.fastmcp.call_tool(name, arguments)`, and so can a search transform, a resource or a prompt. LumoAuth decides each of these calls as a call of the tool that runs, with its own arguments. The caller needs a grant for that tool, the tool's limits count, and its definition must be approved. An approval of the first call never covers the call inside it. For an inner tool that needs an approval, the agent needs an approval for that exact inner call.

- **Mounted servers.** A call that FastMCP passes on to a mounted server is still the same call. Its approval is redeemed once, for the tool name that the client sent. The `require_jit` checks of the mounted tool apply.
- **Proxied servers.** Behind `create_proxy(...)` the call is a request of its own, so `require_jit` in the proxied server rejects it. Name the rule on your server instead, with `auth.tool_policy(jit={...})`. The package removes the `X-LumoAuth-Jit-Token` header before FastMCP can pass it on. The package needs FastMCP 4.2.8 or later, because earlier releases pass the caller's `Authorization` header on to a remote server.
- **Background tasks.** `require_jit` and `jit=` redeem the approval before the task starts. `ensure_jit` inside a background task rejects, because the request with the approval is over.
- **Calls without the middleware.** `call_tool(..., run_middleware=False)` and `tool.run(...)` skip the policy. A `require_jit` check of another tool rejects such a call.
- **Tools behind a search transform** are not in the first tool list. With tool pinning under `enforce`, an administrator approves each of them after its first use.

Put `auth.tool_policy()` first when you name your own `middleware=[...]`, so that no other middleware answers a call before it.

### Keeping the tool visible for automatic agent step-up

If you want agents to see the tool in `tools/list` with their normal MCP token and receive the `insufficient_authorization_details` step-up hint when they call `tools/call`, either call `ensure_jit(...)` inside the tool body or configure `jit=` on `auth.tool_policy()`. With a server key you can also give the tool the effect `ask` in LumoAuth, which needs no code (see [Per-tool policy](#per-tool-policy-from-lumoauth)):

```python
auth = LumoAuthProvider()
mcp = FastMCP(
    "Invoices",
    auth=auth,
    middleware=[
        auth.tool_policy(
            jit={"refund": {"type": "payment_initiation", "actions": ["refund"]}}
        )
    ],
)
```

### How clients send a JIT token

The agent asks LumoAuth for the approval (`POST /jit/request`), a person approves it, and the agent gets the JIT token (`POST /jit/request/{id}/token`, `JITContext.get_token()` in the `lumoauth` package). It sends that token with its normal MCP access token, in the `X-LumoAuth-Jit-Token` header:

```http
Authorization: Bearer <MCP access token>
X-LumoAuth-Jit-Token: <JIT token>
```

`LumoAuthProvider` accepts the JIT token only when all of these are true:

- It is a JWT with `typ: JWT`, signed with a key of your organization (RS*, PS* or ES*).
- Its `iss` is your organization's issuer, and its `aud` is your organization's slug. Set `LUMOAUTH_ORG_ID` when you configure only the issuer of a custom domain.
- It has `jit: true` and has not expired.
- It belongs to the caller: its `sub` is the caller's `sub`, and the agent that it names (`permissions.agent_id`) is the caller's agent (`act.sub` of a delegated token, else `sub`).

Then its `permissions.authorization_details` are added to `current_caller().authorization_details`. A JIT token that fails a check is ignored. The JIT check of the tool then rejects the call, and its error ends with the reason, for example `The X-LumoAuth-Jit-Token header was not accepted: the JIT token has expired.`

The provider checks the token locally, and LumoAuth confirms the approval when the package [redeems it](#one-approval-one-call). LumoAuth can revoke an approval before it expires, for example when the agent completes its task. The redeem step then rejects the call. A JIT token expires after 15 minutes at most.

An approval is a just-in-time grant. It reaches your server only in the `X-LumoAuth-Jit-Token` header, and LumoAuth confirms it for each call. An MCP access token can carry `authorization_details` of its own, for example from a sign-in that asked for them. Those are a standing consent, and they do not satisfy an approval rule. `require_jit`, `ensure_jit`, the `jit=` option and a tool with the effect `ask` read the details of the JIT token only. A caller whose access token alone carries matching details gets the same `insufficient_authorization_details` answer as a caller without an approval.

`current_caller().authorization_details` still lists the details of both tokens, for checks of your own.

## Calling third-party APIs with Token Vault

**Why it is useful:** Most MCP tools exist to call an external API such as GitHub, Slack, Jira, Google Workspace, or Salesforce. Hardcoding a shared API key in your MCP server gives every user and agent the same privileges, while forwarding the caller's own OAuth token violates the MCP specification. LumoAuth's Token Vault holds encrypted refresh tokens in custody and mints short-lived outbound access tokens on demand.

### Fetching a token with `auth.vault_token()`

LumoAuth gives vault tokens to agents only. So your MCP server acts as an agent of your organization:

1. Open **AI Agents → Agents**, click **Register agent**, and choose the identity type **Client ID and secret**. Copy the agent's client ID (`agt_…`) and secret. For connections where each user links an account, switch on **May act on behalf of users**. Each user then allows this agent on their linked account.
2. On the connection, under **Agent access**, select this agent.
3. Give the server the agent's credentials, in one of these ways:
   - `LUMOAUTH_AGENT_CLIENT_ID` and `LUMOAUTH_AGENT_CLIENT_SECRET` (or `agent_client_id=` / `agent_client_secret=`): the provider asks for the agent's token and renews it before it expires. These are the same variables as in the `lumoauth` package.
   - `auth.vault(token_provider=...)`: a function that returns a current agent token, for example from your own `LumoAuthAgent`.
   - `LUMOAUTH_AGENT_TOKEN` (or `agent_token=`): a fixed credential, such as the agent's `agk_` API key. An access token in this variable stops working when it expires.

The server key and the server's own client (`LUMOAUTH_MCP_CLIENT_ID`) cannot fetch vault tokens. A token narrowed with `scope` cannot either: the provider asks for the agent's token without `scope`.

Then call `auth.vault_token(connection_id)` inside your tool:

```python
import requests
from fastmcp import FastMCP
from lumoauth_fastmcp import LumoAuthProvider

auth = LumoAuthProvider()
mcp = FastMCP("Engineering", auth=auth)

@mcp.tool
def create_github_issue(repo: str, title: str) -> dict:
    # Fetches a short-lived GitHub token from LumoAuth's Token Vault
    gh_token = auth.vault_token("conn_github_prod")

    response = requests.post(
        f"https://api.github.com/repos/{repo}/issues",
        headers={**gh_token.headers(), "Accept": "application/vnd.github+json"},
        json={"title": title},
        timeout=10,
    )
    response.raise_for_status()
    return response.json()
```

### Automatic user delegation

`auth.vault_token()` inspects `current_caller()` automatically:
- **Person or delegated agent (`not caller.is_agent` or `caller.is_delegated`):** Passes `{"user_id": caller.sub}` to LumoAuth so the tool acts with that specific user's connected account.
- **Autonomous agent (`caller.is_agent` without delegation):** Requests the agent's own connection token.
- **Explicit override:** Pass `auth.vault_token("conn_github_prod", user_id="...")` to request a specific user's grant.

Returned `VaultToken` objects are kept in memory for 60 seconds at most, and never after 30 seconds before `expires_at`. Several calls of `vault_token()` in one turn then need one request. A connection that you revoke in LumoAuth stops working on your server within 60 seconds. `auth.vault(cache_ttl=...)` sets a shorter time, and `cache_ttl=0` keeps no token.

`str()` and `repr()` of a `VaultToken` leave the token out, so that it cannot reach a log by accident. Use `gh_token.headers()` or `gh_token.access_token`.

## Per-tool policy from LumoAuth

A valid token proves that the caller may reach the server. The per-tool policy also asks LumoAuth about each tool. It hides the tools that a caller may not run, and it rejects calls to them.

The server asks as itself. It never forwards the caller's token to another service, which the MCP specification forbids.

### With the server key

The policy follows one switch: **Per-tool grants** on the MCP server's page in the portal. You change no code and restart nothing. The provider applies a change of the switch within 60 seconds.

With the switch off, every caller with a valid token may call every approved tool. With the switch on, LumoAuth gives each tool one of four effects. The effect comes from the tool's kind and from the rule for that kind on the server's page.

| Effect | What happens to a call |
| --- | --- |
| `everyone` | Allowed for every caller with a valid token. |
| `grant` | Allowed when LumoAuth holds a grant for this caller and this tool. |
| `ask` | An agent needs a person's approval for the tool. A person who calls directly needs a grant. |
| `block` | Rejected, and the tool is left out of `tools/list`. |

LumoAuth sorts every tool into one of six kinds:

| Kind | Which tools |
| --- | --- |
| `read` | Tools that only read |
| `write` | Tools that create or change data |
| `execute` | Tools that run code or commands, and tools that are not recognised |
| `external` | Tools that send data out or act toward other people and systems |
| `destructive` | Tools that delete data or cannot be undone |
| `admin` | Tools that change settings, permissions or credentials |

LumoAuth suggests the kind from the tool's name and its annotations when an administrator approves the definition. A tool gets the kind `read` only when its definition says `readOnlyHint: true`. A definition with `destructiveHint: true` always gives the kind `destructive`. An administrator can set the kind of a tool in the portal.

The kinds `execute`, `external` and `admin` use the rule for `write` until an administrator gives them their own rule.

The effect `ask` works on every plan. On the Business plan, which includes separation of duties for agent approvals, a person other than the agent's owner approves each call. On the Developer and Pro plans the owner of the agent may also decide a call, and needs the permission `jit.approve` for it. A call that waits for a person counts as one of the requests that the plan includes each month. See [Approval of MCP tool calls by the owner](https://docs.lumoauth.dev/agents/jit#owner-approval).

A later version of LumoAuth may add a kind or an effect. This version of the package reads an unknown kind as `execute` and an unknown effect as `block`.

**A tool without a rule is denied until you grant it.** You grant tools to agents and to people on the MCP server's page, from the list of tools that the server reported.

An agent that calls an `ask` tool without an approval gets the same `insufficient_authorization_details` error as with [`require_jit`](#step-up-approval-for-sensitive-tools-jit). The hint names the approval to request: type `mcp_tool`, the tool's name as the action, and the server's Resource URI as the location. The agent sends the approval in the `X-LumoAuth-Jit-Token` header and calls again.

To pass options, name the middleware yourself. The provider then adds no second one:

```python
auth = LumoAuthProvider()
mcp = FastMCP("Invoices", auth=auth, middleware=[auth.tool_policy(delegated_calls="both")])
```

`tool_policy(force=True)` asks LumoAuth about every tool, whatever the switch says. Use it when your code must never run a tool without a decision from LumoAuth.

### Limits

You set limits in LumoAuth, for example a number of calls of a tool in an hour. LumoAuth counts each call when the package asks for the decision. A call that would pass a limit is rejected, and the MCP client reads LumoAuth's message and the time to try again:

```text
The limit of 3 refunds per hour is reached. Try again in 42 seconds.
```

The tool stays in `tools/list`, because the caller may run it again later. The package asks LumoAuth again on the next call, so a limit that has freed up applies at once. Limits need the server key.

In your own code, the error is a `ToolRefusedError` with `reason`, `retry_after` (seconds) and `limit_id`.

### Without a server key

A server without a key can use an OAuth client of its own instead. Select the client on the registration (step 3 below) before you switch **Per-tool grants** on. The policy is then on because the middleware is in your code, and every tool is denied until you grant it:

```python
auth = LumoAuthProvider()
mcp = FastMCP("Invoices", auth=auth, middleware=[auth.tool_policy()])
```

Set it up once:

1. **Create the server's own application.** Open **Applications**, click **New application** and choose **Machine to machine**. Copy the **Client ID** and the **Client secret**, which is shown only once.
2. **Allow the scope.** On the application's **Configuration** tab, set **Scopes** to `mcp:authorize`. Click **Save configuration**.
3. **Connect it to the MCP server.** Edit the server. In the step **Who may connect and how**, under **Per-tool grants**, open **Earlier set-up: an OAuth client instead of the server key** and select the application.
4. **Give the server its credentials**, then restart it:

   ```bash
   export LUMOAUTH_MCP_CLIENT_ID=...
   export LUMOAUTH_MCP_CLIENT_SECRET=...
   ```

5. **Grant access.** Grant tools to agents and to people on the MCP server's page. A grant is a relationship, so you can also add it under **Relationships**, in **Tuples**. The namespaces and the relation `invoke` exist already:

   | To grant | Object namespace | Object ID | Relation | Subject |
   |---|---|---|---|---|
   | Every tool on the server | `mcp_server` | `mcp_0123456789abcdef01234567` | `invoke` | `user` and the user's id |
   | One tool | `mcp_tool` | `mcp_0123456789abcdef01234567/refund` | `invoke` | `agent` and the agent's id |

When both the key and the client credentials are set, the provider uses the key. The policy then follows the switch on the registration. Pass `force=True` to keep it on in every case.

### For both set-ups

When an agent acts for a person, LumoAuth is asked about **the agent**, because the agent makes the call. What the person allows is in the scopes of the token. Use `tool_policy(delegated_calls="both")` to need a grant for the agent and for the person, or `"subject"` to check the person only. With the server key, the question to LumoAuth also names the other party: the person for whom the agent acts, or the agent that calls for the person. The audit entry and the limits of both then apply.

A decision is reused for 30 seconds at most (`tool_policy(cache_ttl=...)`), so a changed grant takes effect within that time. LumoAuth can shorten this time for a tool. For a tool that a limit counts, the package asks LumoAuth on every call. When LumoAuth cannot be reached, the tool is rejected.

## Distributed tracing (`traceparent`)

**Why it is useful:** When an AI agent runs a multi-step workflow traced in Langfuse, LangSmith, Arize, or OpenTelemetry, you want to link each trace span to the exact tool authorization and Token Vault events in LumoAuth's audit log.

**How it works:** When an MCP request arrives with a W3C `traceparent` HTTP header (`00-<trace-id>-<span-id>-<flags>`):
1. `lumoauth-fastmcp` validates the header and exposes it on `current_caller().traceparent` and `current_caller().trace_id` (or via `current_traceparent()` and `current_trace_id()`).
2. Every call to LumoAuth that the request causes carries a `traceparent` with the same trace ID and a span ID of your server. These calls are the stop check, the decision for a tool, the question for a tool list, the redeem of an approval, and `auth.vault_token()`. LumoAuth records the trace ID on its audit entries for them.

A request without a valid `traceparent` starts a trace in your server, so LumoAuth's entries for one MCP request always share one trace ID. The calls that the package makes on a timer carry no trace context.

```python
from lumoauth_fastmcp import current_trace_id

@mcp.tool
def refund(invoice_id: str) -> str:
    log.info("Refunding %s in trace %s", invoice_id, current_trace_id())
    ...
```

## What the package reports to LumoAuth

With a server key, the package sends two kinds of reports to LumoAuth. Both go to your own organization and to no one else. The first kind appears in the audit log, and the second kind in the action records.

The first kind is a count of the requests that your server rejected. A count holds a reason, a number and, for a tool of your server, the tool's name.

The second kind is the outcome of a tool call that LumoAuth allowed. LumoAuth gave the decision an ID, and the report states what became of the call. A report holds these members and no others:

| Member | Content |
| --- | --- |
| `action_id` | The ID that LumoAuth gave to its decision for the call. |
| `tool` | The tool's name. |
| `outcome` | `succeeded`, `failed` (the tool raised an error or returned one) or `not_run` (a later check rejected the call). A call that starts a background task has no report. |
| `duration_ms` | How long the tool ran, in milliseconds. Absent for `not_run`. |
| `error_code` | A short class of the failure, such as `exception`, `tool_error`, `timeout` or `approval_used`. |
| `traceparent` | The trace context of the call. |

The package never sends the arguments of a call, the result of a tool or the text of an error. It sends no report for a call that LumoAuth was not asked about, for example a tool with the effect `everyone`.

LumoAuth keeps one report for each of its decisions. The package reuses an allowed answer for a short time, so a later call within that time has no decision of its own, and its report is not stored.

Reports never delay a tool call and never fail one. They are sent in the background: after 5 seconds at the latest, in batches of at most 100, and once more when the server stops. A batch that LumoAuth does not accept is sent a second time and then dropped.

To switch the outcome reports off, pass `LumoAuthProvider(report_outcomes=False)` or set `LUMOAUTH_MCP_REPORT_OUTCOMES=0`. The counts of rejected requests stay on.

## DPoP

DPoP ties a token to the client's key, so a stolen copy cannot be replayed. Switch on **Require DPoP sender-constrained tokens** when all your clients can send proofs. Agents built on the LumoAuth JavaScript, Python and Go SDKs can do so. Claude Code (tested with version 2.1.358) and the FastMCP client cannot. [MCP client compatibility](https://docs.lumoauth.dev/cli/mcp-client-compatibility) lists what is known about other clients.

With the switch on, the server accepts only DPoP-bound tokens and challenges with the `DPoP` scheme. Bound tokens are checked on every server, whatever the switch says.

Proof ids are stored per process to stop replays. With several workers, pass a shared store:

```python
LumoAuthProvider(replay_cache=MyRedisReplayCache())
```

The store has one method, `check_and_add(key, ttl)`. It returns `True` for a key that it already holds, which means a replay. Otherwise it stores the key for `ttl` seconds and returns `False`.

The proof's `htu` must equal the URL that the client called. The provider builds that URL from the origin of the Resource URI and the request path. This suits a TLS-terminating proxy that keeps paths. For a proxy that rewrites paths, pass `request_url=`.

## Configuration

Every argument is optional and falls back to an environment variable.

| Argument | Environment variable | Default |
| --- | --- | --- |
| `org_id` | `LUMOAUTH_ORG_ID` | required unless `issuer` is set |
| `server_id` | `LUMOAUTH_MCP_SERVER_ID` | none; without it pass `resource` |
| `resource` | `LUMOAUTH_MCP_RESOURCE` | from the registration |
| `lumoauth_url` | `LUMOAUTH_URL` | `https://app.lumoauth.dev` |
| `issuer` | `LUMOAUTH_ISSUER` | `{lumoauth_url}/orgs/{org_id}/api/v1` (set it for a custom domain) |
| `server_key` | `LUMOAUTH_MCP_SERVER_KEY` | none; with it the stop checks, tool pinning and the switch for per-tool grants are on |
| `stop_checks` | | `True` with a server key; `False` switches the stop checks off |
| `outage_grace` | `LUMOAUTH_MCP_OUTAGE_GRACE` | `30` seconds, from `0` to `300`: how long a confirmed token may still run state-changing tools while LumoAuth cannot be reached |
| `report_outcomes` | `LUMOAUTH_MCP_REPORT_OUTCOMES` | `True` with a server key; `False` or `0` switches the [outcome reports](#what-the-package-reports-to-lumoauth) off |
| `client_id`, `client_secret` | `LUMOAUTH_MCP_CLIENT_ID`, `LUMOAUTH_MCP_CLIENT_SECRET` | the server's own client, for `tool_policy()` without a server key |
| `agent_client_id`, `agent_client_secret` | `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET` | the agent that the server acts as for `vault_token()`; its token is renewed |
| `agent_token` | `LUMOAUTH_AGENT_TOKEN` | a fixed agent credential (`agk_` key) for `vault_token()` |
| `base_url` | | origin of the Resource URI |
| `required_scopes` | | none |
| `scopes_supported` | | the registration's basic scopes, read again every 60 seconds |
| `require_dpop` | | the registration's **Require DPoP** switch, read again every 60 seconds |
| `registration` | | read from LumoAuth; a document that you pass is not read again without a server key |
| `runtime_transport` | | for tests: a function that takes the place of the HTTP calls made with the server key and of the redeem call |
| `authorization_server_metadata` | | `True`: also serve LumoAuth's metadata at `/.well-known/oauth-authorization-server` for older clients |

The earlier names `AGENT_CLIENT_ID` and `AGENT_CLIENT_SECRET` still work. The provider reads them when the `LUMOAUTH_` name is unset or empty. When both names are set with different values, the provider uses the `LUMOAUTH_` name. It then logs one warning that names both variables and shows no value.

`auth.tool_policy()` takes these options:

| Option | Default | Meaning |
| --- | --- | --- |
| `force` | `False` | With a server key: ask LumoAuth about every tool, whatever the switch **Per-tool grants** says. |
| `delegated_calls` | `"agent"` | Whom LumoAuth is asked about when an agent acts for a person: `"agent"`, `"subject"` or `"both"`. |
| `cache_ttl` | `30` | Seconds for which a decision is reused at most. LumoAuth can shorten the time for a tool. |
| `filter_list` | `True` | Hide the tools that the caller may not run from `tools/list`. |
| `jit` | none | Approvals that single tools need, by tool name. |
| `amount_of` | none | For approvals with an amount: a function per tool name that returns the amount and the currency of a call. |

## Troubleshooting

| What you see | Why | What to do |
| --- | --- | --- |
| `LumoAuthProvider needs the organization` at start-up | `LUMOAUTH_ORG_ID` is not set. | Export it in the terminal that runs the server. |
| `LumoAuth has no active MCP server` at start-up | The server id or the organization slug is wrong. | Copy both again from the portal. |
| `Protected resource … does not match expected …` | The client connects to a URL that differs from the Resource URI. `localhost` and `127.0.0.1` count as different. | Use the Resource URI exactly. FastMCP's start-up banner prints `127.0.0.1`, which is not what you registered. |
| `invalid_dpop_proof` or `DPoP proof required` | **Require DPoP** is on and the client sends no proof. | Switch it off in the registration. The server follows within 60 seconds. |
| `invalid_scope` … `not allowed for this client` | The application does not allow a scope that the client asks for. | Add the scope to the application's **Scopes**. Many clients add `offline_access` on their own. |
| `Invalid Redirect URL` on a LumoAuth page | The client's redirect URI is not registered. A public application accepts a changing port on `127.0.0.1`, `[::1]` and `http://localhost`; a confidential application needs the exact port on `localhost`. | Register the URI without a port (for example `http://localhost/callback`) on a public application, or give the client a fixed callback port. |
| `Dynamic client registration is not enabled` | The client tried to register itself, which is off by default. | Give the client a client ID, as in [step 4](#4-sign-in-from-a-client). |
| The list of tools is empty | The per-tool policy is on and the caller has no grant. With a server key, tool pinning may also withhold the tools, or LumoAuth has not answered since start-up. | Read the server's log, then see [Per-tool policy](#per-tool-policy-from-lumoauth) and [Tool pinning](#tool-pinning). |
| A registration change has no effect yet | The provider reads the registration again every 60 seconds. Clients may keep the metadata document for 5 minutes. | Wait. Only a changed Resource URI needs a restart, at the new address. |
| `LUMOAUTH_MCP_SERVER_KEY is not a server key` at start-up | The value is cut off, or it is another credential. | Paste the whole key. LumoAuth shows a key only once, so create a new one with **Create server key** if you no longer have it. |
| `LumoAuth did not accept LUMOAUTH_MCP_SERVER_KEY` at start-up | The key belongs to another MCP server, the key was replaced or removed, or the machine's clock is wrong. | Check `LUMOAUTH_MCP_SERVER_ID` and the clock, or create a new key. |
| `Tool '…' is not approved yet` | [Tool pinning](#tool-pinning) withholds a new or changed definition. | On the MCP server's page, under **Tools**, click **Approve this definition**. The server's log has the address. |
| `LumoAuth cannot be reached, so this tool is refused` | The stop check got no answer from LumoAuth. | Try again. See [When LumoAuth cannot be reached](#when-lumoauth-cannot-be-reached). |
| `401` with `The access token is no longer active` | The agent, the user, the application or the token was stopped in LumoAuth. | Reactivate the agent, the user or the application in LumoAuth, then sign in again. |
| `503` `server_disabled` | The MCP server is inactive or suspended in LumoAuth. | Activate it. The server follows within 60 seconds. |
| `503` `server_not_configured` with `This MCP server's registration needs its server key` | **Per-tool grants** is on, which is the starting value of a new server, and the server has no key. | Set `LUMOAUTH_MCP_SERVER_KEY` and restart the server, or switch **Per-tool grants** off on the MCP server's page. |
| `503` `server_not_configured` with `This MCP server is not fully configured` | LumoAuth no longer accepts the server key, or the package cannot add its middleware. The server's log names the cause. | For the key, click **Create server key** on the **Server key** page and restart the server with the new key. For the middleware, see the next row. |
| `LumoAuth cannot find the FastMCP server behind this app` at start-up | The app was not made by `FastMCP.http_app()`, so the package cannot add tool pinning and the per-tool policy. | Put `auth.tool_policy()` first in `middleware=[...]` of `FastMCP(...)`. |
| `… is empty. Leave it out when there is none.` at start-up | An option such as `client_secret=""` has no value. | Leave the option out, or pass the value. |
| `… holds a line break, another control character …` at start-up | The credential was read with an extra character, often the line break at the end of a file. | Remove the character, for example with `.strip()`. |
| `This approval was used already` or `The approval is for another call` | LumoAuth [redeems an approval](#one-approval-one-call) for one exact call, as often as the approval allows. | The agent asks for a new approval. The message ends with the hint for that request. |
| `LumoAuth did not confirm the approval, so the tool was not run.` | The redeem step got no confirmation from LumoAuth within 5 seconds. | Try again. If it stays, read the server's log and check that the server reaches LumoAuth. |
| `The approval is for an amount, and this MCP server did not state the amount of the call` | The approval has an amount, and the tool names none. | Add `amount_of=` to the tool's `require_jit`, `ensure_jit` or `tool_policy`. See [One approval, one call](#one-approval-one-call). |
| A message about a limit, ending in `Try again in … seconds.` | The call would pass a [limit](#limits) that you set in LumoAuth. | Wait for the time in the message, or change the limit in LumoAuth. |
| `Authorization failed for tool '…': LumoAuth policy does not allow this caller` | **Per-tool grants** is on, and no rule and no grant allows the tool for this caller. | Grant the tool on the MCP server's page, or tick a rule there. A grant applies within 30 seconds. |

## Standards

| Plain name | Standard |
| --- | --- |
| Protected resource metadata | RFC 9728 |
| Resource indicators | RFC 8707 |
| DPoP | RFC 9449 |
| JWT access tokens (`at+jwt`) | RFC 9068 |
| Rich Authorization Requests (JIT step-up) | RFC 9396 |
| Distributed Trace Context (`traceparent`) | W3C Trace Context |
| Model Context Protocol authorization | MCP Authorization specification |

The [MCP documentation](https://docs.lumoauth.dev/mcp/) explains how LumoAuth uses each one.

## Requirements

Python 3.10 or later. The package installs FastMCP 4 (4.2.8 or later) and the LumoAuth Python SDK 1.6 or later with its `verify` extra.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest
```

## License

Apache-2.0
