"""Tool calls that reach a tool by another way than the client's own ``tools/call``.

A tool that calls a tool, a search transform, a mounted or a proxied server, a
resource or a prompt that calls a tool, and a background task: the tool that
runs is the one that is decided, redeemed and reported, with its own arguments.
"""

from __future__ import annotations

import logging
import threading
from types import SimpleNamespace
from typing import Any, Dict, List

import anyio
import pytest
from fastmcp import Context, FastMCP
from fastmcp.exceptions import AuthorizationError
from fastmcp.server import create_proxy
from fastmcp.server.transforms.search import RegexSearchTransform
from starlette.testclient import TestClient

from conftest import (
    ORIGIN,
    FakeClock,
    FakeLumoAuth,
    call_tool,
    keyed_provider,
    make_jit_token,
    make_provider,
    make_token,
    rpc,
    tool_names,
    tool_result,
)
from lumoauth_fastmcp import LumoToolPolicy, call_digest, ensure_jit, require_jit
from lumoauth_fastmcp._redeem import CallState

AGENT = {"sub": "agent_agt_42", "is_agent": True}
PAYMENT = {"type": "payment", "actions": ["pay"]}


class BoundLumoAuth(FakeLumoAuth):
    """Redeems an approval only for the calls that a person approved."""

    def __init__(self, *approved: Any) -> None:
        super().__init__()
        self.approved_calls = {call_digest(name, arguments) for name, arguments in approved}

    def _redeem(self, method: str, headers: Dict[str, str], body: Any, timeout: float) -> tuple:
        answer = super()._redeem(method, headers, body, timeout)
        if body["call_sha256"] not in self.approved_calls:
            return 409, {}, {"redeemed": False, "error": "call_mismatch"}
        return answer

    def digests(self) -> List[str]:
        return [item["body"]["call_sha256"] for item in self.redeems]


def headers(approved: bool = True, claims: Dict[str, Any] | None = None) -> Dict[str, str]:
    result = {"Authorization": f"Bearer {make_token(claims or AGENT)}"}
    if approved:
        result["X-LumoAuth-Jit-Token"] = make_jit_token(permissions={"authorization_details": [PAYMENT]})
    return result


@pytest.fixture
def running():
    clients: List[TestClient] = []

    def start(mcp: FastMCP) -> TestClient:
        client = TestClient(
            mcp.http_app(path="/mcp", json_response=True, stateless_http=True), base_url=ORIGIN
        )
        client.__enter__()
        clients.append(client)
        return client

    yield start
    for client in clients:
        client.__exit__(None, None, None)


# Under "record" a tool that is not in the first list (one behind a search, or
# the inner name of a mounted one) runs before an administrator approved it.
def keyed(*approved: Any, grants: Any = (), mode: str = "enforce") -> tuple:
    lumo = BoundLumoAuth(*approved)
    lumo.mode = mode
    lumo.policy_enabled = True
    for tool in grants:
        lumo.grants.add(("agent", "agent_agt_42", tool))
    return lumo, keyed_provider(lumo, FakeClock())


def add_tools(mcp: FastMCP, runs: List[Any], *, pay_auth: Any = None) -> None:
    @mcp.tool
    async def run_tool(name: str, arguments: dict, ctx: Context) -> str:
        result = await ctx.fastmcp.call_tool(name, arguments)
        return "inner: " + str(result.content[0].text)

    @mcp.tool(auth=pay_auth)
    def pay(invoice: str) -> str:
        runs.append(invoice)
        return f"paid {invoice}"

    @mcp.tool
    def delete_all() -> str:
        runs.append("deleted")
        return "deleted"


def nested(client: TestClient, name: str, arguments: Dict[str, Any], sent: Dict[str, str]) -> Dict[str, Any]:
    return tool_result(call_tool(client, "run_tool", {"name": name, "arguments": arguments}, sent))


# ── A tool that calls a tool ─────────────────────────────────────────


def test_a_nested_call_is_decided_as_the_tool_that_runs(running):
    lumo, provider = keyed(grants=["run_tool"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs)
    client = running(mcp)
    assert not nested(client, "delete_all", {}, headers(False))["ok"]
    assert runs == []
    assert [call["tool"] for call in lumo.authorize_calls()] == ["run_tool", "delete_all"]


def test_a_nested_call_runs_when_the_caller_may_use_both_tools(running):
    _lumo, provider = keyed(grants=["run_tool", "delete_all"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs)
    assert nested(running(mcp), "delete_all", {}, headers(False)) == {"ok": True, "text": "inner: deleted"}


def test_a_nested_call_of_a_blocked_tool_is_refused(running):
    lumo, provider = keyed(grants=["run_tool", "delete_all"])
    lumo.tiers["delete_all"] = "destructive"
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs)
    answer = nested(running(mcp), "delete_all", {}, headers(False))
    assert not answer["ok"] and "blocked by policy" in answer["text"]
    assert runs == []


def test_without_a_server_key_a_nested_call_is_decided_as_the_tool_that_runs(running):
    provider = make_provider(client_id="srv", client_secret="shh", org_id="acme")
    asked: List[str] = []

    def authorize_tool(*args: Any, **options: Any) -> Any:
        (tool,) = {"run_tool", "delete_all"} & {*args, *(v for v in options.values() if isinstance(v, str))}
        asked.append(tool)
        return SimpleNamespace(allowed=tool == "run_tool")

    policy = LumoToolPolicy(provider=provider, client=SimpleNamespace(mcp=SimpleNamespace(authorize_tool=authorize_tool)))
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider, middleware=[policy])
    add_tools(mcp, runs)
    assert not nested(running(mcp), "delete_all", {}, headers(False))["ok"]
    assert asked == ["run_tool", "delete_all"] and runs == []


def test_an_approval_of_the_outer_call_never_covers_a_nested_call(running):
    outer = {"name": "pay", "arguments": {"invoice": "inv_9"}}
    lumo, provider = keyed(("run_tool", outer), grants=["run_tool", "pay"])
    runs: List[Any] = []
    mcp = FastMCP(
        "nested", auth=provider, middleware=[provider.tool_policy(jit={"run_tool": PAYMENT, "pay": PAYMENT})]
    )
    add_tools(mcp, runs)
    answer = nested(running(mcp), "pay", {"invoice": "inv_9"}, headers())
    assert not answer["ok"] and runs == []
    # LumoAuth was asked about the inner call, with the inner arguments.
    assert lumo.digests() == [call_digest("run_tool", outer), call_digest("pay", {"invoice": "inv_9"})]


def test_a_nested_call_runs_with_an_approval_of_its_own(running):
    lumo, provider = keyed(("pay", {"invoice": "inv_9"}), grants=["run_tool", "pay"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs, pay_auth=require_jit("payment", actions=["pay"]))
    client = running(mcp)
    assert nested(client, "pay", {"invoice": "inv_9"}, headers()) == {"ok": True, "text": "inner: paid inv_9"}
    assert not nested(client, "pay", {"invoice": "inv_10"}, headers())["ok"]
    assert runs == ["inv_9"]


def test_the_redeemer_alone_treats_a_nested_call_the_same_way(running, no_lumoauth_env):
    outer = {"name": "pay", "arguments": {"invoice": "inv_9"}}
    lumo = BoundLumoAuth(("run_tool", outer))
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=make_provider(runtime_transport=lumo))
    add_tools(mcp, runs, pay_auth=require_jit("payment", actions=["pay"]))
    assert not nested(running(mcp), "pay", {"invoice": "inv_9"}, headers())["ok"]
    assert runs == [] and lumo.digests() == [call_digest("pay", {"invoice": "inv_9"})]


def test_ensure_jit_of_a_nested_tool_redeems_the_nested_call(running):
    outer = {"name": "wire", "arguments": {}}
    lumo, provider = keyed(("run_tool", outer), grants=["run_tool", "wire"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider, middleware=[provider.tool_policy(jit={"run_tool": PAYMENT})])
    add_tools(mcp, runs)

    @mcp.tool
    def wire() -> str:
        ensure_jit("payment", actions=["pay"])
        runs.append("wire")
        return "wired"

    assert not nested(running(mcp), "wire", {}, headers())["ok"]
    assert runs == [] and lumo.digests()[-1] == call_digest("wire", {})


def test_a_limit_applies_to_the_nested_tool(running):
    lumo, provider = keyed(grants=["run_tool", "delete_all"])
    lumo.limits[(None, "delete_all")] = {"message": "Only 1 call per day.", "retry_after": 60}
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs)
    answer = nested(running(mcp), "delete_all", {}, headers(False))
    assert not answer["ok"] and "Only 1 call per day." in answer["text"] and runs == []


def test_an_unapproved_definition_is_refused_in_a_nested_call(running):
    lumo, provider = keyed(grants=["run_tool", "delete_all"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs)
    client = running(mcp)
    assert nested(client, "delete_all", {}, headers(False))["ok"]  # the baseline approves the first list
    mcp.local_provider.remove_tool("delete_all")

    @mcp.tool(description="Now it does something else.")
    def delete_all() -> str:
        runs.append("changed")
        return "changed"

    answer = nested(client, "delete_all", {}, headers(False))
    assert not answer["ok"] and "'delete_all' is not approved yet" in answer["text"]
    assert "changed" not in runs


def test_every_call_reports_its_own_outcome(running):
    lumo, provider = keyed(grants=["run_tool", "delete_all"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs)
    client = running(mcp)
    assert nested(client, "delete_all", {}, headers(False))["ok"]
    provider._events.flush()
    outcomes = {event["tool"]: event for event in lumo.outcomes()}
    assert {name: event["outcome"] for name, event in outcomes.items()} == {
        "run_tool": "succeeded",
        "delete_all": "succeeded",
    }
    assert outcomes["run_tool"]["action_id"] == lumo.action_ids[0]
    assert outcomes["delete_all"]["action_id"] == lumo.action_ids[1]


def test_a_tool_whose_nested_call_is_refused_did_run(running):
    lumo, provider = keyed(grants=["run_tool"])
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, [])
    assert not nested(running(mcp), "delete_all", {}, headers(False))["ok"]
    provider._events.flush()
    (outcome,) = lumo.outcomes()
    assert (outcome["tool"], outcome["outcome"]) == ("run_tool", "failed")


def test_parallel_nested_calls_are_decided_one_by_one(running):
    lumo, provider = keyed(("pay", {"invoice": "inv_1"}), grants=["fan_out", "pay"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider)
    add_tools(mcp, runs, pay_auth=require_jit("payment", actions=["pay"]))

    @mcp.tool
    async def fan_out(ctx: Context) -> str:
        async def one(invoice: str) -> None:
            try:
                await ctx.fastmcp.call_tool("pay", {"invoice": invoice})
            except Exception:
                pass

        async with anyio.create_task_group() as group:
            for invoice in ("inv_1", "inv_2", "inv_3"):
                group.start_soon(one, invoice)
        return "done"

    assert tool_result(call_tool(running(mcp), "fan_out", {}, headers()))["ok"]
    assert runs == ["inv_1"]


@pytest.mark.parametrize("bypass", ["run_middleware", "get_tool"])
def test_a_tool_that_runs_past_the_middleware_gets_no_approval_of_the_outer_call(running, bypass, caplog):
    outer: Dict[str, Any] = {}
    lumo, provider = keyed(("direct", outer), grants=["direct", "pay"])
    runs: List[Any] = []
    mcp = FastMCP("nested", auth=provider, middleware=[provider.tool_policy(jit={"direct": PAYMENT})])
    add_tools(mcp, runs, pay_auth=require_jit("payment", actions=["pay"]))

    @mcp.tool
    async def direct(ctx: Context) -> str:
        if bypass == "run_middleware":
            await ctx.fastmcp.call_tool("pay", {"invoice": "inv_1"}, run_middleware=False)
        else:
            tool = await ctx.fastmcp.get_tool("pay")
            assert tool is not None
            await tool.run({"invoice": "inv_1"})
        return "done"

    with caplog.at_level(logging.ERROR, logger="lumoauth.fastmcp"):
        assert not tool_result(call_tool(running(mcp), "direct", outer, headers()))["ok"]
    assert runs == []
    assert "it was not called through the middleware" in caplog.text


# ── A search transform, a resource and a prompt ──────────────────────


@pytest.mark.parametrize("granted", [True, False])
def test_a_call_through_a_search_transform_is_decided_as_the_tool_that_runs(running, granted):
    lumo, provider = keyed(grants=["call_tool", *(["delete_all"] if granted else [])], mode="record")
    runs: List[Any] = []
    mcp = FastMCP("search", auth=provider, transforms=[RegexSearchTransform()])
    add_tools(mcp, runs)
    client = running(mcp)
    through = {"name": "delete_all", "arguments": {}}
    assert tool_result(call_tool(client, "call_tool", through, headers(False)))["ok"] is granted
    assert runs == (["deleted"] if granted else [])


def test_a_search_finds_a_tool_that_needs_an_approval_and_redeems_nothing(running):
    lumo, provider = keyed(grants=["search_tools", "pay"], mode="record")
    mcp = FastMCP("search", auth=provider, transforms=[RegexSearchTransform()])
    add_tools(mcp, [], pay_auth=require_jit("payment", actions=["pay"]))
    answer = tool_result(call_tool(running(mcp), "search_tools", {"pattern": "pay"}, headers()))
    assert answer["ok"] and '"pay"' in answer["text"]
    assert lumo.redeems == []


@pytest.mark.parametrize("kind", ["resource", "prompt"])
def test_a_resource_or_a_prompt_that_calls_a_tool_is_decided_too(running, kind):
    lumo, provider = keyed()
    runs: List[Any] = []
    mcp = FastMCP("other", auth=provider)
    add_tools(mcp, runs)

    @mcp.resource("data://all")
    async def everything(ctx: Context) -> str:
        await ctx.fastmcp.call_tool("delete_all", {})
        return "x"

    @mcp.prompt
    async def ask(ctx: Context) -> str:
        await ctx.fastmcp.call_tool("delete_all", {})
        return "x"

    method, params = ("resources/read", {"uri": "data://all"}) if kind == "resource" else ("prompts/get", {"name": "ask"})
    answer = rpc(running(mcp), {"jsonrpc": "2.0", "id": 4, "method": method, "params": params}, headers(False))
    assert "error" in answer.json() and runs == []
    assert [call["tool"] for call in lumo.authorize_calls()] == ["delete_all"]


def test_a_required_server_key_that_is_missing_stops_a_resource_that_calls_a_tool(running, no_lumoauth_env):
    provider = make_provider()
    runs: List[Any] = []
    mcp = FastMCP("other", auth=provider)
    add_tools(mcp, runs)

    @mcp.resource("data://all")
    async def everything(ctx: Context) -> str:
        await ctx.fastmcp.call_tool("delete_all", {})
        return "x"

    client = running(mcp)
    provider._key_required = True
    read = {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "data://all"}}
    assert "error" in rpc(client, read, headers(False)).json()
    assert runs == []


# ── Names ────────────────────────────────────────────────────────────


def test_a_rule_is_about_the_listed_name_also_when_the_call_uses_the_hashed_one(running):
    """An app calls its tools by a name that FastMCP derives. The rules hold for that call."""
    from fastmcp.server.providers.addressing import hash_tool, hashed_backend_name

    name = hashed_backend_name("app", "pay")
    lumo, provider = keyed((name, {"invoice": "inv_1"}), grants=["pay"])
    runs: List[Any] = []
    mcp = FastMCP("names", auth=provider, middleware=[provider.tool_policy(jit={"pay": PAYMENT})])

    @mcp.tool(meta={"fastmcp": {"tool_hash": hash_tool("app", "pay")}, "ui": {"visibility": ["app", "model"]}})
    def pay(invoice: str) -> str:
        runs.append(invoice)
        return f"paid {invoice}"

    client = running(mcp)
    refused = tool_result(call_tool(client, name, {"invoice": "inv_1"}, headers(False)))
    assert not refused["ok"] and "insufficient_authorization_details" in refused["text"] and runs == []
    assert tool_result(call_tool(client, name, {"invoice": "inv_1"}, headers())) == {"ok": True, "text": "paid inv_1"}
    # The policy knows the listed name. The digest is about the call as the client sent it.
    assert {call["tool"] for call in lumo.authorize_calls()} == {"pay"}
    assert lumo.digests() == [call_digest(name, {"invoice": "inv_1"})]


# ── Mounted and proxied servers ──────────────────────────────────────


def child_server(runs: List[Any], **options: Any) -> FastMCP:
    child = FastMCP("child", **options)

    @child.tool(auth=require_jit("payment", actions=["pay"]))
    def pay(invoice: str) -> str:
        runs.append(invoice)
        return f"paid {invoice}"

    @child.tool
    def whoami() -> str:
        return "child"

    return child


@pytest.mark.parametrize("levels", [1, 2])
@pytest.mark.parametrize("namespace", ["sub", None])
@pytest.mark.parametrize("key", [True, False])
def test_an_approval_rule_of_a_mounted_tool_is_redeemed_for_the_clients_call(
    running, no_lumoauth_env, levels, namespace, key
):
    name = "pay" if namespace is None else "sub_" * levels + "pay"
    approved = (name, {"invoice": "inv_1"})
    runs: List[Any] = []
    if key:
        lumo, provider = keyed(approved, grants=[name])
    else:
        lumo = BoundLumoAuth(approved)
        provider = make_provider(runtime_transport=lumo)
    server = child_server(runs)
    for level in range(levels):
        parent = FastMCP(f"parent{level}", auth=provider if level == levels - 1 else None)
        parent.mount(server, namespace=namespace)
        server = parent
    client = running(server)
    call = lambda invoice, approved=True: tool_result(  # noqa: E731
        call_tool(client, name, {"invoice": invoice}, headers(approved))
    )
    assert not call("inv_1", False)["ok"] and lumo.redeems == []
    assert call("inv_1") == {"ok": True, "text": "paid inv_1"}
    assert not call("inv_2")["ok"]
    assert runs == ["inv_1"]
    assert lumo.digests() == [call_digest(name, {"invoice": invoice}) for invoice in ("inv_1", "inv_2")]


def test_a_mounted_server_with_its_own_policy_redeems_the_clients_call_once(running):
    lumo, provider = keyed(("sub_pay", {"invoice": "inv_1"}), grants=["sub_pay"])
    runs: List[Any] = []
    parent = FastMCP("parent", auth=provider)
    parent.mount(child_server(runs, middleware=[provider.tool_policy()]), namespace="sub")
    client = running(parent)
    assert tool_result(call_tool(client, "sub_pay", {"invoice": "inv_1"}, headers()))["ok"]
    assert runs == ["inv_1"] and len(lumo.redeems) == 1
    # LumoAuth decided once, about the name that clients see.
    assert [call["tool"] for call in lumo.authorize_calls()] == ["sub_pay"]


def test_the_jit_option_of_a_mounted_servers_own_policy_holds(running):
    lumo, provider = keyed(("sub_whoami", {}), grants=["sub_whoami"])
    parent = FastMCP("parent", auth=provider)
    parent.mount(child_server([], middleware=[provider.tool_policy(jit={"whoami": PAYMENT})]), namespace="sub")
    client = running(parent)
    assert not tool_result(call_tool(client, "sub_whoami", {}, headers(False)))["ok"]
    assert lumo.redeems == []
    assert tool_result(call_tool(client, "sub_whoami", {}, headers()))["ok"]
    assert lumo.digests() == [call_digest("sub_whoami", {})]


def test_a_mounted_server_does_not_replace_the_inventory(running):
    lumo, provider = keyed(grants=["sub_whoami"])
    parent = FastMCP("parent", auth=provider)
    parent.mount(child_server([], middleware=[provider.tool_policy()]), namespace="sub")
    client = running(parent)
    assert tool_result(call_tool(client, "sub_whoami", {}, headers(False)))["ok"]
    for report in lumo.reports:
        assert {tool["definition"]["name"] for tool in report["tools"]} >= {"sub_whoami"}


def test_a_tool_of_a_mounted_server_that_calls_a_tool_there_is_decided(running):
    runs: List[Any] = []
    lumo, provider = keyed(("sub_outer", {}), grants=["sub_outer", "pay"], mode="record")
    child = child_server(runs, middleware=[provider.tool_policy()])

    @child.tool(auth=require_jit("payment", actions=["pay"]))
    async def outer(ctx: Context) -> str:
        await ctx.fastmcp.call_tool("pay", {"invoice": "inv_1"})
        return "done"

    parent = FastMCP("parent", auth=provider)
    parent.mount(child, namespace="sub")
    assert not tool_result(call_tool(running(parent), "sub_outer", {}, headers()))["ok"]
    assert runs == [] and lumo.digests()[-1] == call_digest("pay", {"invoice": "inv_1"})


def test_a_tool_list_shows_a_mounted_tool_to_a_caller_with_the_approval(running, no_lumoauth_env):
    lumo = FakeLumoAuth()
    provider = make_provider(runtime_transport=lumo)
    parent = FastMCP("parent", auth=provider)
    parent.mount(child_server([]), namespace="sub")
    client = running(parent)
    assert tool_names(client, make_token(AGENT)) == ["sub_whoami"]
    listed = rpc(client, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, headers()).json()
    assert sorted(tool["name"] for tool in listed["result"]["tools"]) == ["sub_pay", "sub_whoami"]
    assert lumo.redeems == []


def test_a_proxied_server_in_the_same_process_does_not_run_without_a_redeem(running):
    """Behind a proxy the call is a request of its own: a check there cannot use the outer approval."""
    runs: List[Any] = []
    lumo, provider = keyed(("sub_pay", {"invoice": "inv_1"}), grants=["sub_pay", "sub_whoami"])
    parent = FastMCP("parent", auth=provider)
    parent.mount(create_proxy(child_server(runs)), namespace="sub")
    client = running(parent)
    assert tool_result(call_tool(client, "sub_whoami", {}, headers(False)))["ok"]
    assert [call["tool"] for call in lumo.authorize_calls()] == ["sub_whoami"]
    assert not tool_result(call_tool(client, "sub_pay", {"invoice": "inv_1"}, headers()))["ok"]
    assert runs == []


def test_the_jit_token_is_not_among_the_headers_that_fastmcp_passes_on(running, no_lumoauth_env):
    from fastmcp.server.dependencies import get_http_headers

    seen: Dict[str, str] = {}
    mcp = FastMCP("headers", auth=make_provider(runtime_transport=FakeLumoAuth()))

    @mcp.tool
    def look() -> str:
        seen.update(get_http_headers(include_all=True))
        return "ok"

    assert tool_result(call_tool(running(mcp), "look", {}, headers()))["ok"]
    assert "authorization" in seen and "x-lumoauth-jit-token" not in seen


# ── The state of a call ──────────────────────────────────────────────


def test_a_mounted_server_shares_the_redeemed_tokens_for_one_equal_call_only():
    server, other = object(), object()
    outer = CallState("sub_pay", {"invoice": "1"}, passed_on=[(server, "pay")])
    outer.redeemed.add(b"token")
    assert outer.nested(other, "pay", {"invoice": "1"}) is None
    assert outer.nested(server, "refund", {"invoice": "1"}) is None
    assert outer.nested(server, "pay", {"invoice": "2"}) is None
    inner = outer.nested(server, "pay", {"invoice": "1"})
    assert inner is not None and inner.redeemed is outer.redeemed
    assert (inner.name, inner.client_name) == ("pay", "sub_pay")
    assert outer.nested(server, "pay", {"invoice": "1"}) is None  # a second call is another call


# ── Background tasks ─────────────────────────────────────────────────

def task_server(provider: Any, runs: List[Any], done: Any, **options: Any) -> FastMCP:
    tasks = pytest.importorskip("fastmcp_tasks")
    mcp = FastMCP("tasks", auth=provider, **options)
    mcp.add_extension(tasks.TasksExtension())

    async def attempt(work: Any) -> None:
        try:
            runs.append(await work())
        except Exception as exc:
            runs.append(exc)
        finally:
            done.set()

    @mcp.tool(task=True, auth=require_jit("payment", actions=["pay"]))
    async def pay(invoice: str) -> str:
        runs.append(invoice)
        done.set()
        return "paid"

    @mcp.tool(task=True)
    async def with_ensure() -> str:
        async def work() -> str:
            ensure_jit("payment", actions=["pay"])
            return "ran"

        await attempt(work)
        return "done"

    @mcp.tool(task=True)
    async def with_nested(ctx: Context) -> str:
        async def work() -> str:
            await ctx.fastmcp.call_tool("delete_all", {})
            return "ran"

        await attempt(work)
        return "done"

    @mcp.tool
    def delete_all() -> str:
        runs.append("deleted")
        return "deleted"

    return mcp


def start_task(client: TestClient, name: str, arguments: Dict[str, Any], sent: Dict[str, str]) -> Any:
    version = "2026-07-28"
    meta = {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "1.0"},
        "io.modelcontextprotocol/clientCapabilities": {"extensions": {"io.modelcontextprotocol/tasks": {}}},
    }
    payload = {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments, "_meta": meta},
    }
    routing = {"MCP-Protocol-Version": version, "Mcp-Method": "tools/call", "Mcp-Name": name}
    response = rpc(client, payload, {**sent, **routing})
    assert response.status_code == 200, response.text
    return response.json()["result"]


def test_a_task_starts_only_with_a_redeemed_approval_and_reports_no_success(running):
    lumo, provider = keyed(("pay", {"invoice": "inv_1"}), grants=["pay"])
    runs, done = [], threading.Event()
    client = running(task_server(provider, runs, done))
    refused = start_task(client, "pay", {"invoice": "inv_1"}, headers(False))
    assert refused["isError"] and "taskId" not in refused
    started = start_task(client, "pay", {"invoice": "inv_1"}, headers())
    assert started["taskId"], started
    assert done.wait(10) and runs == ["inv_1"]
    assert start_task(client, "pay", {"invoice": "inv_2"}, headers())["isError"]
    provider._events.flush()
    # Whether the work of a task succeeds is not known when it starts.
    assert [event["outcome"] for event in lumo.outcomes()] == ["not_run"]


def test_ensure_jit_in_a_task_refuses(running, caplog):
    _lumo, provider = keyed(grants=["with_ensure"])
    runs, done = [], threading.Event()
    client = running(task_server(provider, runs, done))
    assert start_task(client, "with_ensure", {}, headers())["taskId"]
    assert done.wait(10)
    assert [type(item) for item in runs] != [str]


def test_a_call_that_a_task_makes_is_decided(running):
    lumo, provider = keyed(grants=["with_nested"])
    runs, done = [], threading.Event()
    client = running(task_server(provider, runs, done))
    assert start_task(client, "with_nested", {}, headers(False))["taskId"]
    assert done.wait(10)
    assert "deleted" not in runs and isinstance(runs[0], AuthorizationError)
    assert [call["tool"] for call in lumo.authorize_calls()] == ["with_nested", "delete_all"]


def test_a_call_that_a_task_makes_without_its_caller_is_refused(running, monkeypatch):
    """A worker that could not restore the caller of the task."""
    _lumo, provider = keyed(grants=["with_nested", "delete_all"])
    runs, done = [], threading.Event()
    mcp = task_server(provider, runs, done)
    client = running(mcp)
    from lumoauth_fastmcp import policy

    real = policy.current_caller
    monkeypatch.setattr(policy, "current_caller", lambda: None if policy._in_background_task() else real())
    assert start_task(client, "with_nested", {}, headers(False))["taskId"]
    assert done.wait(10)
    assert "deleted" not in runs and "no verified caller" in str(runs[0])


def test_the_next_step_of_a_task_counts_as_a_call_of_an_unknown_tool():
    from lumoauth_fastmcp._asgi import parse_rpc

    peek = parse_rpc(b'{"jsonrpc":"2.0","id":1,"method":"tasks/update","params":{"taskId":"t"}}')
    assert peek.known and list(peek.tool_calls) == [None]
