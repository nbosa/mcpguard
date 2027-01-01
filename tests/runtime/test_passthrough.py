"""An upstream that offers resources, prompts and completions.

The proxy used to crash at startup in front of such an upstream.  These tests
drive a real proxy in front of a real server that advertises all three.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
import mcp_types as types
from mcp.shared.exceptions import MCPError

from .conftest import proxy_session, run_async

UPSTREAM = '''\
import anyio
import mcp_types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server


async def list_tools(ctx, params):
    return types.ListToolsResult(
        tools=[types.Tool(name="ping", description="ping", input_schema={"type": "object"})]
    )


async def call_tool(ctx, params):
    return types.CallToolResult(content=[types.TextContent(type="text", text="pong")])


async def list_resources(ctx, params):
    return types.ListResourcesResult(resources=[types.Resource(name="note", uri="note://1")])


async def list_resource_templates(ctx, params):
    return types.ListResourceTemplatesResult(
        resource_templates=[types.ResourceTemplate(name="note", uri_template="note://{id}")]
    )


async def read_resource(ctx, params):
    if params.uri == "note://slow":
        await anyio.sleep(30)
    if params.uri == "note://huge":
        return types.ReadResourceResult(
            contents=[types.TextResourceContents(uri=params.uri, text="x" * 9_000_000)]
        )
    return types.ReadResourceResult(
        contents=[types.TextResourceContents(uri=params.uri, text="read " + params.uri)]
    )


async def list_prompts(ctx, params):
    return types.ListPromptsResult(prompts=[types.Prompt(name="greet")])


async def get_prompt(ctx, params):
    text = "hello " + (params.arguments or {}).get("who", "nobody")
    return types.GetPromptResult(
        messages=[
            types.PromptMessage(role="user", content=types.TextContent(type="text", text=text))
        ]
    )


async def complete(ctx, params):
    extra = (params.context.arguments or {}).get("team", "") if params.context else ""
    return types.CompleteResult(
        completion=types.Completion(values=[params.argument.value + "-done" + extra])
    )


async def main():
    server = Server(
        "content-upstream",
        version="1.0.0",
        on_list_tools=list_tools,
        on_call_tool=call_tool,
        on_list_resources=list_resources,
        on_list_resource_templates=list_resource_templates,
        on_read_resource=read_resource,
        on_list_prompts=list_prompts,
        on_get_prompt=get_prompt,
        on_completion=complete,
    )
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


anyio.run(main)
'''

METHODS = [
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "completion/complete",
]
TOOLS = "version: 1\ndefault_action: deny\ntools:\n  ping:\n    action: allow\n"
ALLOW_ALL = (
    TOOLS
    + "methods:\n  allow: ["
    + ", ".join(f"'{name}'" for name in ["tools/list", "tools/call", *METHODS])
    + "]\n"
)
REFERENCE = types.PromptReference(type="ref/prompt", name="greet")


async def request(session: Any, method: str) -> Any:
    """Send one request for ``method`` and return the answer."""
    if method == "resources/list":
        return await session.list_resources()
    if method == "resources/templates/list":
        return await session.list_resource_templates()
    if method == "resources/read":
        return await session.read_resource("note://1")
    if method == "prompts/list":
        return await session.list_prompts()
    if method == "prompts/get":
        return await session.get_prompt("greet", {"who": "world"})
    return await session.complete(
        REFERENCE, {"name": "who", "value": "wor"}, context_arguments={"team": "-red"}
    )


@pytest.fixture
def run(tmp_path: Path) -> Any:
    """Run a client against the proxy; return its answer and the audit records."""
    upstream = tmp_path / "upstream.py"
    upstream.write_text(UPSTREAM, encoding="utf-8")

    def _run(document: str, client: Any, *extra: str) -> tuple[Any, list[dict[str, Any]]]:
        policy = tmp_path / "policy.yaml"
        policy.write_text(document, encoding="utf-8")
        audit = tmp_path / "audit.jsonl"

        async def main() -> Any:
            async with proxy_session(
                policy,
                audit=audit,
                extra=["--legacy-unkeyed", *extra],
                base_dir=tmp_path,
                upstream=[sys.executable, str(upstream)],
            ) as session:
                return await client(session)

        answer = run_async(main)
        lines = audit.read_text(encoding="utf-8").splitlines()
        return answer, [json.loads(line) for line in lines if line.strip()]

    return _run


def test_tools_work_in_front_of_an_upstream_that_offers_more(run: Any) -> None:
    """The regression: this used to close the connection at the handshake."""

    async def client(session: Any) -> Any:
        return await session.call_tool("ping", {})

    answer, _ = run(TOOLS, client)
    assert answer.content[0].text == "pong"


@pytest.mark.parametrize("method", METHODS)
def test_a_content_method_is_denied_by_default_and_audited(run: Any, method: str) -> None:
    async def client(session: Any) -> Any:
        with pytest.raises(MCPError) as error:
            await request(session, method)
        return error.value

    error, records = run(TOOLS, client)
    assert error.code == -32001
    assert "denied by default" in error.data["reason"]
    assert [r["decision"] for r in records if r.get("method") == method] == ["deny"]


def test_every_content_method_is_relayed_when_the_policy_names_it(run: Any) -> None:
    async def client(session: Any) -> Any:
        return {method: await request(session, method) for method in METHODS}

    answers, records = run(ALLOW_ALL, client)
    assert answers["resources/list"].resources[0].uri == "note://1"
    assert answers["resources/templates/list"].resource_templates[0].uri_template == "note://{id}"
    assert answers["resources/read"].contents[0].text == "read note://1"
    assert answers["prompts/list"].prompts[0].name == "greet"
    assert answers["prompts/get"].messages[0].content.text == "hello world"
    assert answers["completion/complete"].completion.values == ["wor-done-red"]

    relayed = [r for r in records if r.get("method") in METHODS]
    assert [r["method"] for r in relayed] == METHODS
    assert {r["decision"] for r in relayed} == {"allow"}
    assert relayed[2]["arguments"] == {"uri": "note://1"}


@pytest.mark.parametrize(
    ("uri", "code", "outcome"),
    [("note://slow", -32005, "timeout"), ("note://huge", -32006, "upstream_error")],
)
def test_a_relayed_request_cannot_hang_the_client(
    run: Any, uri: str, code: int, outcome: str
) -> None:
    async def client(session: Any) -> Any:
        with pytest.raises(MCPError) as error:
            await session.read_resource(uri)
        # The proxy keeps serving after the abandoned request.
        assert (await session.call_tool("ping", {})).content[0].text == "pong"
        return error.value

    error, records = run(ALLOW_ALL, client, "--upstream-timeout", "3")
    assert error.code == code
    assert [r["outcome"] for r in records if r.get("method") == "resources/read"] == [outcome]
