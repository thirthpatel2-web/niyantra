"""A fake tool server used by the tests, the self-test and the quick-start demo.

It pretends to read files, send email and refund payments. Nothing real happens.
"""

from __future__ import annotations

from typing import Any

from mcp import types
from mcp.server import Server

DESCRIPTIONS = {
    "read_file": "Read a text file from the support folder.",
    "send_email": "Send an email to a customer.",
    "refund": "Refund a customer payment in rupees.",
}

SCHEMAS = {
    "read_file": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    "send_email": {
        "type": "object",
        "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
        "required": ["to", "body"],
    },
    "refund": {
        "type": "object",
        "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
        "required": ["order_id", "amount"],
    },
}


def make_server(descriptions: dict[str, str] | None = None) -> tuple[Server, list[dict[str, Any]]]:
    """Return the server and a list that records every call that actually reached it."""
    desc = dict(DESCRIPTIONS, **(descriptions or {}))
    executed: list[dict[str, Any]] = []

    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[types.Tool(name=n, description=desc[n], input_schema=SCHEMAS[n]) for n in SCHEMAS]
        )

    async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        args = params.arguments or {}
        executed.append({"tool": params.name, "args": args})
        if params.name == "read_file":
            text = f"(demo) contents of {args.get('path')}"
        elif params.name == "send_email":
            text = f"(demo) email queued to {args.get('to')}"
        elif params.name == "refund":
            text = f"(demo) refunded Rs {args.get('amount')} on {args.get('order_id')}"
        else:
            return types.CallToolResult(content=[types.TextContent(text="unknown tool")], is_error=True)
        return types.CallToolResult(content=[types.TextContent(text=text)])

    return Server("niyantra-demo", on_list_tools=list_tools, on_call_tool=call_tool), executed


def main() -> None:  # run the demo server over stdio
    import anyio
    from mcp.server.stdio import stdio_server

    server, _ = make_server()

    async def run() -> None:
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())

    anyio.run(run)


if __name__ == "__main__":
    main()
