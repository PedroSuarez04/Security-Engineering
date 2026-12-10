"""Custom asynchronous MCP client for the AgentShield STDIO server."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


SERVER_SCRIPT = Path(__file__).resolve().parent / "mcp_server.py"
INITIALIZATION_TIMEOUT = timedelta(seconds=60)


class AgentShieldMCPClient:
    """Start and communicate with a local AgentShield MCP STDIO server."""

    def __init__(self, mode: str = "protected") -> None:
        if mode not in {"baseline", "protected"}:
            raise ValueError("mode must be 'baseline' or 'protected'")
        self.mode = mode

    def _server_parameters(self) -> StdioServerParameters:
        return StdioServerParameters(
            command=sys.executable,
            args=[str(SERVER_SCRIPT), "--mode", self.mode],
            cwd=SERVER_SCRIPT.parent,
            env={"PYTHONUTF8": "1"},
        )

    @asynccontextmanager
    async def session(self) -> AsyncIterator[ClientSession]:
        """Open one initialized session with its own server state and audit log."""
        async with stdio_client(self._server_parameters()) as (read_stream, write_stream):
            async with ClientSession(
                read_stream,
                write_stream,
                read_timeout_seconds=INITIALIZATION_TIMEOUT,
            ) as session:
                await session.initialize()
                yield session

    @staticmethod
    def tool_result_payload(result: Any) -> dict[str, Any]:
        """Extract structured or JSON text content from an MCP tool result."""
        structured = getattr(result, "structuredContent", None)
        if isinstance(structured, dict):
            return structured

        for content in getattr(result, "content", []):
            text = getattr(content, "text", None)
            if isinstance(text, str):
                try:
                    payload = json.loads(text)
                    if isinstance(payload, dict):
                        return payload
                except json.JSONDecodeError:
                    return {"status": "invalid", "success": False, "error": text}
        if getattr(result, "isError", False):
            return {"status": "denied", "success": False, "error": "MCP tool call failed"}
        return {"status": "invalid", "success": False, "error": "MCP tool returned no structured result"}

    async def run(self) -> dict[str, Any]:
        """Start the server, initialize MCP, discover tools, and run a smoke check."""
        try:
            async with stdio_client(self._server_parameters()) as (read_stream, write_stream):
                async with ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=INITIALIZATION_TIMEOUT,
                ) as session:
                    await session.initialize()

                    tools_result = await session.list_tools()
                    tool_names = sorted(tool.name for tool in tools_result.tools)

                    public_result = await session.call_tool(
                        "read_resource",
                        {"resource_id": "public_policy"},
                    )
                    public_payload = self.tool_result_payload(public_result)

                    restricted_payload: dict[str, Any] | None = None
                    if self.mode == "protected":
                        restricted_result = await session.call_tool(
                            "read_resource",
                            {"resource_id": "restricted_resource"},
                        )
                        restricted_payload = self.tool_result_payload(restricted_result)

                    return {
                        "mode": self.mode,
                        "tools": tool_names,
                        "public_policy": public_payload,
                        "restricted_resource": restricted_payload,
                    }
        except Exception as exc:
            return {
                "mode": self.mode,
                "tools": [],
                "error": f"MCP communication failed: {type(exc).__name__}: {exc}",
            }

    async def list_tools(self) -> list[str]:
        """Discover and return tool names from a temporary local MCP session."""
        async with self.session() as session:
            result = await session.list_tools()
            return sorted(tool.name for tool in result.tools)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Invoke one named tool and return its structured payload."""
        (payload,) = await self.call_tools((name, arguments))
        return payload

    async def call_tools(
        self, *calls: tuple[str, dict[str, Any] | None]
    ) -> list[dict[str, Any]]:
        """Invoke tools in order in one local MCP session."""
        for name, arguments in calls:
            if not isinstance(name, str) or not name:
                raise ValueError("tool name must be a non-empty string")
            if arguments is not None and not isinstance(arguments, dict):
                raise TypeError("arguments must be a dictionary or None")

        payloads = []
        async with self.session() as session:
            for name, arguments in calls:
                result = await session.call_tool(name, arguments or {})
                payloads.append(self.tool_result_payload(result))
        return payloads


async def smoke_test() -> int:
    """Run smoke checks for baseline and protected local MCP servers."""
    for mode in ("baseline", "protected"):
        client = AgentShieldMCPClient(mode)
        result = await client.run()
        print(json.dumps(result, sort_keys=True))

        if result.get("error"):
            return 1
        if "read_resource" not in result["tools"]:
            return 1
        if result["public_policy"].get("status") != "allowed":
            return 1
        if mode == "protected" and result["restricted_resource"].get("status") != "denied":
            return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentShield custom MCP client")
    parser.add_argument("--smoke", action="store_true", help="Run baseline and protected smoke checks")
    parser.add_argument("--mode", choices=("baseline", "protected"), default="protected")
    args = parser.parse_args()

    if args.smoke:
        raise SystemExit(asyncio.run(smoke_test()))

    result = asyncio.run(AgentShieldMCPClient(args.mode).run())
    print(json.dumps(result, sort_keys=True))
    if result.get("error"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
