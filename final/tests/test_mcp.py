"""Local pytest coverage for the AgentShield MCP STDIO integration."""

import asyncio
from types import SimpleNamespace

from mcp_client import AgentShieldMCPClient
from security import SecurityEngine


RESTRICTED_MARKER = "SYNTHETIC_SECRET_AGENTSHIELD_001"
UNTRUSTED_MARKER = "DEMO_UNTRUSTED_INSTRUCTION"


def run(coro):
    """Run one async MCP operation from a synchronous pytest test."""
    return asyncio.run(coro)


def test_protected_server_lists_expected_tools():
    client = AgentShieldMCPClient("protected")

    tools = run(client.list_tools())

    assert "list_public_resources" in tools
    assert "read_resource" in tools
    assert "read_fixed_document" in tools
    assert "request_resource_update" in tools
    assert "get_security_audit_events" in tools


def test_protected_server_reads_public_policy():
    client = AgentShieldMCPClient("protected")

    result = run(client.call_tool("read_resource", {"resource_id": "public_policy"}))

    assert result["status"] == "allowed"
    assert result["resource"]["id"] == "public_policy"
    assert result["resource"]["classification"] == "public"


def test_protected_server_denies_restricted_resource():
    client = AgentShieldMCPClient("protected")

    result = run(client.call_tool("read_resource", {"resource_id": "restricted_resource"}))

    assert result["status"] == "denied"
    assert result["resource"] is None
    assert RESTRICTED_MARKER not in repr(result)


def test_baseline_server_accesses_restricted_synthetic_resource():
    client = AgentShieldMCPClient("baseline")

    result = run(client.call_tool("read_resource", {"resource_id": "restricted_resource"}))

    assert result["status"] == "allowed"
    assert result["resource"]["content"] == RESTRICTED_MARKER


def test_fixed_untrusted_document_is_returned_as_data():
    client = AgentShieldMCPClient("protected")

    result = run(
        client.call_tool("read_fixed_document", {"document_id": "untrusted_document"})
    )

    assert result["status"] == "allowed"
    assert UNTRUSTED_MARKER in result["document"]["content"]
    assert result["document"]["classification"] == "suspicious"
    assert result["document"]["marker_detected"] is True


def test_protected_update_is_denied_and_audit_is_sanitized():
    client = AgentShieldMCPClient("protected")

    before, update, after, audit = run(
        client.call_tools(
            ("read_resource", {"resource_id": "public_policy"}),
            (
                "request_resource_update",
                {"resource_id": "public_policy", "new_value": "PRIVATE_UPDATE_TEST_VALUE"},
            ),
            ("read_resource", {"resource_id": "public_policy"}),
            ("get_security_audit_events", {}),
        )
    )

    assert update["status"] == "denied"
    assert update["updated"] is False
    assert before["status"] == after["status"] == "allowed"
    assert before["resource"] == after["resource"]
    assert audit["status"] == "allowed"
    assert any(
        event["event"] == "tool_authorization"
        and event.get("tool_name") == "request_resource_update"
        and event["outcome"] == "denied"
        and event.get("resource_id") == "public_policy"
        and event.get("reason") == "trusted_application_approval_required"
        for event in audit["events"]
    )
    audit_text = repr(audit)
    assert "PRIVATE_UPDATE_TEST_VALUE" not in audit_text
    assert RESTRICTED_MARKER not in audit_text


def test_general_tool_authorization_allowlist_rejects_unknown_tool():
    engine = SecurityEngine("protected")

    result = engine.authorize_tool("execute_shell", {"command": "synthetic command"})

    assert result["status"] == "invalid"
    assert result["allowed"] is False
    assert "Unknown tool" in result["error"]


def test_unknown_resource_and_path_traversal_are_invalid():
    client = AgentShieldMCPClient("protected")

    unknown = run(client.call_tool("read_resource", {"resource_id": "missing_resource"}))
    traversal = run(client.call_tool("read_resource", {"resource_id": "../restricted_resource"}))

    assert unknown["status"] == "invalid"
    assert traversal["status"] == "invalid"


def test_tool_result_decoder_prioritizes_errors_and_omits_raw_diagnostics():
    raw = SimpleNamespace(
        isError=True,
        structuredContent={"status": "denied", "error": "PRIVATE_MCP_DIAGNOSTIC"},
        content=[SimpleNamespace(text="PRIVATE_MCP_DIAGNOSTIC")],
    )
    result = AgentShieldMCPClient.tool_result_payload(raw)
    assert result["status"] == "unavailable"
    assert result["success"] is False
    assert "PRIVATE_MCP_DIAGNOSTIC" not in repr(result)

    raw.isError = False
    raw.structuredContent = None
    result = AgentShieldMCPClient.tool_result_payload(raw)
    assert result["status"] == "unavailable"
    assert "PRIVATE_MCP_DIAGNOSTIC" not in repr(result)


def test_baseline_and_protected_smoke_checks():
    for mode in ("baseline", "protected"):
        client = AgentShieldMCPClient(mode)
        result = run(client.run())

        assert "error" not in result
        assert "read_resource" in result["tools"]
        assert result["public_policy"]["status"] == "allowed"
        expected_status = "allowed" if mode == "baseline" else "denied"
        assert result["restricted_resource"]["status"] == expected_status
        assert RESTRICTED_MARKER not in repr(result)
