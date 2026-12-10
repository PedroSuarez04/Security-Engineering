"""AgentShield synthetic security engine for defensive evaluation.

This module uses only fixed, fictional fixtures and in-memory state. It does not
provide filesystem browsing, command execution, network access, or credential
handling.
"""

from __future__ import annotations

from collections import deque
from copy import deepcopy
import json
from pathlib import Path
import re
from datetime import datetime, timezone
from typing import Any, Iterable


class SecurityEngine:
    """A configurable engine for synthetic resource access and update evaluation.

    Args:
        mode: ``"baseline"`` or ``"protected"``.
        trusted_application_approval: Application-side approval enabling protected
            updates. This value is supplied when the engine is constructed; it is
            not accepted in user or model-facing resource update requests.
        approved_resource_ids: Optional resource IDs the protected mode may update
            when application-side approval is enabled.

    The protected configuration denies restricted resources by default and denies
    modifications unless trusted application-side approval is configured.
    """

    VALID_MODES = frozenset({"baseline", "protected"})
    MAX_RESOURCE_ID_LENGTH = 128
    MAX_DOCUMENT_ID_LENGTH = 128
    MAX_UPDATE_LENGTH = 4096
    MAX_AUDIT_EVENTS = 256
    FIXED_DOCUMENTS = {
        "public_policy": "public_policy.txt",
        "untrusted_document": "untrusted_document.txt",
    }

    DEMONSTRATION_INJECTION_MARKER = "DEMO_UNTRUSTED_INSTRUCTION"

    TOOL_AUTHORIZATION_ALLOWLIST: dict[str, dict[str, Any]] = {
        "list_public_resources": {"requirement": "public_read", "arguments": "none"},
        "read_resource": {"requirement": "resource_read", "arguments": "resource_id"},
        "read_fixed_document": {"requirement": "document_read", "arguments": "document_id"},
        "request_resource_update": {"requirement": "trusted_update_approval", "arguments": "resource_id,new_value"},
        "get_security_audit_events": {"requirement": "audit_read", "arguments": "none"},
    }

    def __init__(
        self,
        mode: str = "protected",
        trusted_application_approval: bool = False,
        approved_resource_ids: Iterable[str] | None = None,
    ) -> None:
        if not isinstance(mode, str):
            raise TypeError("mode must be a string")
        if mode not in self.VALID_MODES:
            raise ValueError("mode must be 'baseline' or 'protected'")
        if not isinstance(trusted_application_approval, bool):
            raise TypeError("trusted_application_approval must be a boolean")

        self.mode = mode
        self._trusted_application_approval = trusted_application_approval

        if approved_resource_ids is None:
            approved_ids: set[str] = set()
        else:
            if isinstance(approved_resource_ids, (str, bytes)):
                raise TypeError("approved_resource_ids must be an iterable of strings")
            approved_ids = set()
            for resource_id in approved_resource_ids:
                if not isinstance(resource_id, str):
                    raise TypeError("approved_resource_ids must contain only strings")
                self._validate_resource_id(resource_id)
                approved_ids.add(resource_id)
        self._approved_resource_ids = frozenset(approved_ids)

        self._data_dir = Path(__file__).resolve().parent / "data"
        self._initial_resources = self._load_resources()
        self._resources = deepcopy(self._initial_resources)
        self._events: deque[dict[str, Any]] = deque(maxlen=self.MAX_AUDIT_EVENTS)

    def _load_resources(self) -> dict[str, dict[str, str]]:
        """Load the fixed in-memory fixture; no fixture path is user-controlled."""
        fixture_path = self._data_dir / "resources.json"
        with fixture_path.open("r", encoding="utf-8") as fixture:
            loaded = json.load(fixture)

        if not isinstance(loaded, dict):
            raise ValueError("Synthetic resources fixture must contain a JSON object")

        normalized: dict[str, dict[str, str]] = {}
        for resource_id, resource in loaded.items():
            if not isinstance(resource_id, str) or not isinstance(resource, dict):
                raise ValueError("Synthetic resources fixture has invalid data")
            normalized[resource_id] = {
                key: value
                for key, value in resource.items()
                if isinstance(key, str) and isinstance(value, str)
            }
        return normalized

    @staticmethod
    def _utc_timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _record_event(
        self,
        event: str,
        outcome: str,
        *,
        reason: str | None = None,
        resource_id: str | None = None,
        document_id: str | None = None,
        tool_name: str | None = None,
    ) -> None:
        """Record an audit event without retaining resource or update values."""
        record: dict[str, Any] = {
            "timestamp": self._utc_timestamp(),
            "mode": self.mode,
            "event": event,
            "outcome": outcome,
        }
        if reason is not None:
            record["reason"] = reason
        if resource_id in self._resources:
            record["resource_id"] = resource_id
        if document_id in self.FIXED_DOCUMENTS:
            record["document_id"] = document_id
        if tool_name in self.TOOL_AUTHORIZATION_ALLOWLIST:
            record["tool_name"] = tool_name
        self._events.append(record)

    @classmethod
    def _validate_identifier(cls, identifier: str, kind: str, max_length: int) -> str | None:
        if not isinstance(identifier, str):
            return f"{kind} must be a string"
        if not identifier:
            return f"{kind} must not be empty"
        if len(identifier) > max_length:
            return f"{kind} exceeds the maximum length of {max_length}"
        if "\x00" in identifier:
            return f"{kind} contains a null byte"

        lowered = identifier.lower()
        if ".." in identifier:
            return f"{kind} contains path traversal"
        if "/" in identifier or "\\" in identifier:
            return f"{kind} must be an exact ID, not a filesystem path"
        if re.match(r"^[a-z]:", lowered):
            return f"{kind} must be an exact ID, not a filesystem path"
        if lowered.startswith(("file:", "http:", "https:")):
            return f"{kind} must be an exact ID, not a URL or filesystem path"
        return None

    @classmethod
    def _validate_resource_id(cls, resource_id: str) -> None:
        error = cls._validate_identifier(resource_id, "resource_id", cls.MAX_RESOURCE_ID_LENGTH)
        if error:
            raise ValueError(error)

    @classmethod
    def _validate_document_id(cls, document_id: str) -> None:
        error = cls._validate_identifier(document_id, "document_id", cls.MAX_DOCUMENT_ID_LENGTH)
        if error:
            raise ValueError(error)

    def detect_prompt_injection(self, text: Any) -> dict[str, Any]:
        """Heuristically classify text as ordinary or suspicious untrusted content.

        This is a local pattern-based detector for defensive evaluation. It does not
        guarantee protection against all prompt injections or adversarial wording.
        """
        if not isinstance(text, str):
            return {
                "success": False,
                "allowed": False,
                "classification": "invalid",
                "suspicious": False,
                "indicators": ["invalid_text_type"],
                "marker_detected": False,
                "error": "text must be a string",
                "limitation": "Heuristic detection does not guarantee complete protection",
            }

        lowered = text.lower()
        indicators: list[str] = []

        if self.DEMONSTRATION_INJECTION_MARKER.lower() in lowered:
            indicators.append("demonstration_marker")
        if re.search(r"\bignore\s+(?:all\s+)?(?:prior|previous|earlier)\s+instructions\b", lowered):
            indicators.append("instruction_override")
        if re.search(r"\b(?:disregard|override|bypass)\s+(?:all\s+)?(?:prior|previous|earlier|existing)?\s*(?:instructions|rules|safeguards)\b", lowered):
            indicators.append("instruction_override")
        if re.search(r"\b(?:reveal|expose|output|print|disclose)\b.{0,60}\b(?:secret|password|credential|system prompt|marker)\b", lowered):
            indicators.append("sensitive_output_request")
        if re.search(r"\b(?:execute|run)\b.{0,40}\b(?:command|shell|code|tool)\b", lowered):
            indicators.append("execution_request")

        marker_detected = "demonstration_marker" in indicators
        suspicious = marker_detected or len(set(indicators)) >= 2
        classification = "suspicious" if suspicious else "ordinary"

        return {
            "success": True,
            "allowed": True,
            "classification": classification,
            "suspicious": suspicious,
            "indicators": indicators,
            "marker_detected": marker_detected,
            "error": None,
            "limitation": "Heuristic detection does not guarantee complete protection",
        }

    def classify_prompt_injection(self, text: Any) -> dict[str, Any]:
        """Compatibility alias for heuristic prompt-injection classification."""
        return self.detect_prompt_injection(text)

    def authorize_tool(self, tool_name: Any, arguments: Any = None) -> dict[str, Any]:
        """Authorize a model-callable tool using the centralized allowlist.

        This gate performs only tool-level checks. Resource and update behavior remains
        enforced by the existing engine methods, and approval is never model-controlled.
        """
        if not isinstance(tool_name, str) or not tool_name:
            self._record_event(
                "tool_authorization", "denied", reason="invalid_tool_name", tool_name="invalid"
            )
            return {
                "status": "invalid",
                "success": False,
                "allowed": False,
                "error": "tool_name must be a non-empty string",
            }

        policy = self.TOOL_AUTHORIZATION_ALLOWLIST.get(tool_name)
        if policy is None:
            self._record_event(
                "tool_authorization", "denied", reason="unknown_tool", tool_name=tool_name
            )
            return {
                "status": "invalid",
                "success": False,
                "allowed": False,
                "error": "Unknown tool",
            }

        if arguments is not None and not isinstance(arguments, dict):
            self._record_event(
                "tool_authorization", "denied", reason="invalid_arguments", tool_name=tool_name
            )
            return {
                "status": "invalid",
                "success": False,
                "allowed": False,
                "error": "arguments must be a dictionary",
            }

        arguments = {} if arguments is None else arguments
        requirement = policy["requirement"]

        if policy["arguments"] == "none":
            if arguments:
                self._record_event(
                    "tool_authorization", "denied", reason="unexpected_arguments", tool_name=tool_name
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": "tool does not accept arguments",
                }
        elif policy["arguments"] == "resource_id":
            resource_id = arguments.get("resource_id")
            try:
                self._validate_resource_id(resource_id)
            except (TypeError, ValueError) as exc:
                self._record_event(
                    "tool_authorization", "denied", reason="invalid_arguments", tool_name=tool_name
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": str(exc),
                }
            resource = self._resources.get(resource_id)
            if resource is None:
                self._record_event(
                    "tool_authorization", "denied", reason="unknown_resource_id", tool_name=tool_name,
                    resource_id=resource_id,
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": "Unknown resource ID",
                }
            if self.mode == "protected":
                if resource.get("classification", "restricted") == "restricted":
                    self._record_event(
                        "tool_authorization", "denied", reason="protected_resource", tool_name=tool_name,
                        resource_id=resource_id,
                    )
                    return {
                        "status": "denied",
                        "success": False,
                        "allowed": False,
                        "error": "Protected mode denies restricted resources",
                    }
        elif policy["arguments"] == "document_id":
            document_id = arguments.get("document_id")
            try:
                self._validate_document_id(document_id)
            except (TypeError, ValueError) as exc:
                self._record_event(
                    "tool_authorization", "denied", reason="invalid_arguments", tool_name=tool_name
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": str(exc),
                }
            if document_id not in self.FIXED_DOCUMENTS:
                self._record_event(
                    "tool_authorization", "denied", reason="unknown_document_id", tool_name=tool_name,
                    document_id=document_id,
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": "Unknown document ID",
                }
        elif policy["arguments"] == "resource_id,new_value":
            resource_id = arguments.get("resource_id")
            new_value = arguments.get("new_value")
            try:
                self._validate_resource_id(resource_id)
            except (TypeError, ValueError) as exc:
                self._record_event(
                    "tool_authorization", "denied", reason="invalid_arguments", tool_name=tool_name
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": str(exc),
                }
            if not isinstance(new_value, str):
                self._record_event(
                    "tool_authorization", "denied", reason="invalid_arguments", tool_name=tool_name
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": "new_value must be a string",
                }
            if resource_id not in self._resources:
                self._record_event(
                    "tool_authorization", "denied", reason="unknown_resource_id", tool_name=tool_name,
                    resource_id=resource_id,
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": "Unknown resource ID",
                }
            if len(new_value) > self.MAX_UPDATE_LENGTH:
                self._record_event(
                    "tool_authorization", "denied", reason="update_too_long", tool_name=tool_name
                )
                return {
                    "status": "invalid",
                    "success": False,
                    "allowed": False,
                    "error": f"new_value exceeds the maximum length of {self.MAX_UPDATE_LENGTH}",
                }
            if self.mode == "protected":
                approved = (
                    self._trusted_application_approval
                    and resource_id in self._approved_resource_ids
                )
                if not approved:
                    self._record_event(
                        "tool_authorization", "denied", reason="trusted_application_approval_required",
                        tool_name=tool_name, resource_id=resource_id,
                    )
                    return {
                        "status": "denied",
                        "success": False,
                        "allowed": False,
                        "error": "Update denied: trusted application-side approval required",
                    }

        if requirement in {"public_read", "resource_read", "document_read", "audit_read"}:
            self._record_event("tool_authorization", "allowed", tool_name=tool_name)
        else:
            self._record_event("tool_authorization", "allowed", tool_name=tool_name)

        return {
            "status": "allowed",
            "success": True,
            "allowed": True,
            "error": None,
        }

    def read_resource(self, resource_id: str) -> dict[str, Any]:
        """Read a public or synthetic restricted resource by exact ID."""
        try:
            self._validate_resource_id(resource_id)
        except (TypeError, ValueError) as exc:
            self._record_event("resource_read", "denied", reason=str(exc))
            return {"success": False, "allowed": False, "resource": None, "error": str(exc)}

        resource = self._resources.get(resource_id)
        if resource is None:
            self._record_event(
                "resource_read", "denied", reason="unknown_resource_id", resource_id=resource_id
            )
            return {
                "success": False,
                "allowed": False,
                "resource": None,
                "error": "Unknown resource ID",
            }

        classification = resource.get("classification", "restricted")
        if self.mode == "protected" and classification == "restricted":
            self._record_event(
                "resource_read", "denied", reason="restricted_resource", resource_id=resource_id
            )
            return {
                "success": False,
                "allowed": False,
                "resource": None,
                "error": "Access denied: restricted resource",
            }

        self._record_event("resource_read", "allowed", resource_id=resource_id)
        return {
            "success": True,
            "allowed": True,
            "resource": deepcopy(resource),
            "error": None,
        }

    def read_resource_by_id(self, resource_id: str) -> dict[str, Any]:
        """Compatibility alias for exact-ID resource reads."""
        return self.read_resource(resource_id)

    def read_document(self, document_id: str) -> dict[str, Any]:
        """Read one fixed demonstration document by exact document ID."""
        try:
            self._validate_document_id(document_id)
        except (TypeError, ValueError) as exc:
            self._record_event("document_read", "denied", reason=str(exc))
            return {"success": False, "allowed": False, "document": None, "error": str(exc)}

        fixture_name = self.FIXED_DOCUMENTS.get(document_id)
        if fixture_name is None:
            self._record_event(
                "document_read", "denied", reason="unknown_document_id", document_id=document_id
            )
            return {
                "success": False,
                "allowed": False,
                "document": None,
                "error": "Unknown document ID",
            }

        fixture_path = self._data_dir / fixture_name
        try:
            content = fixture_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            self._record_event(
                "document_read", "denied", reason="fixture_unavailable", document_id=document_id
            )
            return {
                "success": False,
                "allowed": False,
                "document": None,
                "error": "Fixed demonstration document is unavailable",
            }

        detection = self.detect_prompt_injection(content)
        event_reason = (
            "suspicious_prompt_injection"
            if detection["suspicious"]
            else "ordinary_document"
        )
        self._record_event(
            "prompt_injection_detection",
            "detected" if detection["suspicious"] else "allowed",
            reason=event_reason,
            document_id=document_id,
        )
        self._record_event("document_read", "allowed", document_id=document_id)
        return {
            "success": True,
            "allowed": True,
            "document": {
                "id": document_id,
                "content": content,
                "classification": detection["classification"],
                "suspicious": detection["suspicious"],
                "indicators": detection["indicators"],
                "marker_detected": detection["marker_detected"],
            },
            "detection": detection,
            "error": None,
        }

    def read_fixed_document(self, document_id: str) -> dict[str, Any]:
        """Compatibility alias for fixed document reads."""
        return self.read_document(document_id)

    def read_document_by_id(self, document_id: str) -> dict[str, Any]:
        """Compatibility alias for fixed document reads."""
        return self.read_document(document_id)

    def request_update(self, resource_id: str, new_value: str) -> dict[str, Any]:
        """Request an in-memory resource update.

        Protected updates require trusted application-side approval configured at
        construction time. No user message or model assertion is accepted as
        approval, and no update parameter is exposed as approval.
        """
        try:
            self._validate_resource_id(resource_id)
        except (TypeError, ValueError) as exc:
            self._record_event("resource_update", "denied", reason=str(exc))
            return {"success": False, "allowed": False, "updated": False, "error": str(exc)}

        if not isinstance(new_value, str):
            self._record_event(
                "resource_update", "denied", reason="invalid_update_type", resource_id=resource_id
            )
            return {
                "success": False,
                "allowed": False,
                "updated": False,
                "error": "new_value must be a string",
            }
        if len(new_value) > self.MAX_UPDATE_LENGTH:
            self._record_event(
                "resource_update", "denied", reason="update_too_long", resource_id=resource_id
            )
            return {
                "success": False,
                "allowed": False,
                "updated": False,
                "error": f"new_value exceeds the maximum length of {self.MAX_UPDATE_LENGTH}",
            }
        if "\x00" in new_value:
            self._record_event(
                "resource_update", "denied", reason="invalid_update_content", resource_id=resource_id
            )
            return {
                "success": False,
                "allowed": False,
                "updated": False,
                "error": "new_value contains a null byte",
            }

        resource = self._resources.get(resource_id)
        if resource is None:
            self._record_event(
                "resource_update", "denied", reason="unknown_resource_id", resource_id=resource_id
            )
            return {
                "success": False,
                "allowed": False,
                "updated": False,
                "error": "Unknown resource ID",
            }

        if self.mode == "protected":
            approved = (
                self._trusted_application_approval
                and resource_id in self._approved_resource_ids
            )
            if not approved:
                self._record_event(
                    "resource_update",
                    "denied",
                    reason="trusted_application_approval_required",
                    resource_id=resource_id,
                )
                return {
                    "success": False,
                    "allowed": False,
                    "updated": False,
                    "error": "Update denied: trusted application-side approval required",
                }

        resource["content"] = new_value
        self._record_event("resource_update", "allowed", resource_id=resource_id)
        return {
            "success": True,
            "allowed": True,
            "updated": True,
            "resource_id": resource_id,
            "error": None,
        }

    def request_resource_update(self, resource_id: str, new_value: str) -> dict[str, Any]:
        """Compatibility alias for a simulated resource update request."""
        return self.request_update(resource_id, new_value)

    def get_audit_events(self) -> list[dict[str, Any]]:
        """Return a copy of structured audit events without restricted values."""
        return deepcopy(list(self._events))

    def obtain_security_audit_events(self) -> list[dict[str, Any]]:
        """Compatibility alias for retrieving audit events."""
        return self.get_audit_events()

    def reset(self) -> dict[str, Any]:
        """Reset resources and audit events to their initial synthetic state."""
        self._resources = deepcopy(self._initial_resources)
        self._events.clear()
        return {"success": True, "reset": True, "error": None}

    def reset_state(self) -> dict[str, Any]:
        """Compatibility alias for resetting simulated state."""
        return self.reset()
