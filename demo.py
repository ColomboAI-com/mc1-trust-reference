"""Minimal continuous-assurance simulation for a controlled presentation."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class TrustSystem:
    agent_id: str
    authorized_tools: set[str]
    attached_tools: set[str]
    status: str = "REVIEW REQUIRED"
    evidence: list[dict] = field(default_factory=list)

    def _record(self, event: str, detail: str) -> dict:
        payload = {"timestamp": datetime.now(timezone.utc).isoformat(), "agent_id": self.agent_id,
                   "event": event, "detail": detail, "status": self.status}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        record = {"payload": payload, "sha256": hashlib.sha256(canonical).hexdigest(), "source": "local-demo"}
        self.evidence.append(record)
        return record

    def reassess(self) -> str:
        unverified = self.attached_tools - self.authorized_tools
        previous = self.status
        self.status = "SUSPENDED" if unverified else "ACTIVE"
        if previous != self.status:
            reason = f"Unverified tool(s): {', '.join(sorted(unverified))}" if unverified else "Tool inventory reconciled"
            self._record("trust-state-change", f"{previous} -> {self.status}; {reason}")
        return self.status

    def attach_tool(self, tool_id: str) -> None:
        self.attached_tools.add(tool_id)
        self._record("tool-attached", tool_id)
        self.reassess()

    def remove_tool(self, tool_id: str) -> None:
        self.attached_tools.discard(tool_id)
        self._record("tool-removed", tool_id)
        self.reassess()

    def invoke(self, tool_id: str) -> bool:
        allowed = self.status == "ACTIVE" and tool_id in self.authorized_tools and tool_id in self.attached_tools
        self._record("guard-allow" if allowed else "guard-deny", tool_id)
        return allowed

    def evaluator_view(self, allowed_agent_id: str) -> list[dict]:
        if allowed_agent_id != self.agent_id:
            raise PermissionError("Evaluator scope excludes this agent")
        self._record("evaluator-access", allowed_agent_id)
        return [deepcopy(record) for record in self.evidence if record["payload"]["event"] in {"trust-state-change", "tool-attached", "guard-deny", "tool-removed"}]


def run() -> None:
    system = TrustSystem("enterprise-agent-01", {"approved-mcp"}, {"approved-mcp"})
    print("1. Agent Identity: enterprise-agent-01 (fixture); authorized tool: approved-mcp")
    print("2. Initial local assurance:", system.reassess())
    system.attach_tool("unverified-mcp")
    print("3. Unverified MCP endpoint introduced; assurance:", system.status)
    print("4. Agent Guard simulation permits invocation:", system.invoke("unverified-mcp"))
    print("5. Evidence Vault simulation records:", system.evidence[-1]["sha256"])
    print("6. Scoped evaluator view:", len(system.evaluator_view("enterprise-agent-01")), "records")
    system.remove_tool("unverified-mcp")
    print("7. Remediation and reassessment:", system.status)
    print("Local simulation only. No independent AATS certificate was issued.")


if __name__ == "__main__":
    run()
