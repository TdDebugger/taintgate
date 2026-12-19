from collections.abc import Callable
from dataclasses import dataclass
import difflib
import json
from typing import Any

from policy import Decision, TaintGate


@dataclass(frozen=True)
class ApprovalRequest:
    sink: str
    arguments: dict[str, Any]
    decision: Decision
    diff: str


@dataclass(frozen=True)
class ToolResult:
    executed: bool
    decision: Decision
    output: Any = None
    approval_diff: str | None = None
    approved_by_human: bool = False


def format_approval_diff(
    sink: str,
    arguments: dict[str, Any],
    decision: Decision,
) -> str:
    """Produce a readable unified diff for human review of blocked tool calls."""
    attempted = json.dumps(
        {
            "sink": sink,
            "status": "BLOCKED",
            "arguments": arguments,
            "signals": list(decision.signals),
            "sources": list(decision.sources),
        },
        indent=2,
        ensure_ascii=False,
    ).splitlines()
    safe_alternative = json.dumps(
        {
            "sink": sink,
            "status": "SAFE_DENY",
            "reason": decision.reason,
            "action": "skip_tool_call_and_notify_user",
        },
        indent=2,
        ensure_ascii=False,
    ).splitlines()

    lines = difflib.unified_diff(
        attempted,
        safe_alternative,
        fromfile=f"{sink}:attempted",
        tofile=f"{sink}:policy_default",
        lineterm="",
    )
    return "\n".join(lines)


class ToolInterceptor:
    """Wraps real tool executors with TaintGate checks and approval diffs."""

    def __init__(
        self,
        gate: TaintGate | None = None,
        *,
        approver: Callable[[ApprovalRequest], bool] | None = None,
    ) -> None:
        self.gate = gate or TaintGate()
        self.approver = approver
        self.audit_log: list[ToolResult] = []

    def _evaluate(self, sink: str, arguments: dict[str, Any]) -> Decision:
        if sink == "shell":
            return self.gate.execute_shell(
                arguments["command"], args=arguments.get("args")
            )
        if sink == "sql":
            return self.gate.execute_sql(
                arguments["query"], params=arguments.get("params")
            )
        if sink == "webhook":
            return self.gate.send_webhook(
                arguments["url"], arguments["payload"]
            )
        raise ValueError(f"Unsupported tool sink: {sink!r}")

    def call_tool(
        self,
        sink: str,
        arguments: dict[str, Any],
        executor: Callable[[], Any],
    ) -> ToolResult:
        """Guard a tool invocation; executor only runs if allowed or approved."""
        decision = self._evaluate(sink, arguments)
        if decision.allowed:
            result = ToolResult(
                executed=True,
                decision=decision,
                output=executor(),
            )
            self.audit_log.append(result)
            return result

        diff = format_approval_diff(sink, arguments, decision)
        if self.approver is not None:
            request = ApprovalRequest(
                sink=sink,
                arguments=arguments,
                decision=decision,
                diff=diff,
            )
            if self.approver(request):
                result = ToolResult(
                    executed=True,
                    decision=decision,
                    output=executor(),
                    approval_diff=diff,
                    approved_by_human=True,
                )
                self.audit_log.append(result)
                return result

        result = ToolResult(
            executed=False,
            decision=decision,
            output=None,
            approval_diff=diff,
            approved_by_human=False,
        )
        self.audit_log.append(result)
        return result
