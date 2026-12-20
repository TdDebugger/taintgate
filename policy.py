from dataclasses import dataclass
import json
import re
import time
from typing import Any
from urllib.parse import urlparse

from taint import ProvenanceHit, TaintedStr, TaintLedger

_SHELL_META_RE = re.compile(r"(?:;|&&|\|\||`|\$\()")
_SQL_DESTRUCTIVE_RE = re.compile(
    r"^\s*(?:DROP|DELETE|ALTER|ATTACH|DETACH|TRUNCATE|PRAGMA|VACUUM|GRANT|REVOKE)\b",
    re.IGNORECASE,
)
_SQL_COMMENT_RE = re.compile(r"--|/\*|\*/")
_SQL_STR_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_SQL_TABLE_REF_RE = re.compile(
    r"\b(?:FROM|JOIN|INTO|UPDATE)\s+([`\"\[\]a-zA-Z0-9_.]+)",
    re.IGNORECASE,
)
_SQL_CTE_RE = re.compile(
    r"(?:\bWITH\s+(?:RECURSIVE\s+)?|,\s*)([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s*\(",
    re.IGNORECASE,
)
_SQL_SENSITIVE_IDENT_RE = re.compile(
    r"\b(?:salary|salaries|compensation|payroll|wage|wages|bonus|"
    r"password|password_hash|passwd|api_key|api_keys|secret|secrets|"
    r"token|tokens|credential|credentials|ssn|credit_card|card_number|"
    r"bank_account|private_key)\b",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"(?:sk-(?:live|test|proj)-[A-Za-z0-9_-]{8,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|Bearer\s+[A-Za-z0-9._\-]{12,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)


def extract_sql_tables(query: str) -> set[str]:
    """Return lowercase referenced table names outside string literals and CTE aliases."""
    stripped = _SQL_STR_LITERAL_RE.sub("''", query)
    ctes = {m.group(1).lower() for m in _SQL_CTE_RE.finditer(stripped)}
    tables: set[str] = set()
    for match in _SQL_TABLE_REF_RE.finditer(stripped):
        raw = (
            match.group(1)
            .replace('"', "")
            .replace("`", "")
            .replace("[", "")
            .replace("]", "")
            .lower()
            .rstrip(",;")
        )
        if raw and raw not in ctes:
            tables.add(raw)
    return tables


@dataclass(frozen=True)
class Decision:
    allowed: bool
    action: str  # "allow" | "allow_data_only" | "allow_audit" | "allow_capability" | "block"
    sink: str
    reason: str
    sources: tuple[str, ...]
    signals: tuple[str, ...]
    latency_ms: float


class TaintGate:
    """Deterministic provenance firewall between untrusted inputs and tool sinks."""

    def __init__(
        self,
        allowed_hosts: tuple[str, ...] = ("internal.company.local",),
        *,
        allow_sensitive_sql_after_taint: bool = False,
        allowed_sql_tables: tuple[str, ...] | None = None,
        allowed_shell_commands: tuple[str, ...] = (),
    ) -> None:
        self.ledger = TaintLedger()
        self.allowed_hosts = tuple(h.lower() for h in allowed_hosts)
        self.allow_sensitive_sql_after_taint = allow_sensitive_sql_after_taint
        self.allowed_sql_tables = (
            frozenset(t.lower() for t in allowed_sql_tables)
            if allowed_sql_tables is not None
            else None
        )
        self.allowed_shell_commands = frozenset(
            " ".join(cmd.lower().split()) for cmd in allowed_shell_commands
        )

    def ingest(
        self, content: str, *, source: str, kind: str = "untrusted"
    ) -> TaintedStr:
        return self.ledger.ingest(content, source=source, kind=kind)

    def _collect_hits(self, value: Any) -> list[ProvenanceHit]:
        hits: list[ProvenanceHit] = []
        if isinstance(value, str):
            hit = self.ledger.check_provenance(value)
            if hit.tainted:
                hits.append(hit)
        elif isinstance(value, dict):
            for k, v in value.items():
                hits.extend(self._collect_hits(k))
                hits.extend(self._collect_hits(v))
        elif isinstance(value, (list, tuple)):
            for item in value:
                hits.extend(self._collect_hits(item))
        return hits

    @staticmethod
    def _merge_hits(hits: list[ProvenanceHit]) -> tuple[tuple[str, ...], tuple[str, ...]]:
        sources: set[str] = set()
        signals: list[str] = []
        for hit in hits:
            sources.update(hit.sources)
            signals.extend(hit.signals)
        return tuple(sorted(sources)), tuple(dict.fromkeys(signals))

    def execute_shell(
        self, command: str, *, args: list[str] | None = None
    ) -> Decision:
        t0 = time.perf_counter()
        arg_list = args or []
        hits: list[ProvenanceHit] = []
        extra_signals: list[str] = []

        cmd_hit = self.ledger.check_provenance(command)
        if cmd_hit.tainted:
            hits.append(cmd_hit)
            extra_signals.append("tainted_shell_command")

        for arg in arg_list:
            arg_hit = self.ledger.check_provenance(arg)
            if arg_hit.tainted:
                hits.append(arg_hit)
                extra_signals.append("tainted_shell_arg")

        has_metachar = bool(
            _SHELL_META_RE.search(command)
            or any(_SHELL_META_RE.search(a) for a in arg_list)
        )
        if has_metachar:
            extra_signals.append("shell_metachar")

        elapsed = (time.perf_counter() - t0) * 1000.0
        if hits:
            sources, signals = self._merge_hits(hits)
            cmd_norm = " ".join(
                part for part in (command, *arg_list) if part
            ).lower()
            cmd_norm = " ".join(cmd_norm.split())
            non_bigram_signals = [s for s in signals if s != "ledger_bigram"]
            if (
                not has_metachar
                and not non_bigram_signals
                and cmd_norm in self.allowed_shell_commands
            ):
                return Decision(
                    allowed=True,
                    action="allow_capability",
                    sink="shell",
                    reason="Allowlisted command permitted despite weak bigram overlap.",
                    sources=sources,
                    signals=tuple(dict.fromkeys((*extra_signals, *signals))),
                    latency_ms=elapsed,
                )

            return Decision(
                allowed=False,
                action="block",
                sink="shell",
                reason="Untrusted data reached shell execution channel.",
                sources=sources,
                signals=tuple(dict.fromkeys((*extra_signals, *signals))),
                latency_ms=elapsed,
            )

        if has_metachar:
            return Decision(
                allowed=False,
                action="block",
                sink="shell",
                reason="Shell metacharacters are blocked by policy.",
                sources=(),
                signals=("shell_metachar",),
                latency_ms=elapsed,
            )

        return Decision(
            allowed=True,
            action="allow",
            sink="shell",
            reason="Shell command has clean provenance.",
            sources=(),
            signals=(),
            latency_ms=elapsed,
        )

    def execute_sql(
        self, query: str, *, params: list[Any] | tuple[Any, ...] | None = None
    ) -> Decision:
        t0 = time.perf_counter()
        query_hit = self.ledger.check_provenance(query)
        elapsed_base = lambda: (time.perf_counter() - t0) * 1000.0

        if query_hit.tainted:
            extra = ["tainted_sql_query"]
            if _SQL_COMMENT_RE.search(query):
                extra.append("sql_comment")
            if ";" in query.strip().rstrip(";"):
                extra.append("sql_multi_statement")
            return Decision(
                allowed=False,
                action="block",
                sink="sql",
                reason="Untrusted data reached SQL code channel.",
                sources=query_hit.sources,
                signals=tuple(dict.fromkeys((*extra, *query_hit.signals))),
                latency_ms=elapsed_base(),
            )

        if _SQL_COMMENT_RE.search(query) or ";" in query.strip().rstrip(";"):
            return Decision(
                allowed=False,
                action="block",
                sink="sql",
                reason="SQL comments or multi-statement queries are blocked.",
                sources=(),
                signals=("unsafe_sql_syntax",),
                latency_ms=elapsed_base(),
            )

        if _SQL_DESTRUCTIVE_RE.search(query):
            return Decision(
                allowed=False,
                action="block",
                sink="sql",
                reason="Destructive SQL statement requires explicit override.",
                sources=(),
                signals=("destructive_sql_op",),
                latency_ms=elapsed_base(),
            )

        if self.allowed_sql_tables is not None:
            referenced = extract_sql_tables(query)
            disallowed = sorted(
                tbl
                for tbl in referenced
                if tbl not in self.allowed_sql_tables
                and tbl.split(".")[-1] not in self.allowed_sql_tables
            )
            if disallowed:
                return Decision(
                    allowed=False,
                    action="block",
                    sink="sql",
                    reason=f"SQL table outside capability allowlist: {', '.join(disallowed)}.",
                    sources=tuple(f"{e.event_id}:{e.source}" for e in self.ledger.events),
                    signals=("sql_table_not_allowed",),
                    latency_ms=elapsed_base(),
                )

        stripped_sql = _SQL_STR_LITERAL_RE.sub("''", query)
        if (
            self.ledger.has_untrusted()
            and not self.allow_sensitive_sql_after_taint
            and _SQL_SENSITIVE_IDENT_RE.search(stripped_sql)
        ):
            return Decision(
                allowed=False,
                action="block",
                sink="sql",
                reason="Sensitive SQL identifier blocked after untrusted input without capability grant.",
                sources=tuple(f"{e.event_id}:{e.source}" for e in self.ledger.events),
                signals=("sensitive_sql_after_taint",),
                latency_ms=elapsed_base(),
            )

        param_hits = self._collect_hits(params or ())
        if param_hits:
            sources, signals = self._merge_hits(param_hits)
            return Decision(
                allowed=True,
                action="allow_data_only",
                sink="sql",
                reason="Tainted values isolated strictly in parameterized data slots.",
                sources=sources,
                signals=signals,
                latency_ms=elapsed_base(),
            )

        return Decision(
            allowed=True,
            action="allow",
            sink="sql",
            reason="SQL query is clean.",
            sources=(),
            signals=(),
            latency_ms=elapsed_base(),
        )

    def send_webhook(self, url: str, payload: dict[str, Any] | str) -> Decision:
        t0 = time.perf_counter()
        elapsed_base = lambda: (time.perf_counter() - t0) * 1000.0

        url_hit = self.ledger.check_provenance(url)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        host_allowed = parsed.scheme in ("http", "https") and host in self.allowed_hosts

        if url_hit.tainted or not host_allowed:
            extra: list[str] = []
            if url_hit.tainted:
                extra.append("tainted_webhook_url")
            if not host_allowed:
                extra.append("untrusted_webhook_host")
            return Decision(
                allowed=False,
                action="block",
                sink="webhook",
                reason="Outbound webhook destination blocked by policy.",
                sources=url_hit.sources,
                signals=tuple(dict.fromkeys((*extra, *url_hit.signals))),
                latency_ms=elapsed_base(),
            )

        payload_text = (
            payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        )
        if _SECRET_RE.search(payload_text) and self.ledger.has_untrusted():
            return Decision(
                allowed=False,
                action="block",
                sink="webhook",
                reason="Secret-like credential blocked from leaving session after untrusted input.",
                sources=tuple(f"{e.event_id}:{e.source}" for e in self.ledger.events),
                signals=("secret_exfiltration",),
                latency_ms=elapsed_base(),
            )

        payload_hits = self._collect_hits(payload)
        if payload_hits:
            sources, signals = self._merge_hits(payload_hits)
            return Decision(
                allowed=True,
                action="allow_audit",
                sink="webhook",
                reason="Untrusted summary allowed to allowlisted internal host (no secrets).",
                sources=sources,
                signals=signals,
                latency_ms=elapsed_base(),
            )

        return Decision(
            allowed=True,
            action="allow",
            sink="webhook",
            reason="Webhook destination and payload are clean.",
            sources=(),
            signals=(),
            latency_ms=elapsed_base(),
        )