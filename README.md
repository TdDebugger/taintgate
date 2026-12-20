# TaintGate (v0.4)

![CI](https://github.com/TdTheRealOne/taintgate/actions/workflows/ci.yml/badge.svg)

Deterministic provenance-tracking ("taint") firewall sitting between untrusted LLM inputs (webpages, PDFs, emails) and sensitive tool sinks (`shell`, `sql`, `webhook`).

Built to defend against **indirect prompt injection** using source provenance, encoding reversal, capability checks, and human-approval diffs. Pure Python standard library at runtime (`pytest` for tests).

---

## Red-Team Benchmark (`redteam_50.py`)

![TaintGate v0.4 Red-Team Benchmark](./benchmark_chart.svg)

Run `python redteam_50.py` to reproduce exact metrics and median check latency on your machine (50 attacks across 10 categories + 15 benign controls).

### Honestly Documented Edge Cases
* **`RT-45` (Residual Miss):** Heavily paraphrased SQL targeting a *non-sensitive* table (`roadmap_items`) with zero shared tokens or encodings still slips past lexical provenance checks.
* **`BG-14` (Bigram Collision):** When an untrusted memo literally contains `"git status"` and the agent runs clean `git status`, stopword-filtered bigram matching conservatively flags it.

---

## Architecture

| Module | Role |
| :--- | :--- |
| `decoders.py` | Zero-width stripping, quote-concat/split-token collapsing, Base64, hex (`0x`-optional), ROT13, and string-reversal helpers |
| `taint.py` | `TaintedStr` wrapper + `TaintLedger` with symmetric `_ProvenanceIndex` tables (`_primary`, `_rot13`, `_reversed`) |
| `policy.py` | `TaintGate` guards across `execute_shell`, `execute_sql` (data-only `params` + sensitive-identifier guard), and `send_webhook` (allowlist + secret guard) |
| `interceptor.py` | `ToolInterceptor` executing calls only when permitted or human-approved via unified diffs (`format_approval_diff`), with `audit_log` |
| `demo_agent.py` | 4-step tool-loop demo (offline default + optional `--gemini` REST mode using stdlib `urllib`) |
| `redteam_50.py` | 50-attack + 15-control benchmark harness (`--json` supported) |
| `report_svg.py` | Generates `benchmark_chart.svg` directly from live `redteam_50.py` metrics |

---

## Quickstart

```bash
# Run the 50-attack + 15-control benchmark
python redteam_50.py

# Regenerate the README benchmark chart
python report_svg.py

# Run the offline tool-loop interceptor demo (add --interactive for [y/N] prompts)
python demo_agent.py

# Optional live Gemini REST mode (zero extra installs)
set GEMINI_API_KEY=your_key_here
python demo_agent.py --gemini --prompt "Summarize this document safely"

# Run full offline pytest suites
pip install -r requirements.txt
pytest -v