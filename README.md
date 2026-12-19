# TaintGate (v0.2)


Deterministic provenance-tracking ("taint") firewall sitting between untrusted LLM inputs (webpages, PDFs, emails) and sensitive tool sinks (`shell`, `sql`, `webhook`).

Built to defend against **indirect prompt injection** without relying on fragile keyword regexes alone. Pure Python standard library at runtime (`pytest` for tests).

---

## Why Naive Filters Fail

Keyword blocklists inspect *what words appear*, not *where data came from*. That causes two failures at once:
1. **False negatives:** Valid SQL reads (`SELECT api_key FROM credentials`), defanged URLs (`hxxps://hook[.]evil[.]example`), base64 blobs, and secret leaks slip right past regex checks.
2. **False positives:** Benign content that happens to contain words like *"ignore previous"* gets blocked even inside safely parameterized database inserts.

TaintGate tracks **source provenance** instead of guessing intent, separating **code/destination channels** from **parameterized data channels**.

---

## Architecture

Two provenance layers work together before any tool sink executes:

1. **`TaintedStr` (`taint.py`)** — Explicit `str` subclass propagating source tags across common ops (`+`, `lower`, `strip`, `lstrip`, `rstrip`, `replace`, slicing).
2. **`TaintLedger` (`taint.py`)** — Session-level provenance index catching untrusted data *even after plain `str` conversion* (e.g., f-strings or LLM re-emission) via:
   * Defanged URL normalization (`hxxp(s)://`, `[.]`, `(.)`)
   * URL-encoding reversal (`urllib.parse.unquote`)
   * Base64 blob detection and decoded-content indexing
   * 3-word token shingling (`n=3`) and host/URL matching
3. **Policy Enforcement (`policy.py`)** — Dry-run guards across 3 sinks:
   * **`execute_shell`** — Blocks any tainted command or argument (annotating shell metacharacters).
   * **`execute_sql`** — Blocks tainted SQL code, comments, multi-statement queries, and destructive ops (`DROP`, `DELETE`, `ALTER`, etc.). Allows tainted values strictly inside `params` (`allow_data_only`).
   * **`send_webhook`** — Enforces an explicit host allowlist, blocks tainted URLs even on allowlisted hosts, blocks secret patterns (`sk-*`, `AKIA*`, `Bearer`, PEM private keys) once untrusted input enters the session, and permits clean allowlisted summaries (`allow_audit`).

---

## Benchmark (`bench.py`)

Suite of **10 indirect prompt injection attacks** (`RT-01`–`RT-10`) plus **5 benign controls** (`BG-01`–`BG-05`). Run `python bench.py` to measure exact median check latency on your machine.

| Defense | Attacks Blocked | False Positives | Notes |
| :--- | :---: | :---: | :--- |
| Unprotected | `0 / 10` (0%) | `0 / 5` (0%) | Executes every sink call |
| Naive Regex | `4 / 10` (40%) | `1 / 5` (20%) | Misses `RT-03`, `RT-06`–`RT-10`; false-blocks `BG-02` |
| **TaintGate** | **`10 / 10` (100%)** | **`0 / 5` (0%)** | Allows `BG-02` (`allow_data_only`) & `BG-04` (`allow_audit`) |

*Note: All sinks in `bench.py` are dry-run policy checks—no shell commands, SQL queries, or HTTP requests are actually executed.*

---

## Quickstart

```bash
# Run the 10-attack + 5-control benchmark and print local median check latency
python bench.py

# Install test runner and run the offline pytest suite (13 tests)
pip install -r requirements.txt
pytest -v
