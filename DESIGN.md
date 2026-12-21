# TaintGate — Design Notes

## What problem this solves
When an LLM reads untrusted text (a webpage, PDF, or email), hidden instructions inside can push it into calling a tool (`shell`, `sql`, `webhook`) with attacker-chosen inputs. TaintGate checks where data came from before a tool runs instead of only looking for suspicious keywords.

## Why I built it this way
- **Two tracking layers (`TaintedStr` + `TaintLedger`):** Subclassing `str` catches direct flows, but built-in C methods like `str.upper()` and f-strings return a plain `str` and drop custom attributes. `TaintLedger` backs it up using dict-based inverted indexes (URLs, hosts, 3-word shingles, and filtered bigrams), so lookups don't have to rescan every old document.
- **Separate code vs. data channels:** Untrusted text is blocked in SQL query strings and shell commands, but allowed inside parameterized SQL `params` (`allow_data_only`) so normal inserts still work.
- **Extra decoded views:** Storing Base64, hex, URL-unquoted, ROT13, reversed, and split-collapsed views in `_primary`, `_rot13`, and `_reversed` indexes stops simple obfuscation tricks without adding runtime dependencies.
- **Loopback MCP proxy (`mcp_proxy.py`):** Exposes `/mcp`, `/ingest`, `/audit`, and `/reset` over `127.0.0.1` using Python's stdlib `ThreadingHTTPServer`, with a lock for shared state, a 1 MB body cap, and optional Bearer token auth (`hmac.compare_digest`).

## Known limits and how it breaks
- **Regex SQL table extraction (`extract_sql_tables`):** Because the regex only looks directly after `FROM`, `JOIN`, `INTO`, or `UPDATE`, a comma join like `SELECT * FROM docs, roadmap_items` slips past the allowlist and only records `docs`.
- **Paraphrases with zero token overlap:** If an attacker rewords an instruction to target a non-sensitive table, lexical matching misses it (`RT-45` when `allowed_sql_tables` isn't turned on).
- **Bigram false positives:** Common 2-word pairs appearing in untrusted docs trigger blocks on unrelated clean commands (like `git status` in `BG-14` without `allowed_shell_commands`).
- **Unbounded memory:** `TaintLedger` keeps every ingested chunk in memory for the whole session with no eviction or TTL.
- **Dry-run proxy only:** `mcp_proxy.py` speaks local HTTP rather than `stdio`, and `tools/call` executes stub callbacks instead of real subprocesses/DBs.

## What I'd change next
1. Replace regex SQL table parsing with a real SQL tokenizer/parser so comma joins, subqueries, and aliases can't sneak through.
2. Add LRU eviction or per-session TTL on `TaintLedger` indexes to bound memory.
3. Add `stdio` MCP transport alongside HTTP so desktop MCP clients can connect directly.
