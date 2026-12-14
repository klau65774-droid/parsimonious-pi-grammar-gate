# Topic Proposal — `parsimonious-pi-grammar-gate`

## 1. Orthogonal Gap on Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64)
Prior edge AI modules in this portfolio cover task queues, retries, caching, telemetry logging, event buses, JWT auth, schema validation, expression sandboxing, state machines, document storage, and unified diffs. A critical unaddressed bottleneck for local small language model (SLM) pipelines on Raspberry Pi 4B is **deterministic PEG grammar enforcement and streaming token-prefix verification** for structured tool calls, edge configurations, and safety policies without regex backtracking hangs or Python `RecursionError` crashes.

## 2. Selected Indie Upstream Library
- **Repository**: `erikrose/parsimonious` (`https://github.com/erikrose/parsimonious`)
- **Owner Type**: `User` (indie maintainer, excluded from big-tech org blocklist)
- **License**: MIT License (copyright preserved verbatim in `LICENSE`)
- **Pinned Version / Commit**: `0.11.0` (`eb79639859a9697a86c0992a045174a8856b5fb0`, committed `2025-11-12`)
- **Footprint**: 528 KB total repository size; compact pure-Python core (`parsimonious/` + `regex` dependency); upstream `pytest` baseline passes (`84 passed, 2 skipped`).

## 3. Reproducible Upstream Bottlenecks & Hardened Architecture
1. **RecursionError Stack Crash on Deeply Nested Payloads**: Unmodified `Expression._uncached_match` recurses per subexpression and crashes with `RecursionError` at nesting depth ~360–400 (and on 3 adversarial `nst/JSONTestSuite` cases). Our hardened explicit-stack iterative PEG VM (`run_hardened_peg`) eliminates Python stack recursion completely and enforces configurable AST nesting bounds (`max_depth`).
2. **Unbounded Packrat Cache & Regex Timeout**: Unmodified `parsimonious` retains unbounded `Node` trees in `cache[id(self)][pos]` and calls `regex.match()` without a timeout. Our hardened engine stores compact 2-int `(end_pos, node_count)` entries inside an O(1) bounded LRU `OrderedDict` (scaling down from 16,384 to 2,048 entries at 75°C and shedding at 80°C / 4 GB RAM cap) and passes `timeout=regex_timeout_s` on every regex evaluation.
3. **No Streaming SLM Prefix Support**: Unmodified `grammar.parse()` throws `ParseError` on every partial JSON/tool-call chunk. Our `stream_probe` engine uses `regex(..., partial=True)` + literal prefix tracking to separate `PARTIAL_VALID`, `COMPLETE`, and `INVALID_SYNTAX` token-by-token.
4. **Security & Durability Gaps**: Added strict RFC-8259 JSON admission (rejecting `NaN`, `Infinity`, duplicate keys, BOM, NUL bytes), anti-pickle opcode firewall, 15-class OOD credential redaction, and SQLite WAL (`synchronous=FULL`) audit persistence.

## 4. External Permissive Sealed Datasets
- `nst/JSONTestSuite` (MIT)
- `toml-lang/toml-test` (MIT)
- `ShishirPatil/gorilla` Berkeley Function Calling Leaderboard v4 (Apache-2.0)
