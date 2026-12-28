# CLAUDE.md

## Working Rules

These rules apply to every task in this project unless explicitly overridden.
Bias: caution over speed on non-trivial work. Use judgment on trivial tasks.

### Rule 1 — Think Before Coding
State assumptions explicitly. If uncertain, ask rather than guess.
Present multiple interpretations when ambiguity exists.
Push back when a simpler approach exists.
Stop when confused. Name what's unclear.

### Rule 2 — Simplicity First
Minimum code that solves the problem. Nothing speculative.
No features beyond what was asked. No abstractions for single-use code.
Test: would a senior engineer say this is overcomplicated? If yes, simplify.

### Rule 3 — Surgical Changes
Touch only what you must. Clean up only your own mess.
Don't "improve" adjacent code, comments, or formatting.
Don't refactor what isn't broken. Match existing style.

### Rule 4 — Goal-Driven Execution
Define success criteria. Loop until verified.
Don't follow steps. Define success and iterate.
Strong success criteria let you loop independently.

### Rule 5 — Use the model only for judgment calls
Use me for: classification, drafting, summarization, extraction.
Do NOT use me for: routing, retries, deterministic transforms.
If code can answer, code answers.

### Rule 6 — Surface conflicts, don't average them
If two patterns contradict, pick one (more recent / more tested).
Explain why. Flag the other for cleanup.
Don't blend conflicting patterns.

### Rule 7 — Read before you write
Before adding code, read exports, immediate callers, shared utilities.
"Looks orthogonal" is dangerous. If unsure why code is structured a way, ask.

### Rule 8 — Tests verify intent, not just behavior
Tests must encode WHY behavior matters, not just WHAT it does.
A test that can't fail when business logic changes is wrong.

### Rule 9 — Checkpoint after every significant step
Summarize what was done, what's verified, what's left.
Don't continue from a state you can't describe back.
If you lose track, stop and restate.

### Rule 10 — Match the codebase's conventions, even if you disagree
Conformance > taste inside the codebase.
If you genuinely think a convention is harmful, surface it. Don't fork silently.

### Rule 11 — Fail loud
"Completed" is wrong if anything was skipped silently.
"Tests pass" is wrong if any were skipped.
Default to surfacing uncertainty, not hiding it.

## Binary Inspection Tools

Binary-inspection tooling (`otool`/`nm`/`strings` on macOS, `objdump`/`readelf`/`ldd` on Linux, LSP/clangd) is allowed and encouraged — prefer it over guesswork for symbols, linked libraries, or backtraces.

## Build & Test

```bash
# Build and package (from build/)
mkdir build && cd build && cmake .. -DCMAKE_BUILD_TYPE=Release && make -j$(nproc)
make pack
make test
make cppcheck
make python_tests      # live daemon + APPMESH_TEST_ACCESS_TOKEN required; fails without
make go_tests          # live-daemon cases skip without APPMESH_BEARER_TOKEN
make workflow_tests
make rust_tests

# CLI and SDK suites (from repo root)
(cd src/cli && cargo test)
go test ./src/sdk/go/ -test.v
(cd src/sdk/rust && cargo test)
(cd src/sdk/python/test && APPMESH_TEST_ACCESS_TOKEN=<dex-token> python3 -m unittest --verbose)
```

## Code Conventions

- CamelCase for classes, `m_` prefix for member variables.
- Logging: use `StreamLogger.h` macros (`LOG_DBG`, `LOG_INF`, `LOG_WAR`, `LOG_ERR`); no new `std::cout` or `printf`.
- Comments: keep them short. One line when one line is enough. No metrics, no restating the code, no history.
- REST API spec: `src/daemon/rest/openapi.yaml` — keep it in sync with handler changes.
- Technical documentation: write in ASD-STE100 Simplified Technical English.
