# Architecture notes (expert pass, v1.1)

## Design goals

1. **Fail closed** on hostile inputs (timeouts, byte caps, integrity mismatch).
2. **Zero runtime deps** — a trust/security CLI should not widen its own supply chain.
3. **Thin CLI / thick library** — `cli.ts` parses argv and maps exit codes; everything else is testable without a process spawn.
4. **Deterministic heuristics** — no LLM on the hot path; `SCANNER_VERSION` invalidates caches when rules change.

## Module graph

```
cli.ts
  └─ audit.ts
       ├─ agent-config.ts → rules.ts
       ├─ registry.ts → http.ts
       ├─ integrity.ts
       ├─ tarball.ts → rules.ts
       ├─ cache.ts
       └─ concurrency.ts
```

## Optimizations shipped

| Problem in v1.0 | Fix in v1.1 |
| --- | --- |
| Unbounded `fetch().arrayBuffer()` | `http.fetchCapped` — timeout + content-length + streaming byte count |
| Gzip bomb → OOM | `gunzipSync(..., { maxOutputLength })` + tar entry/byte caps |
| Every tar file buffered | Only “interesting” files ≤ `maxFileScanBytes` kept in memory |
| Symlinks ignored poorly | Explicitly skip type `1`/`2` link entries |
| No SRI check | `verifySri` against `dist.integrity` (sha512/256/1) via `node:crypto` |
| Serial hint audits | `mapPool` with concurrency 4 |
| Re-fetch same package in one run | LRU cache keyed by `name@version|integrity|meta` |
| CLI always loaded audit graph | Lazy `import()` after `--help` / usage errors |
| Finding spam | Dedupe by `id+severity` (one hit per rule) |
| Opaque failures | `AuditError` → exit 2 (usage) / 3 (network) |

## Limits (`src/limits.ts`)

Tune here, not with magic numbers scattered across files:

- packument 32MB · tarball 64MB · unpacked 256MB
- 20k tar entries · 1.5MB/file scan · 80 files/package
- 30s fetch timeout · 4-way concurrency · 64-entry LRU

## What we deliberately did *not* do

- **No tsup/bundle** yet — `tsc` ESM keeps stack traces honest; bundle later if cold-start matters more than debuggability.
- **No `tar` / `ssri` deps** — reimplemented the narrow slice we need; revisit only if ustar edge cases (pax) become real false negatives.
- **No AST analysis** — regex heuristics are fast and good enough for v1; AST (via oxc) is a v2 upgrade for obfuscation depth.
- **No dual CJS** — Node 18+ ESM-only matches modern CLI consumers.

## Exit code contract

| Code | Meaning |
| --- | --- |
| 0 | Success, no findings at/above `--fail-on` |
| 1 | Findings at/above threshold (CI gate) |
| 2 | Usage / parse / integrity config errors |
| 3 | Network / not-found / IO |
