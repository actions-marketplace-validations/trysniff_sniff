# Changelog

All notable changes to Sniff will be documented here.

## 0.3.0 - 2026-12-19

- Add compiler-backed semantic indexing (`sniff indexers`) in isolated sandboxes with a persistent cache so repeat and scoped runs skip re-indexing.
- Add whole-repository structural analysis covering cross-file contract drift, dead internal and test-only call subgraphs, multi-hop forwarding chains, scattered workflow state, and callee side-effect summaries.
- Add `## Subsystem Rollups` and `## Cross-File Contract Drift (Advisory)` sections to `sniff-report.md` to group related findings and explain simplification tradeoffs.
- Redesign `sniff-report.md` into a ranked, verified-first report separating verified edits, advisory findings, edits rejected by checks, and unresolved reviews.
- Keep evidence-backed findings as advisory (dropping unverified patches) instead of hiding them when a generated edit cannot be validated.
- Add `--only <PATH>` and `--diff <REV>` to review selected files or git diffs while still indexing the full repository.
- Add durable scan journals with `sniff status`, `sniff resume`, and `--budget-usd` pause-and-resume controls.
- Remove the legacy optional file-level review mode in favor of exhaustive method reviews.
- Support root `tsconfig.json` `"include"` globs on Windows and Python `@overload`-backed implementations during compiler indexing.
- Update `zip` (`9.7.3`) and `rustls` (`0.23.49`) dependencies to resolve security advisories.

## 0.2.2 - 2026-08-06

- Preserve function-valued object properties when their owning object has repository consumers.
- Split malformed method batches and retry at smaller granularity before emitting `Unresolved`.
- Distinguish emitted response records from trusted resolved method verdicts in reports.
- Include exhausted validation attempts in token and cost totals.
- Recalibrate conservative runtime estimates from the measured Ky validation run.
- Resolve Kotlin private-constructor companion invocations and fluent calls split by comments.
- Reject AI dead-code claims unless the closed-world private-unused proof is established.
- Recognize Python data-model methods as implicit protocol boundaries.
- Resolve Go receiver calls, function callbacks, grouped module imports, interface boundaries, and build-tag alternatives.
- Publish adjudicated TypeScript, Kotlin, Rust, Python, and Go validation studies covering 1,209 methods.

## 0.2.1 - 2026-08-05

- Add offline `sniff doctor` checks and an explicit `doctor --probe` provider request.
- Add no-LLM `sniff --estimate` cost and runtime ranges with pre-scan confirmation.
- Support provider-specific payloads for DeepSeek, OpenAI, Anthropic, and OpenRouter-compatible endpoints.
- Share configured pricing between pre-scan estimates and final reports.
- Expand the public quickstart, provider examples, privacy warning, and measured dogfood proof.

## 0.2.0 - 2026-08-04

- Review every discovered method with separate intent and adversarial semantic passes.
- Require exact evidence, contract impact, dependency proof, and a behavior-preserving simplification for findings.
- Preserve unresolved contract questions as explicit non-successful analysis results.
- Add typed symbol and call resolution across Python, JavaScript, TypeScript, Rust, Go, and Kotlin.
- Add same-file method batching, bounded concurrency, prompt caching metrics, durable checkpoints, and targeted response repair.
- Add intent-based semantic gold cases and verified dogfood coverage for Bumpkin, Brandset, Pillit, and Sniff.
- Split analyzer dossiers, structural proofs, language contracts, method refinement, symbol resolution, and their tests into focused modules.
