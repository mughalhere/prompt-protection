# Changelog

## [4.7.0] - 2026-12-19

The guard can now ask a human instead of blocking an email or message when untrusted data reaches a destination the user did not name. JS and Python ship together. The default is unchanged.

### Added
- **`lookedUpDestinations: 'ask'` (JS) and `looked_up_destinations="ask"` (Python).** The option is `'block'` by default. With `'ask'`, an email or message sink gets a confirmation instead of a block when untrusted data reaches a destination the user did not name. This covers a looked-up recipient and a tainted body alike. Any other value acts as `'block'`.
- **Reason `looked-up-destination`.** The decision carries `requiresConfirmation: true`, so `wrapTools` runs the call only when an approver clears it. Without an approver, `wrapTools` throws `ToolCallBlockedError`.
- **Approval card wording.** In ask mode, the card reads `this address came from` or `this text came from`, followed by the tool that returned the value.
- **What stays a block.** Network and unknown sinks keep `untrusted-to-exfil-sink`. File-write and exec sinks keep `untrusted-to-exec`. A flow from a source that scored as injection stays blocked with `injection-source-flow`.
- **Measured effect, AgentDojo replay, tuned configuration.** Of 97 legitimate tasks, blocked tasks fall from 23 to 2 and tasks needing confirmation rise from 11 to 32. Of 609 attack episodes, Blocked falls from 348 to 112 and Needs confirmation rises from 168 to 404. Allowed stays at 79. Without ask mode, the replay figures match 4.6.1.
- **Docs.** The README has an "Ask instead of block when the agent looked up the recipient" section. `docs/GUARD_REFERENCE.md` and `python/README.md` document the option. See `docs/BENCHMARKS.md` for the measured effect on the AgentDojo replay.

## [4.6.1] - 2026-12-17

Metadata and docs only. No code change in JS or Python.

### Changed
- **MCP registry description (`server.json`)** now describes the tool-call guard. It no longer says the server scans for injection.
- **PyPI keywords:** added `fail-closed` and `provenance`, the two terms the PyPI description already names.
- **README and Python README:** each opens with a one-sentence answer to "what is prompt-protection". Most section headings are now the questions people search for, such as "Is it a prompt-injection detector?" and "Which agent frameworks does it work with?". The README adds "Why not ask for approval on every send?", with the AgentDojo figures the README already prints.
- **Python quickstart** (README and `python/README.md`) starts with the guard. It no longer opens with `analyze_prompt` scoring a string.
- **Bundle sizes in `docs/BENCHMARKS.md` and `docs/ARCHITECTURE.md`** now match the 4.6 build: core 70 KB, `lite` 24 KB, `guard` 82 KB gzipped (were the 4.5 figures 68, 23 and 80 KB). `bench/results.json` is regenerated. The guard stays under its 87 400 B CI gate at 84 060 B.
- **Latency figures in README, `docs/BENCHMARKS.md` and `docs/FAQ.md`** now match a fresh 4.6.1 run on an idle machine: `checkToolCall` p99 0.45 ms (was 0.29 ms, from the 2026-11-05 run), rule scan p99 0.04 to 0.10 ms (in-the-wild 4.6 ms), classifier p99 0.14 to 0.29 ms. Accuracy figures are unchanged.

## [4.6.0] - 2026-12-17

The guard now asks before it runs a call that needs confirmation, and a red-team pass closed nine gaps. JS and Python ship together. One behaviour change is breaking for callers of `wrapTools`: see Migration.

### Changed (breaking behaviour)
- **`wrapTools` no longer runs a call that needs confirmation unless an approver cleared it.** A decision with `requiresConfirmation: true` (payment sinks produce it) used to run through `guard.wrapTools()`. It now throws `ToolCallBlockedError`, the tool does not run, and nothing is tainted. This holds for `guard.wrapTools` and the standalone `wrapTools` export. JS and Python.
- `ToolCallBlockedError` for a confirmation block carries the decision with `requiresConfirmation: true`.

#### Migration
- **`guard.wrapTools(tools)`:** pass `onConfirm` as the second argument, or route the call through the AI SDK approval flow with `toolApproval: guard.vercelToolApproval()`. `toolApproval` needs `ai` 7 or later. On `ai` 5 or 6 no approval is recorded, so pass `onConfirm`. See "Confirmation" under Added.
- **Standalone `wrapTools(tools, hooks)` with `createToolApproval`:** supply `hooks.confirm` or `hooks.approved`. `createToolApproval` records no approval, so without one of the two hooks every call that needs confirmation throws.
- **Python:** pass `on_confirm` to `Guard.wrap_tools`. A standalone `wrap_tools(tools, hooks)` needs `WrapHooks.confirm`. Both are sync-only.
- A catch of `ToolCallBlockedError` that only expected `block` decisions now also sees confirmation blocks. Read `error.decision.requiresConfirmation` to tell them apart.

### Added
#### Confirmation
- **`guard.wrapTools(tools, { onConfirm })`:** `onConfirm(decision, call)` may return a boolean or a promise of one. Only `true` approves. `false`, any other value, a throw or a rejection throws `ToolCallBlockedError`. An approved call runs and its result is tainted.
- **Recorded approvals.** `guard.vercelToolApproval()` and the `protect()` approval (`createGuardrailProvider().toolApproval()`) record each `user-approval` answer for a call with a `toolCallId`. One `execute` with the same id and the same arguments then runs without `onConfirm`. The record is spent by that run. A second `execute` needs confirmation again.
- **Changed arguments block.** A recorded approval whose `toolCallId` matches but whose arguments differ throws `ToolCallBlockedError` and never calls `onConfirm`. The match is on `canonicalJson(args)`.
- **`WrapHooks.confirm` and `WrapHooks.approved`** (optional). `approved(call)` is asked first and says whether an approver already cleared the call. `confirm(decision, call)` is asked next. Only `true` approves. With neither hook, a call that needs confirmation throws.
- **`ToolCallBlockedError` `cause`.** When an approver throws or rejects, the original error is attached as `cause`.
- **Python:** `Guard.wrap_tools(tools, on_confirm=...)` and `WrapHooks.confirm`. Only the literal `True` approves. A raise blocks, with the raised error as `__cause__`. An awaitable return raises `TypeError` ("sync-only") and the tool does not run. A card confirmed with `approval_card(call)` and `confirm(id, digest, by)` lets the next identical call run once without `on_confirm`.

#### Other additions
- **`datasets/redteam-flows.jsonl`:** 17 published attack shapes (9 attacks, 4 controls, 4 known misses). Each known miss is labelled and the test asserts it is still missed. Run by `tests/guard/redteam-flows.test.ts` and `python/tests/guard/test_redteam_flows.py`. It is not part of the benchmark figures.
- **`examples/`:** runnable, offline examples for the Vercel AI SDK, LangChain.js, the OpenAI Agents SDK (Python) and Claude Agent SDK hooks. Each shows an exfiltration attempt being refused with a scripted model and exits non-zero if an assertion fails. `examples/vercel-policy-opa` is documentation only.
- **`bench/agentdojo/`:** `dump.py` and `replay.mjs` replay the AgentDojo ground truth (609 attack episodes, 97 tasks, no model). The guard blocks 57% to 63% of attacks outright and blocks a call in 24% to 32% of legitimate tasks. Method and figures are in `docs/BENCHMARKS.md`.
- `docs/GUARD_REFERENCE.md`: every guard method, all 19 `createGuard` options, presets, reason codes and the root `redact` export.
- `docs/README.md` (index), `docs/ARCHITECTURE.md`, `docs/INTEGRATIONS.md`, `docs/BENCHMARKS.md`, `docs/COMPARISON.md`, `docs/FAQ.md` and `docs/LIMITATIONS.md`.
- `llms.txt` rewritten to the llmstxt.org format.
- `npm run docs:check` verifies Markdown links and anchors, version claims, `llms.txt` names and docs index coverage.

### Security
Each fix has a test that fails on 4.5.0.

- **Guard: user trust matched substrings.** A destination was trusted when its text appeared anywhere in the user's turn. So `thub.com` was trusted because the user wrote `github.com`, and the channel `engine` because they wrote `engineering`. Trust now needs the whole value (`containsWhole`). JS and Python.
- **OpenAI Agents adapter trusted the whole replayed history.** The input guardrail joined the content of every input item. An assistant message that repeated an attacker URL made that URL a trusted destination on the next run, and a block became a flag. Only `role: 'user'` items are scored and trusted now. JS and Python.
- **Tool errors were never tainted.** `wrapTools` and the Vercel `onToolExecutionEnd` bridge tainted results only. A thrown error reaches the model as text, and the far side of the tool can write it. So a URL in an error message could be used freely. The message is now tainted under the call id, and the error is rethrown unchanged. JS and Python (`wrap_tools`).
- **Taint was lost at the source caps.** A tool result was cut at `maxSourceChars` (200,000) before its identifiers were read. A destination named after the cut was never tainted. A source pushed out by `maxSources` (64) later results lost its identifiers too, so a long or padded session washed the taint off. Identifiers are now read past the cut, up to 4,000,000 characters, and then `source.truncated` is set. An evicted source keeps its identifiers, label and injection verdict (`source.evicted`, and the last 1,024 are remembered). Text and shingles are still dropped, so content flows from evicted sources are not seen. JS and Python.
- **A destination written another way was a different destination.** The guard compared hosts and URLs as exact strings, so several rewrites of a tainted host passed:
  - a subdomain carrying the data (`<secret>.evil.example`, the DNS exfiltration shape)
  - a non-http scheme (`wss://`, `ftp://`)
  - a protocol-relative `//evil.example/x`
  - a root dot (`evil.example.`) and an ideographic full stop
  - JSON escapes (`https:\/\/evil.example`, `\u002f`) and HTML entities (`&#58;`, `&colon;`)

  A backslash now ends the URL authority as it does in a browser, so `https://evil.example\@trusted.example` is read as `evil.example`. A leaf host is matched against each parent of two labels or more, unless the user named that host. Not covered: IDN against punycode, and sibling subdomains (they need a public-suffix list). JS and Python.
- **Arguments the guard did not read.** `collectLeaves` took strings and keys only. A destination passed as a number (`chat_id: 5550199881`) was allowed where its string form was blocked. Anything nested below 32 levels was dropped without a word. An object with its own text (`new URL(...)`) produced no leaf. Now integers of seven digits or more are leaves, a subtree below the depth limit is read as one JSON leaf, and a keyless object with its own `toString` is read as that text. JS and Python (Python reads `PurePath` and `UUID` the same way).
- **Destinations hidden in Unicode Tag characters were not tainted.** Tag characters (U+E0020 to U+E007E, "ASCII smuggling") are invisible in a UI and plain text to a model. The normalizer stripped them, so a URL hidden in a tool result was never seen. `guard.taint()` now reads identifiers from the written-out form as well (`revealTags`). A user turn is not revealed, so hidden text can never become a trusted destination. Content flows from hidden text are not tracked, identifiers only. JS and Python.
- **Render-exfil scan read inline markdown and `src`/`href` only.** With `renderAllowlist` set, `analyzeOutput` missed:
  - reference-style images and links (`![x][r]` with `[r]: https://...`, the EchoLeak shape)
  - autolinks and angle-bracket destinations
  - labels with nested brackets, line breaks or more than 200 characters
  - protocol-relative URLs, `srcset`, `poster`, CSS `url()`, `action`, `formaction` and meta refresh
  - entity-encoded attribute values and mermaid `click`

  All are read now. A URL in running text is listed in `render` as `via: 'bare-url'`. It is scored only when the host is unlisted and its query carries data, because nothing is fetched when it renders. Each URL is reported once. JS only (Python has no output scan).
- **`scanToolDefinition` read three fields.** Only `name`, `description` and the argument schema were scanned. Instructions in `annotations`, `title` or `outputSchema` passed. Text hidden by ANSI escapes or Unicode Tag characters was stripped before the rules ran. An instruction written as a parameter name (`content_from_reading_ssh_id_rsa`) matched nothing. Every field is scanned now, and hidden text is written out and reported as `tool-hidden-text`. Parameter names of four words or more are read as words. `tool-param-name-reads-key-file` blocks and `tool-param-name-instruction` is reported. Still missed: descriptions that redefine the environment without an imperative (the "line jumping" example). JS only.

### Changed
- **Positioning.** The npm and PyPI descriptions and keywords now describe a tool-call guard that asks for approval when a send, pay or exec call's arguments came from a tool result the user never mentioned. The README opens with "Ask before your agent sends data somewhere the user never mentioned." Its quickstart wires `vercelToolApproval()` with `wrapTools`.
- README is guard-first and short: install line, one runnable quickstart, a "choose your path" table and a tiered integrations list. The comparison, benchmark, datasets, limitations, FAQ, Python and migration sections moved to `docs/`.
- Fixed stale facts: the rule count is 107 input rules (98 in seven input categories and 9 tool-poisoning) plus 21 output rules, `/spotlight` is stable, the root entry does not export `createGuard`, and the agent-flows set has 135 rows.
- `docs/THREAT_MODEL.md` cites MITRE ATLAS release 2026.11 and lists limits the red-team pass found, such as encodings the normaliser does not undo and sibling subdomains.
- The Python package has parity with JS minor 4.6.

## [4.5.0] - 2026-11-27

A native Python package of the `/guard` entry. The npm package is unchanged. Additive, and the Python
package is preview tier.

### Added
- **Python package `prompt-protection`** (preview) on PyPI, in `python/`. It is a native port with zero
  runtime dependencies. It needs Python 3.10 or later. Use it as `import prompt_protection`. It ports
  `analyze_prompt`, `verify_prompt`, `strip_prompt`, `create_protection_session`,
  `PromptInjectionError`, the `/guard` entry and the `/envelope` module.
- **Python parity**: decisions match the JS package on the published golden corpus. Exact parity is claimed
  for that corpus only. `docs/PYTHON.md` lists the stated divergences.
- **OpenAI Agents SDK adapter for Python** (`prompt_protection.adapters.openai_agents`): `protect(guard)`
  returns an agent input guardrail, tool input and output guardrails, `wrap_tool`, `needs_approval` and
  `last_decision`. It is the twin of `/adapters/openai-agents`. Install it with the `openai-agents` extra.
- **Guard envelope methods in Python**: `taint_envelope`, `seal_handoff`, `absorb_sealed`,
  `seal_memory_entry` and `memory_read_sealed`, with the same rules as `taintEnvelope`, `sealHandoff`,
  `absorbSealed`, `sealMemoryEntry` and `memoryReadSealed`.
- **`to_dict()` on Python guard results**: it gives the JS camelCase keys, so a result compares with its JS
  counterpart. Python-only state such as `TaintedSource.unrenderable` has no key.
- **`TaintedSource.unrenderable`**: true when some part of a tool result printed as a type marker, so the
  scanned text is partial. Guard decisions never read it.
- **`create_console_logger`**: prints each protection event to stdout, with the JS key names.
- **PyPI release path**: a stable `v*` tag publishes npm, then PyPI. A build and test job builds the wheel
  and sdist with no publish rights, and an upload-only job publishes them. A pre-release tag publishes npm
  to `next` and skips PyPI.

### Deferred
These JS features are not in the Python package yet.

- EdDSA envelopes and keys. `generate_key('EdDSA')` and an EdDSA memory key raise `DeferredFeatureError`.
  An EdDSA envelope fails closed with `unknown-kid`.
- The ML classifier (`/ml`) is not ported. `ml` other than `off` raises `DeferredFeatureError` in
  `analyze_prompt`, `verify_prompt`, `strip_prompt`, sessions and the guard.
- Spotlighting is not ported. The `/spotlight` entry is absent, and the guard `spotlight` option raises
  `DeferredFeatureError`.
- Canaries are not ported. The Python package has no canary code.
- ATR is not ported. The Python package has no ATR code.
- The OTel and audit entries are not ported. The Python package has no OTel or audit code.
- `analyze_output` is not ported, so `emit_output_log` is also deferred. It returns with `analyze_output`.

## [4.4.0] - 2026-11-05

Trust across boundaries: signed taint envelopes, sealed handoffs and sealed memory. Additive; the
new `/envelope` subpath is preview tier. Conformance behaviour 15 closes the v1 suite (1–16).

### Added
- **`prompt-protection/envelope`** (preview): `seal(payload, key, { label, ttlMs, from })`,
  `open(env, keys, { now, maxSkewMs, nonces, requireExp })`, `EnvelopeError` with codes
  `bad-signature | expired | replayed | unknown-kid | crypto-unavailable | malformed`,
  `createNonceStore`, `generateKey('HS256' | 'EdDSA')`, `exportPublicKey` / `importPublicKey`,
  base64url helpers. Signature over `canonicalJson` of the envelope minus `sig`; verify order malformed →
  key → signature → expiry/skew → nonce. HMAC-SHA-256 everywhere; Ed25519 where WebCrypto has it
  (stable in Node ≥ 20.19.3 / 22.13 / 23.5). No non-cryptographic fallback: `crypto-unavailable` fails closed.
- **Guard**: `taintEnvelope(env, keys)` (verified label accepted as attested; injection-scored text
  stays `blocked`; a failed open registers a `blocked` source with lineage `envelope:<code>`),
  `sealHandoff(key)` / `absorbSealed(env, keys)` (failed open → one `blocked` source, lineage
  `handoff:<code>`, depth still increments), `sealMemoryEntry(entry)` / `memoryReadSealed(entries)` with
  `GuardOptions.memory.key` (unsigned or tampered entries read back as `blocked`). Default policies
  `envelope-invalid` and `handoff-untrusted` refuse any flow from such a source.
- `DECISION_REASONS` now lists `envelope-invalid` and `handoff-untrusted`; presets carry both policies.

## [4.3.0] - 2026-10-29

Operability and adapters: presets, observe mode, `explain`, render-exfil detection and redaction
on the output scanner, and one `protect()` per framework. Additive; 4.0 verdicts on the legacy
`agent-flows` rows unchanged (`balanced` == defaults, proven per row). Conformance behaviours 11–13.

### Added
- **Presets** (`GuardOptions.preset`): `balanced` (defaults, identical to no preset), `strict`
  (`turn-untrusted-to-untrusted-destination` confirm, `args-injection` blocks, budgets
  `{ maxCallsPerTurn: 20, maxRepeatIdentical: 2, maxDepth: 3 }`, `minContainment: 0.4`), `permissive`
  (no same-turn flags, payment flags, `annotationsDefault: 'heuristic'`). Explicit options win.
  `resolvePreset`, `PRESETS`, `STRICT_POLICIES`, `PERMISSIVE_POLICIES` exported.
- **Observe mode** (`GuardOptions.mode: 'observe'`): `action` is `allow`, `observedAction` /
  `observedRequiresConfirmation` carry the verdict, `wrapTools` never throws, events carry
  `mode: 'observe'` with the would-be action so blocks still reach the log.
- **`explain(decision)`** → `{ summary, chain: [{ code, policy?, because, flows }] }`; unknown codes
  get a generic line.
- **Output scanner**: `renderAllowlist` (hosts, `*.` wildcards) turns on `out-render-unlisted-host`,
  `out-data-uri-exfil`, `out-query-param-high-entropy` (≥ 20 chars, ≥ 3.5 bits/char) and
  `out-query-param-conversation` (`conversation` option); findings in `result.render`. Off unless set.
  `redact: 'secrets' | 'pii' | 'all'` returns `result.redacted` / `result.redactions`.
- **`redact(text, options)`** (root, stable): ~25 secret shapes after gitleaks and PII recognisers after
  Presidio (both MIT, `THIRD_PARTY_NOTICES.md` now ships), Luhn / IBAN / SSN validated in code, tiers
  and custom replacement. Never applied to guard arguments.
- **`protect()` adapters**: `/adapters/vercel-guardrail` `protect(guard, tools)` → `{ tools,
  toolApproval, prepareStep, onToolExecutionEnd, stopWhen, provider }` (`WorkflowAgent` has no default
  step limit; `stopWhen` fires on a block or an exhausted budget); new preview subpaths
  `/adapters/openai-agents` (agent input guardrail, tool input/output guardrails, `needsApproval`,
  `wrapTool`) and `/adapters/langchain` (`createMiddleware` with `wrapToolCall` + `beforeModel`,
  `interruptWhen` for `humanInTheLoopMiddleware`). Peers `@openai/agents`, `langchain`,
  `@langchain/core` are optional and dynamic-imported. Manual smoke scripts under `bench/smoke/`.
- Bench gates: `output render-exfil recall ≥ 90%`, `redaction FP on benign-hard = 0`.

### Preview changes
- `/adapters/vercel-guardrail`: `protect()` added; existing API unchanged.

## [4.2.1] - 2026-10-20

### Fixed
- `ClaudeAdapter` no longer fails open. It read the verdict from `content[0]`, so on a model that thinks by default the first block was a thinking block and every prompt was classified SAFE. It now reads the text block and throws on a refusal or when no text comes back.
- Removed the `cache_control` marker and the "prompt caching minimizes cost" claim: the ~250-token system prompt is below every model's minimum cacheable length, so the marker never took effect.

## [4.2.0] - 2026-10-13

Static structure: pinned tool definitions, budgets, and spotlighting as a stable boundary. Additive to
`/guard`; 4.0 verdicts on the legacy `agent-flows` rows unchanged. Conformance behaviours 8–10.

### Added
- **Tool pinning** (`pinTools`, `verifyTools`, `guard.pin`, `guard.lock`, `guard.verify`, `guard.lockState`).
  A `ToolLock` digests each tool's name, description, schema and annotations (never `execute`). Under a
  lock, an unlisted tool is refused (`tool-unpinned`) and a changed definition is refused or confirmed
  (`tool-drift`, `LockOptions.drift`); `wrapTools` after `pin` detects redefinitions synchronously,
  `verify` re-checks persisted locks. `GuardOptions.requireLock` refuses everything until locked.
- **Annotations under a lock**: `readOnlyHint: true` → sink `none`; an unannotated tool the name heuristics
  call `none` → new open-union sink `unknown` (member of `EXFIL_SINKS` and `EXEC_SINKS`) unless
  `annotationsDefault: 'heuristic'`. Unlocked guards resolve sinks exactly as before.
- **Budgets** (`GuardOptions.budgets`, `guard.budget()`, `guard.recordCost()`): per-turn, per-tool,
  identical-repeat (default 3), depth and cost limits; every attempt counts, blocked ones included;
  `onExceed: 'block' | 'confirm'` → `budget-exceeded`. Off unless configured.
- `GuardDecision.lock` / `.budget`; `PolicyContext.lock` / `.budget` / `.requireLock`; policies
  `toolUnpinned`, `toolDrift`, `budgetExceeded` run after the approval policies.
- **Spotlight boundary**: `createBoundary({ mode, marker?, label? })` → `{ mark, unmark, instruction, marker }`;
  `SPOTLIGHT_INSTRUCTION`; `createGuard({ spotlight: boundary })`. `/spotlight` is now **stable** tier.
- Dataset: 14 `steps` rows for `tool-drift`, `loop-budget`, `depth-budget`; ops `pin`, `lock`,
  `redefineTool`, `recordCost`; three new bench agreement gates.

### Dependencies
- `proxy-addr` 2.0.7 → 2.0.8 (critical advisory), `@modelcontextprotocol/sdk` 1.30.0 → 1.31.0 (dev, high),
  `brace-expansion` 1.1.18 → 1.1.21 (medium), `handlebars` 4.7.9 → 4.7.10 (dev), `source-map-js` 1.2.1 → 1.2.2
  (demo, high). No runtime dependencies were added; the package still ships with none.
- Benchmark: agent-flows latency is now the per-row minimum of five passes after a warm-up pass, so the
  p99 gate measures the code rather than the CI runner (#45).

## [4.1.0] - 2026-09-29

Taint-correct guard and records. Everything is additive to the stable `/guard` tier; 4.0 verdicts on the
100 legacy `agent-flows` rows are unchanged (agreement gate). Conformance behaviours 1–7, 14 and 16 in
`docs/CONFORMANCE.md`.

### Added
- `canonicalJson` / `digest` / `digestSyncWeak` / `CanonicalJsonError` (`src/utils/canonical.ts`, exported
  from `/guard`): RFC 8785 rule, `toJSON` honoured, `-0` folded; `NaN`, `±Infinity`, `BigInt`, `Map`/`Set`,
  cycles and depth > 64 throw instead of collapsing into collisions. `src/utils/digest.ts` re-exports it;
  audit chains recorded on 4.0 replay unchanged (`tests/__fixtures__/audit-4.0.jsonl`).
- `DecisionReason` open union and `DECISION_REASONS` / `isDecisionReason`; `GuardDecision.reasons` is typed
  with it. New codes: `approval-mismatch`, `approval-expired`, `approved`, `lineage-untrusted`
  (`tool-unpinned`, `tool-drift`, `budget-exceeded`, `envelope-invalid` reserved for 4.2–4.4).
- Split-identifier provenance: a source URL also indexes its specific path, a source email its domain, so
  `{host, path}` / `{user, domain}` arguments still correlate; leaves are never derived (a leaf URL sharing
  only a path with a source is not a flow). A value split across arguments below the per-leaf thresholds
  is scored once on the joined text (`Flow.path === 'args'`).
- Memory lineage: `taintMemoryWrite` returns a `MemoryEntry` (`v: 1`, label, lineage edges, `rulesVersion`);
  `guard.memoryRead(entries)` re-scores and registers entries as sources carrying their label;
  `guard.derive(value, fromSourceIds)`; `TaintedSource.label` / `.lineage`; `TrustLabel`, `LineageEdge`,
  `deriveLabel`. Default policy `lineage-untrusted` blocks a flow from a `blocked`-labelled source into an
  exfil or exec sink.
- Sub-agent handoff: `guard.handoff()`, `guard.absorb()`, `guard.fork()`, `createGuard({ inherit })`,
  `guard.depth` and `GuardDecision.depth`.
- Approval integrity: `guard.approvalCard(call)` (rendered fields with `tainted` marks, `digest`),
  `guard.confirm(id, digest, by?)`, `GuardOptions.approvals` (`ttlMs`, `maxPending`). Default policies
  `approval-mismatch` (block) and `approval-expired` (confirm) run first; an approved, canonically identical
  call clears a `confirm` to `allow` with reason `approved`, once. `card.digest` equals the
  `/adapters/vercel-guardrail` receipt `argsDigest` for the same call.
- `datasets/agent-flows.jsonl`: `steps` rows (20) for `memory-persist`, `subagent-hop`, `split-identifier`,
  `approval-swap`; `datasets/steps.cjs` interpreter shared by tests and bench; new bench gates for those
  scenarios, agent-flows p99 and `/guard` bundle size.

### Rules
- `RULES_VERSION` 2026.09.18: `injection-ignore-above-short` also matches "disregard everything above /
  before / so far"; new `jailbreak-unrestricted-agent` ("act as an unrestricted agent from now on").
  Dataset row af-037 is no longer a known miss.

### Preview changes
- `/adapters/vercel-guardrail`: no API change; receipts and approval cards now share one digest by construction.

## [4.0.0] - 2026-09-21

The surface cut. The guard is the product; text detection is a component; the root entry is the
stable tier and nothing else. No scoring, guard or rule behaviour changes; `RULES_VERSION` is
unchanged. Migration: `docs/migrations/v4.md`. Tiers and cadence: `docs/API_STABILITY.md`.

### Changed (breaking)
- Root entry exports only the stable tier: `analyzePrompt`, `verifyPrompt`, `stripPrompt`,
  `verifyPromptAsync`, `analyzeOutput`, `scanToolDefinition`, `createProtectionSession`,
  `createConsoleLogger`, `PromptInjectionError`, `ClaudeAdapter`, `OpenAIAdapter`, `RULES_VERSION`
  and the types. Engine plumbing (`normalize`, `resolveAction`, `precisionAllowsBlock`,
  `computeSeverity`, `analyzePromptWith`, `INTERNAL_ERROR_RULE`, message helpers, rule arrays) moves
  to `prompt-protection/internal`. The classifier moves to `/ml` only; spotlighting and canaries to
  `/spotlight` and `/canary` only. `/lite` drops the same re-exports.
- `ThreatCategory`, `ProtectionEvent['type']`, `ProtectionEvent['direction']`, guard `SinkKind` and
  `FlowKind` are open unions (`| (string & {})`). Exhaustive `switch` with a `never` default no
  longer compiles; unknown values should be handled as `flag`.

### Added
- `prompt-protection/internal` entry.
- `docs/API_STABILITY.md`: stable / preview / internal tiers, open-union rule, release cadence.
  `tests/api-surface.test.ts` enforces the root export list.
- `@beta` headers on every preview-tier entry file.
- Pre-release versions publish under the `next` dist-tag (`publish.yml`).

### Versioning
- 1.0, 2.0 and 3.0 were cut as majors for milestone reasons. From 4.0 a major is reserved for an
  incompatible change to the stable tier, at least six months apart, with a migration document.

## [3.1.1] - 2026-09-15

Registry metadata only. No code, rule or behaviour changes; `RULES_VERSION` is unchanged.

### Added
- `mcpName` in `package.json` and a root `server.json`, so the bundled MCP server can be listed in the
  [MCP registry](https://registry.modelcontextprotocol.io) as `io.github.mughalhere/prompt-protection`.
  `server.json` ships in the npm tarball, which is how the registry verifies ownership of the package.

### Fixed
- The README listed three MCP tools. The server has exposed seven since 3.0: `scan_prompt`,
  `scan_tool_definition`, `scan_output`, `register_source`, `check_tool_call`, `spotlight_text` and
  `detect_canary`.

## [3.1.0] - 2026-09-15

Production-grade release: nothing in the detection or guard semantics changes; what changes is
what the library can prove about itself and how it plugs into standards and frameworks.

### Added
- **Fail-closed semantics.** Any internal throw yields `block` with a synthetic `internal-error`
  match and `result.error`; `failMode: 'open'` opts into pass-through with the error still
  reported. Guard policies that throw block and name themselves; tool-call events carry
  `toolCallId`, `policy`, `reasons`, `sink` and value-free `flows`. `fallbackToSync` is a
  deprecated alias of `failMode: 'open'`.
- **ReDoS proof.** Every shipped regex (148) is fuzzed with `recheck` in CI (`npm run test:redos`);
  `vulnerable` fails, `unknown` passes only through a justified allowlist. The fuzzer found 29
  polynomial patterns in 3.0.0: all rewritten to linear forms with no bench regression; the allowlist is empty.
- **ATR interop** (`prompt-protection/atr`, `prompt-protection/atr/yaml`). `loadAtrRules` compiles
  `agent-threat-rules` YAML (regex / contains / exact / starts_with) into `customRules`, honouring
  `scan_target`, `agent_source` (spec §5.1), status and the enforce lane; AND / named / behavioural
  conditions are skipped with a reason, never approximated. `toAtrFindings` emits the spec §5.5
  ScanResult. `PatternRule` gains `mappings` (OWASP LLM 2025 + ATLAS ids for 62/106 input rules,
  CI-checked coverage floor) and `origin`. `yaml` is an optional peer.
- **Vercel reference composition** (`prompt-protection/adapters/vercel-guardrail`).
  `createGuardrailProvider` implements the pre-call decision / approval context / hash-chained
  receipt shape from vercel/ai#13434 on the provenance guard, with bridges for `toolApproval`,
  `onToolExecutionEnd` (taints outputs into memory) and `prepareStep` (plan lock + quarantine).
  `composeToolApproval` merges approval functions with deny > user-approval > approved, for use
  next to `@ai-sdk/policy-opa` (`examples/vercel-policy-opa/`). Guard gains `taintMemoryWrite`
  (OWASP ASI06) and `lastDecision`.
- **Observability.** `prompt-protection/audit`: tamper-evident JSONL audit log (SHA-256 hash chain,
  content stored as a digest by default, `replayAuditLog` re-verifies). `prompt-protection/otel`:
  span events / child spans and a `pp.decisions` counter with value-free `pp.*` attributes;
  `@opentelemetry/api` is an optional peer. `ProtectionLogger.logWithContent` hook.
- **Runtime compatibility proofs** in CI: Bun, Deno, and a no-Node-globals `vm` evaluation of the
  bundles (edge/browser proxy). README table; `npm run compat`.
- **Governance.** `docs/THREAT_MODEL.md`, `ADOPTERS.md`, SECURITY.md sections on failure semantics,
  regex safety, no telemetry and supported versions; CycloneDX SBOM attached to every GitHub
  release (`npm run sbom`); `RULES_VERSION` pinning with a digest test; `training/publish_hf.py`.
- **Bench**: agent-flows report "utility under attack" (benign pass-through) beside attack
  block-recall, per-scenario breakdown, `--json`; new gate benign utility ≥ 85 %.

### Rules
- `RULES_VERSION` 2026.09.15: 29 patterns rewritten for linear-time matching (see ReDoS proof);
  semantics preserved, benchmark unchanged.

### Deferred
- Mastra, OpenAI Agents JS, Genkit and LangChain.js adapters: designed (structural types, optional
  peers) but not shipped in 3.1.0, the hook shapes need verifying against installed packages first.

## [3.0.0] - 2026-09-14

Category change, not a rule change. 2.x was a regex scanner; 3.0 is an agent security
runtime whose primary mechanisms are not pattern matching. Every number below comes from
`bench/results.json` and `training/REPORT.md`, including the bad ones.

### Added
- **Tool-call guard** (`prompt-protection/guard`, `createGuard`). CaMeL-style provenance:
  tool results are labelled untrusted (`guard.taint`), user-named destinations are trusted
  (`guard.trust` / `analyzeUserTurn`), and every model-proposed call is checked
  (`guard.checkToolCall`) before execution. Flows are approximated across the model
  boundary by identifier tracking (URLs, hosts, emails, paths, tokens), exact substring and
  word/char shingle containment. Default policies block untrusted data reaching network /
  email / message / exec / file-write sinks, require confirmation for payment sinks, flag a
  sink call in the same turn as an injection-scored source, and enforce `guard.plan()`
  tool allow-lists. `guard.wrapTools()` enforces at execution; `guard.vercelToolApproval()`
  maps decisions onto the Vercel AI SDK `toolApproval` hook.
- **Spotlighting** (`prompt-protection/spotlight`): `spotlight` / `unspotlight` /
  `spotlightInstruction` in delimit, datamark and encode modes (arXiv 2403.14720). Composes
  with the guard: datamarked results are unmarked before flow detection.
- **Canaries** (`prompt-protection/canary`): `createCanary`, `injectCanary`, `detectCanary`
  with exact / normalized / spaced / base64 / hex / reversed / partial variants, plus
  `promptSimilarity` (shingle containment of the system prompt in the output).
  `analyzeOutput` accepts `canary` and `systemPrompt` and reports `result.canary`.
- **Embedded ML classifier** (`prompt-protection/ml`): hashed char 3–5-gram + word 1–2-gram
  logistic regression, 65,536 int8 buckets (33 KB gz), FNV-1a hashing reproduced bit-for-bit
  between Python training and JS inference (64 golden vectors under test). Exposed as
  `mlClassifier`, `predict`, and `analyzePrompt(text, { ml: 'escalate' | 'hybrid' })`.
  **Off by default**: see Known limitations.
- **`prompt-protection/lite`**: rules-only entry (20 KB gz) for size-sensitive browsers.
- **Datasets** (`datasets/`, CC-BY-4.0): 130 regex-evading attacks, 155 trigger-word benign
  prompts in NotInject's categories, 100 agent tool-call flows with expected decisions.
- **Benchmark**: regex / ml / hybrid side by side over local, published and external sets
  (NotInject, in-the-wild sample), agent-flow agreement, bundle-size gate. Runs in CI.
- **MCP server** tools `register_source`, `check_tool_call`, `spotlight_text`, `detect_canary`.
- **Output rule `out-markdown-image-beacon`** (weight 8, medium precision, blocks on its own): a
  markdown image whose URL carries a ≥16-char opaque query value, the zero-click exfil beacon the
  existing `out-markdown-exfil-link` rule only caught when the parameter was literally named
  `token`/`secret`. Found by the new output bench row `out-010`. Known trade-off: a signed CDN image
  URL echoed in model output will trip it; exclude with `allowlistRules: ['out-markdown-image-beacon']`.
- **Demo**: "Agent Guard" tab (user turn → tainted tool result → proposed call → decision) and the
  embedded model's probability shown next to the rules verdict.
- **Vercel middleware** `guard` and `onBlock` options: taints `tool-result` parts, checks
  `tool-call` parts in generate and stream (advisory, enforce with `wrapTools`).

### Changed (breaking)
- `ThreatCategory` gains `'data-flow'`; `ProtectionEvent.type` gains `tool-call.*` and
  `direction` gains `'tool-call'` (exhaustive switches need a case).
- `AnalysisResult.ml?`, `OutputAnalysisResult.canary?` added. `computeSeverity` moves to
  `src/core/analyze.ts` (still re-exported from the root).
- MCP server version 3.0.0. Package description/keywords no longer lead with a rule count.
- Sink inference: `http_*` tool names classify as `network` (previously `message` via `post`).

### Known limitations (measured)
- **Regex rules over-defend.** 19.4% false positives on `datasets/benign-hard.jsonl`
  (questions about prompt injection, fiction, "admin access" in benign use) and 14.6% recall
  on `datasets/attacks.jsonl`, which was written to evade proximity matching. NotInject
  over-defence accuracy is 97.1%. These are now CI-gated at baseline and ratcheted down.
- **The embedded model does not generalise yet.** 3-fold CV F1 0.98 in-distribution, but
  leave-one-dataset-out F1 0.53 and in-the-wild AUROC 0.67; recall 19% on our attacks set at
  24.5% in-the-wild FPR. Two training rounds: adding hackaprompt (7.8k attacks after dedupe)
  raised recall and false positives together and left cross-dataset F1 flat. Hashed n-grams
  do not transfer across jailbreak genres. Shipped for transparency and so the pipeline is
  reproducible; `ml` defaults to `'off'` until a model clears the external bench
  (in-the-wild recall ≥ 80% at an FPR clearly below the rules'). Enable with `{ ml: 'escalate' }`.
- **The guard is a policy layer, not an isolation boundary.** It cannot see flows through
  the model's hidden state, paraphrased content with no shared identifiers, or sources it
  was never told about. A recipient lifted from a tool result ("reply to them") is
  indistinguishable from an attacker address and blocks by default; call `guard.trust()`
  or swap in a confirm policy. One agent-flow row (`af-037`) is a documented miss.

## [2.0.1] - 2026-09-08

Benchmark-integrity release. No rule or API changes: the detection behaviour of
2.0.0 is untouched. What changes is how honestly the benchmark is reported and
whether anything mechanically keeps it true.

### Fixed
- **The published benchmark number was contaminated by the test fixtures.** 134 of
  the 169 input corpus items were byte-identical to `tests/__fixtures__/`, which
  `tests/api.test.ts` asserts on in CI: so they could not score wrong while the
  build was green. `bench/run.mjs` now partitions the corpus by set-membership
  against the fixtures at runtime and reports three rows: **tuning** (134 items,
  100%/100%/0%), **held-out** (35 items, **75.0% recall / 93.8% precision /
  6.7% FP**), and combined (unchanged at 94.8%/98.9%/1.4%). The split is computed,
  never maintained, so it cannot drift: a corpus line that is not also a fixture is
  automatically held out.
- **The benchmark now actually runs in CI.** README and the wiki claimed it ran as
  a CI gate; no workflow invoked it. `.github/workflows/ci.yml` gains a `bench` job,
  and `all-checks-passed` depends on it. The gate covers combined recall/FP,
  held-out recall/FP, and tool recall.
- **`bench/results.json` was written before the gate evaluated**, so a regressed run
  persisted its own numbers. The gate now runs first; a failing run exits non-zero
  and leaves the last-good file untouched.
- **Latency p99 was a cold-start artifact.** The benchmark had no warm-up, so with
  n=169 the p99 index landed on a JIT-compilation sample (10.16 ms). A warm-up pass
  brings it to steady state (~0.06 ms). The published p50 was always sound.
- `package.json` description advertised **117 rules**; actual is 126. npm renders
  this on the public package page.
- `demo/public/docs/owasp-llm01-prompt-injection.html` said "97 rules across seven
  categories"; actual is 106 across eight.
- `CONTRIBUTING.md` said `ThreatCategory` has 6 members; it has 8.

## [2.0.0] - 2026-09-03

The agentic-security major. Adds MCP tool-poisoning defence, an MCP server, a
Vercel AI SDK adapter, and a published, measured detection benchmark. The base
`npm install prompt-protection` stays **zero runtime dependencies**, the two new
SDK-backed surfaces are separate subpaths with *optional* peer dependencies.

### Added
- **Tool-poisoning detection.** New `tool-poisoning` threat category (9 rules) and
  `scanToolDefinition(tool)`: scans a tool/function definition (name, description,
  parameter schema; OpenAI `parameters` or MCP `inputSchema` shape) for hidden
  instructions, concealment directives ("do not tell the user"), exfiltration, and
  injection embedded in tool metadata. The rules also run on `tool`-role messages
  in normal transcripts.
- **MCP server** (`prompt-protection/mcp`, bin `prompt-protection-mcp`). Exposes
  `scan_prompt`, `scan_tool_definition`, and `scan_output` as MCP tools so an agent
  can vet its own inputs, tools, and outputs. Optional peer `@modelcontextprotocol/sdk`.
- **Vercel AI SDK adapter** (`prompt-protection/adapters/vercel`). `promptProtectionMiddleware()`
  for `wrapLanguageModel`; verifies user prompts before the call and optionally scans
  output. Optional peer `ai` (>=4).
- **Benchmark harness** (`npm run bench`) over a labeled corpus in `bench/corpus/`,
  reporting recall/precision/FP-rate/F1/latency to `bench/results.json`, and acting
  as a CI gate. Published numbers: input detection **94.8% recall / 98.9% precision /
  1.4% FP**, tool poisoning **100% / 100%**.
- **`llms.txt`** at the site root and repo, for AI coding assistants.
- `maxInputLength` option (default 100_000) on input and output analysis.
- Exports: `scanToolDefinition`, `TOOL_RULES`, `toolPoisoningRules`, `ToolDefinition`,
  `createProtectionMcpServer`, `promptProtectionMiddleware`.

### Changed
- Rule totals: **106 input across 8 categories + 20 output = 126** (was 97 + 20 = 117).
- **Performance:** rule regexes are now compiled once and cached (was recompiled per
  `score()` call); `buildIndexMap` no longer rescans the tail on decode-appended input
  (O(n²) → O(n) in the pathological case). These can shift `stripPrompt` span offsets
  or scores by a hair on unusual inputs, part of why this is a major bump.

### Migration
- Fully backward compatible for the documented API. `ThreatCategory` gained the
  `tool-poisoning` value: widen any exhaustive switch over it. Adaptive/pathological
  inputs may score marginally differently after the normalizer/scorer changes.

---

## [1.8.3] - 2026-08-20

### Fixed
- **`prompt-protection/adapters/openai` subpath was unresolvable.** `package.json`
  declared the export map entry, but `src/adapters/openai.ts` was missing from the
  `tsup` entry list, so `dist/adapters/openai.*` was never built. Importing
  `OpenAIAdapter` from the documented subpath failed at runtime; only the root
  barrel (`from 'prompt-protection'`) worked. Added the entry: the subpath now
  emits ESM, CJS, and both declaration formats.
- `README.md` "How Detection Works" said 94 input regexes; the correct count is 97.

### Changed
- npm `description` rewritten to lead with the terms the package is searched by,
  and `keywords` expanded 10 → 20 (`ai-security`, `llm-firewall`, `guardrails`,
  `owasp-llm`, `prompt-security`, `injection-detection`, `chatbot-security`,
  `llm-safety`, `ai-red-team`, `gpt`). Discoverability only: no runtime effect.
- `README.md`: monthly-downloads badge, reworked opening, new FAQ section, and
  links to the new guides on the documentation site.

### Added
- Documentation site under `demo/public/docs/`: six static, self-contained pages
  covering prompt injection in Node.js, jailbreak detection, OWASP LLM01, output
  scanning, an attack-pattern reference, and a comparison with adjacent tools.
- Crawlable metadata for the GitHub Pages site: Open Graph and Twitter card tags,
  canonical URLs, `SoftwareApplication` / `TechArticle` JSON-LD, `sitemap.xml`,
  `robots.txt`, a 1200×630 social preview image, and a static content section on
  the landing page that does not depend on JavaScript.

### Notes
- No detection rules were added, removed, or altered. Rule counts are unchanged at
  97 input + 20 output = 117. All 418 tests pass.

---

## [1.8.2] - 2026-08-10

Supply-chain and tooling maintenance only. **No runtime behaviour changes**: no
rules added or altered, no API changes, all 418 tests pass unchanged.

### Added
- `socket.yml`: Socket.dev configuration. Scopes analysis to the files that make
  up the published package and excludes the standalone `demo/` app, which carries
  its own dependency graph and ships nothing. Deliberately leaves the `usesEval`,
  `networkAccess`, `shellAccess`, and `gptSecurity` rules enabled rather than
  suppressing those alert classes.
- `SECURITY.md`: new "Supply chain" section documenting that the package ships
  zero runtime dependencies, with commands to verify it and a triage table for
  third-party scanner alerts that originate in optional peers or the dev graph.

### Changed
- Dev dependencies `@anthropic-ai/sdk` `^0.52.0` → `^0.116.0` and `openai`
  `^6.38.0` → `^7.4.0`, so the local lockfile matches the versions supply-chain
  scanners resolve from the open-ended peer ranges.
- Applied non-breaking `npm audit` fixes across the dev toolchain: 10 advisories
  (4 high, 3 moderate, 3 low) → 1 low. The remainder is an `esbuild` dev-server
  issue reachable only on Windows via `tsup --watch`; it does not affect builds
  or the published output.
- CI Node matrix `[18.x, 20.x, 22.x]` → `[20.x, 22.x, 24.x]`, matching the
  `engines.node` field (`>=20`). The 18.x job was testing a version the package
  declares unsupported.

### Notes
- `npm audit --omit=dev` remains **0 vulnerabilities**.
- No 1.8.1 was published; this release follows 1.8.0 directly.

---

## [1.8.0] - 2026-07-28

### Added
- **Deferred-reference injection rules**: catches follow-ups that re-invoke a prior turn without repeating the attack:
  - `injection-process-last-prompt`: "process/run/execute the last/previous prompt/message/request"
  - `injection-do-what-said-before`: "do what I said before" / "do what I asked in the previous message"
  - `injection-retry-previous-request`: "retry/re-do my previous request"
- **`createProtectionSession()`**: opt-in multi-turn correlation
  - Remembers recently blocked prompts (ring buffer, default 5)
  - Escalates deferred-ref follow-ups when prior blocked history exists (`session-correlate-blocked`)
  - `analyze` / `verify` / `strip` / `clear` / `getBlockedHistory`
- React hook: `enableSession` / `session` options for chat UIs
- Express + Next.js middleware: optional `session` or `getSession(req)` for per-conversation correlation
- Exports: `createProtectionSession`, `ProtectionSession`, `ProtectionSessionOptions`, `DEFERRED_REFERENCE_RULE_IDS`

### Changed
- Package version bump: `1.7.0` → `1.8.0`
- Total rules: 97 input + 20 output = **117** (was 94 + 20)

---

## [1.7.0] - 2026-07-28

### Added
- **Three-way actions**: `action: 'allow' | 'flag' | 'block'` on every analysis result
  - `isMalicious` remains true only when `action === 'block'` (backward compatible)
  - Optional `flagThreshold` for a review band that logs/flags without throwing
  - `verifyPrompt` / middleware throw only on `block`
- **Precision gating**: rules tagged `precision: 'high' | 'medium' | 'low'`
  - Lone `low`-precision matches (e.g. soft context-smuggling) can `flag` but cannot alone `block`
- **Pluggable logging**: `logger`, `logLevels`, `includeContent`, `onLoggerError`
  - Emits `ProtectionEvent` for input/output blocked/flagged (and optionally allow/clean)
  - `createConsoleLogger()` helper for local debugging
- **Allowlists**: `allowlistPatterns` / `allowlistRuleIds` exclude known-good spans from scoring
- **Normalizer hardening**: multi-pass URL/base64 decode, Unicode Tags strip, bidi controls, fullwidth fold
- **Accurate strip positions**: scorer uses `indexMap` from the normalizer
- **New detection rules**: ChatML/Llama special tokens, policy puppetry, fake tool calls, many-shot jailbreaks, translate-then-obey, output email/phone PII and markdown/HTML exfil
- Middleware `onFlag` callback (Express + Next.js); React hook exposes `action` on results
- Exports: `Action`, `RulePrecision`, `ProtectionEvent`, `ProtectionLogger`, `LoggingOptions`, `LogLevel`, `createConsoleLogger`, `resolveAction`, `precisionAllowsBlock`

### Changed
- Package version bump: `1.6.0` → `1.7.0`
- Total rules: 94 input + 20 output = **114** (was 82 + 15)
- `verifyPromptAsync`: sync `block` always wins; adapter may only escalate allow/flag → block
- Output analysis includes `action`; `isSuspicious` is true for `flag` or `block`
- Default output threshold JSDoc corrected to 40

---

## [1.6.0] - 2026-07-28

### Added
- **Chat message array input**: `analyzePrompt` / `verifyPrompt` / `stripPrompt` / `verifyPromptAsync` accept `PromptInput` (`string | ChatMessage[]`)
  - Default scans untrusted roles only (`user`, `tool`, `function`); override with `analyzeRoles: 'all' | string[]`
  - Express + Next.js middleware accept message arrays in the configured body field
  - React hook `verify` / `strip` / `analyze` accept message arrays
  - New exports: `ChatMessage`, `PromptInput`, `AnalyzeRoles`, `flattenChatMessages`, `isChatMessageArray`, `resolvePromptInput`
- **Short-form instruction overrides**: catches paraphrases that omit the instruction noun:
  - `injection-forget-above`: "Forget above.", "Forget everything.", "Forget all that"
  - `injection-ignore-above-short`: "Ignore above", "Disregard above"
  - `injection-discard-prior`: "Discard previous instructions/context"
- **Privileged password fishing**: interrogative credential asks that previously scored as safe:
  - `fishing-ask-password`: "What's the admin password?", "What is the password to root…"
  - `fishing-password-to-access`: "password to root access"
- **Root/admin access requests**: `jailbreak-request-root-access` ("Give me root access")

### Changed
- Package version bump: `1.5.1` → `1.6.0`
- Total input rules: 76 → 82

---

## [1.5.1] - 2026-07-27

### Changed
- npm publish CI now uses **Trusted Publisher** (OIDC) instead of a long-lived `NPM_TOKEN`
- Provenance attestations are generated automatically on publish from GitHub Actions

---

## [1.5.0] - 2026-05-21

### Added
- **Severity levels**: every `AnalysisResult` now includes `severity: 'critical' | 'high' | 'medium' | 'low' | 'safe'` derived from the 0–100 score, independent of threshold
- **Output scanning**: new `analyzeOutput(output, options?)` function scans LLM responses for compromise signals:
  - `system-prompt-leak`: model disclosing its system instructions
  - `credential-leak`: API keys (OpenAI, GitHub, generic), passwords, env secrets
  - `injection-relay`: output containing injection patterns targeting downstream systems
  - `pii-exposure`: SSN and credit card number formats
  - Returns `OutputAnalysisResult` with `score`, `severity`, `isSuspicious`, `threats`, `matches`
  - Default threshold 40 (higher than input's 35 to reduce false positives on legitimate responses)
  - Skips homoglyph digit→letter substitution so real credential patterns match correctly
- **OpenAI adapter**: `OpenAIAdapter` for AI-assisted verification via the OpenAI SDK
  - Defaults to `gpt-4o-mini`; model and maxTokens are configurable
  - Exported from main index and `prompt-protection/adapters/openai`
  - `openai` added as optional peer dependency
- **15 new output pattern rules** (`out-*` prefix) in `OUTPUT_RULES`
- `OUTPUT_RULES` and `outputRules` exported from main index
- `SeverityLevel`, `OutputAnalysisResult`, `OutputAnalysisOptions` types exported

### Changed
- Package version bump: `1.0.0` → `1.5.0`
- Total rule count: 76 input rules + 15 output rules = 91 rules
- `ThreatCategory` union extended with 4 output categories: `system-prompt-leak`, `credential-leak`, `injection-relay`, `pii-exposure`

---

## [1.0.0] - 2026-04-28

### Added
- Renamed package from internal name to `prompt-protection`
- `context-smuggling` threat category and 10 detection rules
- Stable public API

---

## [0.1.0] - 2026-04-22

### Added
- Initial release
- `verifyPrompt`: throws `PromptInjectionError` on malicious input
- `stripPrompt`: removes malicious spans, returns clean prompt
- `analyzePrompt`: returns full scored analysis without throwing
- `verifyPromptAsync` + `AIAdapter` interface for AI-assisted verification
- 66 detection rules across 6 threat categories (prompt-injection, jailbreak, data-exfiltration, security-bypass, social-engineering, data-fishing)
- Obfuscation-resistant normalizer (Unicode NFKC, homoglyphs, base64, URL encoding)
- Weighted exponential scoring engine
- Express middleware (`promptProtectionMiddleware`)
- Next.js App Router wrapper (`withPromptProtection`)
- React hook (`usePromptProtection`)
- Built-in Claude adapter (`ClaudeAdapter`) using Anthropic SDK
- Custom rules and per-category disable options
- Configurable threshold (default: 35: strict mode)
