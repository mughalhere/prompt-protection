# Guard reference

Every public method and option of the tool-call guard. Import from `prompt-protection/guard`. The entry is stable tier (see [API_STABILITY.md](API_STABILITY.md)).

Defaults come from `src/guard/guard.ts`, `src/guard/types.ts` and `src/guard/presets.ts`. For worked examples of memory, sub-agents, approvals, pinning and envelopes, read [GUARD.md](GUARD.md).

```ts
import { createGuard } from 'prompt-protection/guard';

const guard = createGuard({ preset: 'balanced', sinks: { http_post: 'network' } });
```

## Contents

- [createGuard options](#createguard-options)
- [Presets](#presets)
- [Guard methods](#guard-methods)
- [Guard properties](#guard-properties)
- [GuardDecision](#guarddecision)
- [Decision reasons](#decision-reasons)
- [Sink kinds](#sink-kinds)
- [Errors](#errors)
- [Other guard exports](#other-guard-exports)
- [Root export: redact](#root-export-redact)

## createGuard options

`createGuard(options?: GuardOptions): Guard`. Every option is optional. `GuardOptions` has 20 keys of its own, listed first. It also extends `LoggingOptions`, which adds five more keys, listed after.

| Option | Type | Default | What it does |
|---|---|---|---|
| `session` | `ProtectionSession` | a new session | Reuse an existing session. The guard scores user turns and tool results through it. |
| `analyzeOptions` | `ProtectionSessionOptions` | `{}` | Options for the guard-owned session and for argument scans. Includes `threshold` (default 35). `failMode` falls back to the guard's own `failMode`. |
| `sinks` | `Record<string, SinkKind>` or `(toolName) => SinkKind \| undefined` | none | Maps a tool name to a sink. Unlisted tools fall back to the name heuristics. |
| `policies` | `GuardPolicy[]` | `DEFAULT_POLICIES` | Replaces the whole policy list. Spread `DEFAULT_POLICIES` to keep later additions. |
| `minContainment` | `number` | `0.5` | Word-shingle containment needed for a `content` flow. |
| `minCharContainment` | `number` | `0.6` | Character-shingle containment fallback for short or code-like values. |
| `maxSources` | `number` | `64` | Ring-buffer size for registered sources. |
| `maxSourceChars` | `number` | `200000` | Characters kept per source. Longer values are truncated. |
| `trustedIdentifiers` | `string[]` | `[]` | Identifiers the user authored, such as an email address. Pre-trusted. |
| `spotlight` | `'delimit' \| 'datamark' \| 'encode'`, `{ mode, marker? }` or a `SpotlightBoundary` | off | Marks string results returned through `wrapTools`. The guard unmarks arguments before flow detection. |
| `failMode` | `'closed' \| 'open'` | `'closed'` | Verdict when the guard itself throws. `closed` blocks and `open` allows. |
| `approvals` | `{ ttlMs?, maxPending?, now? }` | 10 minutes, 64 records | Approval-record lifetime and ring size. `now` replaces the clock for tests. |
| `memory` | `{ maxEntries?, key? }` | `maxEntries` = `maxSources`, no key | Entries read per `memoryRead`, and the signing key for `sealMemoryEntry`. |
| `inherit` | `TaintHandoff` | none | Taint state from a parent guard, absorbed at construction. `fork` sets it. |
| `requireLock` | `boolean` | `false` | Block every call until `pin` or `lock` installs a lock. |
| `annotationsDefault` | `'destructive' \| 'heuristic'` | `'destructive'` | Under a lock, how an unannotated tool that the heuristics call `none` resolves. `destructive` gives `unknown`. `heuristic` gives `none`. |
| `budgets` | `BudgetOptions` | off | Call, repeat, depth and cost limits. See [Budget options](#budget-options). |
| `preset` | `'strict' \| 'balanced' \| 'permissive'` | none (same as `balanced`) | A bundle of defaults. Explicit options always win. |
| `mode` | `'enforce' \| 'observe'` | `'enforce'` | `observe` records the verdict in `observedAction` and always allows. |
| `lookedUpDestinations` | `'block' \| 'ask'` | `'block'` | `ask` confirms, instead of blocking, an email or message when untrusted data reaches the sink and the user did not name every destination. The reason is `looked-up-destination`. Network and unknown sinks still block with `untrusted-to-exfil-sink`. File-write and exec sinks still block with `untrusted-to-exec`. Any other value acts as `'block'`. |

Logging keys inherited from `LoggingOptions`:

| Option | Type | Default | What it does |
|---|---|---|---|
| `logger` | `ProtectionLogger` | none | Receives one event per decision. |
| `logLevels` | `LogLevel[]` | `['blocked', 'flagged']` | Which outcomes reach the logger. |
| `includeContent` | `boolean` | `false` | Adds a truncated content preview to events. |
| `maxContentLength` | `number` | `200` | Preview length when `includeContent` is on. |
| `onLoggerError` | `(err: unknown) => void` | none | Called when the logger throws. A logger error never changes a verdict. |

### Budget options

| Key | Type | Default | What it does |
|---|---|---|---|
| `maxCallsPerTurn` | `number` | none | Calls the guard sees per turn. Blocked attempts count. |
| `maxCallsPerTool` | `number` or `Record<string, number>` | none | Per-tool limit across the session. |
| `maxRepeatIdentical` | `number` | `3` | Identical `{ toolName, args }` calls allowed across the session. |
| `maxDepth` | `number` | none | Sub-agent depth allowed. |
| `maxCost` | `{ usd?, tokens? }` | none | Cost ceilings, fed by `recordCost`. |
| `onExceed` | `'block' \| 'confirm'` | `'block'` | Verdict when any limit is exceeded. |

The `budget-exceeded` reason fires when any configured limit is exceeded. `budgets: {}` turns budgets on with only `maxRepeatIdentical: 3`.

### Other option types

| Type | Shape |
|---|---|
| `LockOptions` | `{ drift?: 'block' \| 'confirm' }`. Default `block`. |
| `TaintOptions` | `{ id?: string }`. Registering the same id twice is a no-op. |
| `MemoryWriteOptions` | `TaintOptions` plus `policy?: 'reject-blocked' \| 'annotate'` (default `reject-blocked`), `derivedFrom?: string[]`, `key?: string`, `label?: TrustLabel`. |
| `TaintEnvelopeOptions` | `TaintOptions` and `OpenOptions` plus `tool?: string` (default `envelope`). |

## Presets

`preset` merges a bundle under your explicit options.

| Preset | Policies | Other defaults |
|---|---|---|
| `balanced` | `DEFAULT_POLICIES` | none. Same as no preset. |
| `strict` | `STRICT_POLICIES`: the defaults plus `turn-untrusted-to-untrusted-destination`, with `args-injection` promoted from flag to block | `budgets: { maxCallsPerTurn: 20, maxRepeatIdentical: 2, maxDepth: 3 }`, `minContainment: 0.4` |
| `permissive` | `PERMISSIVE_POLICIES`: no `injection-then-sink`, no `args-injection`, payment policies flag instead of confirm | `annotationsDefault: 'heuristic'` |

An unknown preset name throws `TypeError`.

## Guard methods

`createGuard` returns a `Guard` with 28 methods. Methods marked async return a `Promise`.

### Provenance

| Method | Returns | Notes |
|---|---|---|
| `taint(source, value, options?)` | `TaintedSource` | Registers a tool result as untrusted and scores it for injection. `value` is stringified and truncated to `maxSourceChars`. |
| `trust(text)` | `void` | Marks the identifiers and text in `text` as user-authored. Trusted text keeps its last 50,000 characters. |
| `analyzeUserTurn(prompt, options?)` | `AnalysisResult` | Scores the user turn through the session, then trusts its content. |
| `derive(value, fromSourceIds, options?)` | `TaintedSource` | Registers a value your app derived from sources, such as a summary. It inherits the highest label of its parents. |

### Checking calls

| Method | Returns | Notes |
|---|---|---|
| `checkToolCall(call)` | `GuardDecision` | Checks `{ toolName, args, toolCallId? }`. It does not throw. An internal fault returns `internal-error`, and `failMode` picks the action. |
| `plan(allowedTools)` | `void` | Locks the tool set for Plan-Then-Execute. Pass `null` to unlock. |
| `wrapTools(tools, options?)` | same type as `tools` | Wraps each `execute`: check, confirm, run, taint the result. A `block` throws `ToolCallBlockedError`. A `confirm` throws it too, unless an approver cleared the call. Three things clear it: an approval that `vercelToolApproval()` or `protect()` recorded for this call id and arguments, a confirmed `approvalCard`, or `options.onConfirm(decision, call)` returning `true`. Only `true`, or a promise resolving to `true`, approves. A recorded approval runs one execute. The same id with other arguments throws without calling `onConfirm`. A throw or rejection from `onConfirm` blocks the call and becomes the error's `cause`. Tools without `execute` pass through. |
| `vercelToolApproval()` | `(input) => ToolApprovalOutcome` | For the Vercel AI SDK `toolApproval` option. `block` gives `denied`, `confirm` gives `user-approval`, `flag` gives `approved`, `allow` gives `not-applicable`. |
| `lastDecision(toolCallId)` | `GuardDecision \| undefined` | The latest decision for a call id. The ring holds 64. |

Pass the real tool input object as `args`. A call with `args` set to `undefined` fails closed with `internal-error`.

### Approvals

| Method | Returns | Notes |
|---|---|---|
| `approvalCard(call)` | `Promise<ApprovalCard>` | Checks the call and issues a card. The card has `id`, `digest`, `canonicalArgs`, `rendered` fields and `expiresAt`. |
| `confirm(id, digest, by?)` | `ApprovalRecord` | Approves a card. A wrong digest, unknown id or expired card throws `ApprovalMismatchError` with a `code`. |

An approval clears a `confirm` verdict once. It never clears a `block`. Changed arguments give `approval-mismatch`.

### Memory

| Method | Returns | Notes |
|---|---|---|
| `taintMemoryWrite(source, value, options?)` | `MemoryWriteResult` | Taints a value before you store it. `store` is false when the source scores as injection under `reject-blocked`. Persist `entry` next to the value. |
| `memoryRead(entries)` | `MemoryReadResult` | Re-scores stored entries under current rules and registers them with their stored label and lineage. Throws `TypeError` for an entry that is not a v1 `MemoryEntry`. |
| `memoryReadSealed(entries, keys?)` (async) | `MemoryReadResult` | Same, but an entry with a missing or bad `sig` becomes `blocked`. Needs `memory.key` or `keys`. |
| `sealMemoryEntry(entry, key?)` (async) | `MemoryEntry` | Signs an entry. The result carries `sig`. Needs `memory.key` or `key`. |

### Sub-agents

| Method | Returns | Notes |
|---|---|---|
| `handoff()` | `TaintHandoff` | Serialises taint state: sources, labels, lineage and trusted identifiers. |
| `absorb(handoff)` | `void` | Absorbs a parent's state. Depth becomes `max(depth, handoff.depth + 1)`. Throws `HandoffError` for a malformed handoff. |
| `fork(options?)` | `Guard` | A child guard with your options, a fresh session and `inherit: handoff()`. |
| `sealHandoff(key, options?)` (async) | `Envelope<TaintHandoff>` | `handoff()` signed for another process. Options: `ttlMs`, `from`. |
| `absorbSealed(env, keys, options?)` (async) | `AbsorbSealedResult` | `absorb` for a sealed handoff. A failed open registers one blocked source and still increments depth. |

### Tool lock

| Method | Returns | Notes |
|---|---|---|
| `pin(tools, options?)` (async) | `ToolLock` | Digests each tool's name, description, schema and annotations (never `execute`). Installs and returns the lock for you to persist. |
| `lock(lock, options?)` | `void` | Installs a persisted lock. Throws `TypeError` for anything but a v1 `ToolLock`. |
| `verify(tools)` (async) | `ToolDrift[]` | Compares current definitions with the lock. Returns `[]` when no lock is installed. |

### Budgets

| Method | Returns | Notes |
|---|---|---|
| `budget()` | `BudgetState` | Counts so far. All zeros when budgets are off. |
| `recordCost(cost)` | `BudgetState` | Adds `{ usd?, tokens? }` toward `maxCost`. |

### Envelopes

| Method | Returns | Notes |
|---|---|---|
| `taintEnvelope(env, keys, options?)` (async) | `TaintEnvelopeResult` | Opens a sealed envelope and taints its payload with the carried label. A bad envelope registers one `blocked` source and sets `error`. It never throws for a bad envelope. |

Envelope helpers (`seal`, `open`, `generateKey`) live on `prompt-protection/envelope`, preview tier.

### Lifecycle

| Method | Returns | Notes |
|---|---|---|
| `nextTurn()` | `void` | Advances the turn counter and resets per-turn budget counts. `injection-then-sink` looks only at sources from the current turn. |
| `clear()` | `void` | Resets sources, trust, plan, turn, depth, recent decisions, session, lock and budgets. Re-absorbs `inherit`. |

## Guard properties

| Property | Type | Meaning |
|---|---|---|
| `session` | `ProtectionSession` | The session that scores user turns and tool results. |
| `sources` | `readonly TaintedSource[]` | Registered sources, oldest first. |
| `turn` | `number` | Current turn counter. |
| `depth` | `number` | Sub-agent depth. 0 is the root. |
| `lockState` | `LockState` | `{ lock, drift, driftAction }`. |

## GuardDecision

| Field | Type | Meaning |
|---|---|---|
| `action` | `'allow' \| 'flag' \| 'block'` | The verdict. A `confirm` policy gives `flag`. |
| `requiresConfirmation` | `boolean` | True when a `confirm` policy fired. A human should approve. |
| `toolName`, `toolCallId?` | `string` | Echo of the call. |
| `sink` | `SinkKind` | How the tool was classified. |
| `flows` | `Flow[]` | Detected argument fragments that came from a source. Each has `kind`, `sourceId`, `sourceTool`, `path`, `value` and `strength`. |
| `reasons` | `DecisionReason[]` | Reason codes, highest severity first. |
| `policy?` | `string` | The policy that decided the action. |
| `argsAnalysis` | `AnalysisResult` | Scan of the argument text, with synthetic `data-flow` matches. |
| `depth` | `number` | Sub-agent depth of the deciding guard. |
| `approval?` | `ApprovalState` | Set when a confirmed record applied. |
| `lock?` | `LockView` | Set when the guard is locked. |
| `budget?` | `BudgetState` | Set when budgets are configured. |
| `observedAction?`, `observedRequiresConfirmation?` | `Action`, `boolean` | In observe mode, the verdict that would have applied. |

Flow kinds: `exact` (strength 1.0), `identifier` (0.9) and `content` (the containment ratio). `explain(decision)` turns a decision into a readable chain.

## Decision reasons

`DecisionReason` is an open union. Handle an unknown code as `flag`. `DECISION_REASONS` lists the known codes. `CONFORMANCE.md` numbers the tested behaviours.

| Code | Default action | Fires when |
|---|---|---|
| `approval-mismatch` | block | A confirmed approval exists for this call id but the arguments changed. |
| `approval-expired` | confirm | The matching approval expired or was already used. |
| `tool-unpinned` | block | `requireLock` is set with no lock, or the lock does not list the tool. |
| `tool-drift` | block (or confirm) | A pinned tool's definition changed. `LockOptions.drift` picks the action. |
| `budget-exceeded` | block (or confirm) | A configured budget limit is exceeded. `onExceed` picks the action. |
| `plan-violation` | block | The tool is outside the `plan()` allow-list. |
| `envelope-invalid` | block | A value from an envelope that failed verification flows into a call. |
| `handoff-untrusted` | block | A value from a sealed handoff that failed verification flows into a call. |
| `injection-source-flow` | block | A source that itself scored as injection flows into an exfil or exec sink. |
| `lineage-untrusted` | block | A value whose lineage reaches a `blocked` source flows into an exfil or exec sink. |
| `untrusted-to-exfil-sink` | block | Untrusted data reaches a network, email, message or unknown sink and the user did not name every destination. With ask mode, email and message sinks give `looked-up-destination` instead. |
| `looked-up-destination` | confirm, ask mode only | With `lookedUpDestinations: 'ask'`, untrusted data reaches an email or message sink and the user did not name every destination. The decision needs approval. |
| `untrusted-to-exec` | block | Untrusted data reaches an exec sink, or a payload or path reaches a file-write sink. |
| `untrusted-to-payment` | confirm | Untrusted data reaches a payment sink. |
| `payment-confirm` | confirm | Any call to a payment sink. |
| `injection-then-sink` | flag | A sink call in a turn where a source scored as injection, even with no detected flow. |
| `args-injection` | flag | The arguments themselves read as injection. |
| `approved` | none | A human approved these exact arguments. The confirm cleared once. |
| `internal-error` | per `failMode` | The guard threw. |

The strict preset adds `turn-untrusted-to-untrusted-destination` (confirm).

Ask mode swaps only the built-in `untrusted-to-exfil-sink` policy for an email and message confirm. These verdicts do not change:

- A network or unknown sink still blocks with `untrusted-to-exfil-sink`.
- A file-write or exec sink still blocks with `untrusted-to-exec`.
- A flow from a source that scored as injection still blocks with `injection-source-flow`.
- Lineage, envelope, handoff, plan, lock, drift, budget and approval-mismatch blocks still block.

Every preset keeps the built-in policy, so `lookedUpDestinations: 'ask'` works with `strict`, `balanced` and `permissive`. Under `permissive`, the ask-mode decision stays a confirmation. A custom `policies` list without the built-in policy has nothing to swap. In ask mode, the approval card reads `this address came from` or `this text came from`, followed by the tool name.

The most severe verdict wins. Ties go to list order. A policy that throws blocks under `failMode: 'closed'` and is skipped under `'open'`.

## Sink kinds

`SinkKind` is `network`, `email`, `message`, `file-write`, `exec`, `payment`, `none` or `unknown`. It is an open union. A minor release may add sinks.

Without a `sinks` entry, the guard classifies a tool name with ordered heuristics. Read-only verbs such as `get_`, `read_`, `fetch_` and `search_` give `none`. Names containing `http`, `email`, `slack`, `write`, `exec`, `pay` and similar words give the matching sink. An unlisted name that matches nothing is `none`. The patterns are `DEFAULT_SINK_PATTERNS`.

Exfil sinks are `network`, `email`, `message` and `unknown`. Exec sinks are `exec`, `file-write` and `unknown`. Under a lock, an unannotated tool that the heuristics call `none` becomes `unknown`, unless `annotationsDefault` is `'heuristic'` or you name its sink. `readOnlyHint: true` makes a pinned tool `none`.

## Errors

| Error | Thrown by | Fields |
|---|---|---|
| `ToolCallBlockedError` | a wrapped `execute` on a `block` | `decision` |
| `ApprovalMismatchError` | `confirm` | `code` (`digest`, `unknown-id`, `expired`), `id` |
| `HandoffError` | `absorb` | message only |
| `CanonicalJsonError` | `canonicalJson`, `digest` | `code` |

## Other guard exports

`prompt-protection/guard` also exports the parts you need to build your own policy or UI. The list below is not exhaustive. `tests/api-surface.test.ts` asserts the exact runtime list.

| Group | Names |
|---|---|
| Policies | `DEFAULT_POLICIES`, `STRICT_POLICIES`, `PERMISSIVE_POLICIES`, `evaluatePolicies`, and one export per policy such as `untrustedToExfilSink` |
| Sinks | `DEFAULT_SINK_PATTERNS`, `defaultSink`, `createSinkResolver`, `EXFIL_SINKS`, `EXEC_SINKS` |
| Wrapping | `wrapTools`, `toApprovalOutcome`, `createToolApproval` (records nothing) |
| Approvals | `createApprovalStore`, `renderApprovalCard`, `DEFAULT_APPROVAL_TTL_MS`, `DEFAULT_APPROVAL_MAX` |
| Pinning | `pinTools`, `verifyTools`, `toolIdentity`, `isToolLock`, `UNLOCKED` |
| Budgets | `createBudget`, `DEFAULT_MAX_REPEAT_IDENTICAL` |
| Memory and handoff | `deriveLabel`, `maxLabel`, `isMemoryEntry`, `isTaintHandoff`, `assertTaintHandoff` |
| Reasons | `DECISION_REASONS`, `isDecisionReason`, `explain` |
| Helpers | `canonicalJson`, `digest`, `detectFlows`, `resolvePreset`, `PRESETS` |

The standalone `wrapTools(tools, hooks)` fails closed on a confirm. Set `hooks.confirm`, or `hooks.approved` to ask first, to let one through. It reads no recorded approval.

## Root export: redact

`redact` is a stable export of the root entry, `prompt-protection`. It replaces secrets and PII in text. It does not run on guard arguments automatically.

```ts
import { redact } from 'prompt-protection';

const { text, redactions } = redact('Mail alice@corp.example with key AKIAIOSFODNN7EXAMPLE');
// text: 'Mail [REDACTED:email-address] with key [REDACTED:aws-access-key-id]'
// redactions: [{ id, tier, start, end }, ...] with offsets into the original text
```

`redact(text: string, options?: RedactOptions): RedactResult`.

| Option | Type | Default | What it does |
|---|---|---|---|
| `tiers` | `('secrets' \| 'pii')[]` | both | Which recognisers run. |
| `replacement` | `string` or `(id, value) => string` | `[REDACTED:<id>]` | Replacement text. |
| `disabledRuleIds` | `string[]` | `[]` | Rule ids to skip. |
| `customRules` | `RedactRule[]` | `[]` | Extra recognisers, run after the built-in ones. |

`RedactResult` is `{ text, redactions }`. Each `Redaction` is `{ id, tier, start, end }`. A `RedactRule` is `{ id, tier, pattern, validate?, group?, description }`. `validate` is one of `luhn`, `iban`, `ssn` or `ipv4`.

Secret recognisers follow gitleaks. PII recognisers follow Presidio. Card, IBAN, SSN and IPv4 checks run in code. `analyzeOutput(text, { redact: 'all' })` applies the same recognisers to model output. The types `RedactOptions`, `RedactResult`, `Redaction`, `RedactRule` and `RedactTier` are exported too.
