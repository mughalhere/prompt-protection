# Guard: advanced usage

The [README quickstart](../README.md#quickstart) covers the basic loop. [GUARD_REFERENCE.md](GUARD_REFERENCE.md) lists every method and option. This page covers the rest of the guard: memory, sub-agents, approvals, pinning, budgets, presets and signed envelopes. It also covers standards, observability, policy-as-code, failure semantics and runtime support.

## Taint across memory, sub-agents and approvals

Taint survives three places it used to leak (4.1):

```ts
// Memory: persist the entry next to the value, read it back next session with its lineage.
const { store, entry } = guard.taintMemoryWrite('summarise', summary, { key: 'notes/today' });
if (store) await db.put(entry.key, { value: summary, entry });
// … later, in a new guard:
guard.memoryRead([savedEntry]);               // a blocked lineage into an exfil/exec sink → 'lineage-untrusted'

// Sub-agents: the child guard inherits sources, labels and trusted identifiers; depth increments.
const child = guard.fork();                   // or createGuard({ inherit: guard.handoff() }) across a boundary

// Approvals: what the human saw is what runs.
const card = await guard.approvalCard(call);  // rendered fields, tainted marks, card.digest
guard.confirm(card.id, card.digest, 'alice'); // UI echoes the digest back
guard.checkToolCall(call);                    // identical args → allow ('approved'); changed args → block ('approval-mismatch')
```

Every decision carries `reasons: DecisionReason[]` (stable codes, `docs/CONFORMANCE.md`) and `depth`.

Static structure (4.2): pin what the agent may call, and bound how often.

```ts
const lock = await guard.pin(tools);          // digests name, description, schema, annotations; persist it
// … next process: guard.lock(savedLock); await guard.verify(tools)
guard.wrapTools(tools);                       // a redefined description now blocks with 'tool-drift'
guard.checkToolCall({ toolName: 'new_tool', args });   // unlisted under a lock → 'tool-unpinned'

createGuard({ budgets: { maxCallsPerTurn: 20, maxRepeatIdentical: 3, maxDepth: 2 } });
// the 4th identical call, or the 21st this turn → 'budget-exceeded'

import { createBoundary } from 'prompt-protection/spotlight';
const boundary = createBoundary({ mode: 'datamark' });
createGuard({ spotlight: boundary });         // one marker, one system-prompt sentence: boundary.instruction
```

Under a lock, `readOnlyHint: true` makes a tool a non-sink and an unannotated tool the name heuristics cannot place resolves to `unknown` (treated as exfil and exec) unless you set `annotationsDefault: 'heuristic'` or name its sink in `sinks`.

Operability (4.3): pick a preset, observe before you enforce, and read the reason chain.

```ts
createGuard({ preset: 'strict' });            // 'balanced' (default) · 'strict' · 'permissive'; explicit options win
createGuard({ mode: 'observe' });             // action is always 'allow'; decision.observedAction is the verdict
import { explain } from 'prompt-protection/guard';
explain(decision);                            // { summary, chain: [{ code, policy, because, flows }] }
```



Output side: `analyzeOutput(text, { renderAllowlist: ['ourcompany.com', '*.cdn.ourcompany.com'], conversation })` blocks markdown/HTML that would render or link an unlisted host (inline and reference-style links, autolinks, `src`, `srcset`, `poster`, CSS `url()`, `href`, `action`, meta refresh), a `data:` URI, or a query parameter carrying high-entropy or conversation-derived data (off unless the allowlist is set). `redact(text)` and `analyzeOutput(text, { redact: 'all' })` replace secrets and PII (gitleaks / Presidio shapes, checksums validated in code).

Trust across boundaries (4.4, preview): a label is only worth what signs it.

```ts
import { seal, generateKey } from 'prompt-protection/envelope';
const key = await generateKey('HS256', 'k1');                       // or 'EdDSA' (Ed25519, Node ≥ 20.19.3)
const env = await seal(toolResult, key, { label: 'tool', ttlMs: 60_000, from: 'fetcher' });
// … in the receiving process:
const { opened, error } = await guard.taintEnvelope(env, key);       // forged / expired / replayed → a blocked source
const child = await guard.sealHandoff(key);                         // sealed TaintHandoff for a sub-agent elsewhere
await other.absorbSealed(child, key);                               // bad seal → 'handoff-untrusted' on any flow
const entry = await guard.sealMemoryEntry(write.entry);             // memoryReadSealed() reads unsigned entries as blocked
```

## Standards: ATR, OWASP, ATLAS

`prompt-protection/atr` loads [Agent Threat Rules](https://github.com/Agent-Threat-Rule/agent-threat-rules) packs as `customRules` and emits findings in the ATR `ScanResult` shape. ATR is the Sigma-style open standard for agent threats, adopted by Microsoft, Cisco, MISP and SigmaHQ.

```ts
import { loadAtrRules, toAtrFindings } from 'prompt-protection/atr';
import { parseAtrYaml } from 'prompt-protection/atr/yaml';   // optional `yaml` peer

const { rules, report } = loadAtrRules(await parseAtrYaml(packYaml), { agentSource: 'llm_input', lane: 'enforce' });
const result = analyzePrompt(text, { customRules: rules });
const findings = toAtrFindings(result);   // { matches: [{ rule_id: 'ATR-2026-00001', severity, confidence, … }], engine: { rules_version } }
```

The engine follows the spec's mandatory behaviours (no short-circuit, `scan_target` and `agent_source` filtering, draft and deprecated rules skipped, the enforce lane) and `tests/atr/conformance.test.ts` checks each one. Conditions the engine cannot express faithfully are skipped with a reason in `report`, never approximated: `condition: all`, the named and behavioural formats, PCRE-only syntax. Native rules carry OWASP LLM Top 10 (2025) and MITRE ATLAS ids in `mappings`, with a CI floor on coverage. One real difference from the reference engine: we scan normalised text while it scans raw, so zero-width and case-sensitive ATR rules behave differently here. `docs/ATR.md` lists the deltas.

## Observability

```ts
import { createAuditLog, replayAuditLog } from 'prompt-protection/audit';
const audit = createAuditLog({ sink: (line) => appendFile('decisions.jsonl', line + '\n') });
analyzePrompt(text, { logger: audit });          // one hash-chained record per decision, content as a digest
const { valid } = await replayAuditLog(lines);   // false if any record or link was altered

import { createOtelLogger } from 'prompt-protection/otel';   // optional @opentelemetry/api peer
const logger = await createOtelLogger();          // span events + pp.decisions counter, pp.* attributes, no prompt text
```

## Composing with policy-as-code (Vercel AI SDK)

`prompt-protection/adapters/vercel-guardrail` implements the GuardrailProvider shape proposed in [vercel/ai#13434](https://github.com/vercel/ai/issues/13434): a pre-call decision, context for the approval card, and hash-chained receipts. It composes with `@ai-sdk/policy-opa`:

```ts
import { createGuardrailProvider, composeToolApproval } from 'prompt-protection/adapters/vercel-guardrail';
const provider = createGuardrailProvider(guard, { tools: Object.keys(tools) });
await generateText({
  model, tools: guard.wrapTools(tools),
  toolApproval: composeToolApproval(opaToolApproval, provider.toolApproval()),  // deny wins, reasons joined
  onToolExecutionEnd: provider.onToolExecutionEnd(),   // receipt + taint into memory (ASI06)
  prepareStep: provider.prepareStep(),                 // drop sink tools after an injection-scored source
});
```

## Failure semantics

Every shipped regex is fuzzed with [`recheck`](https://makenowjust-labs.github.io/recheck/) in CI (`npm run test:redos`). That is 148 of them, across the input, output and tool rules, the sink heuristics, identifier extraction and normalisation. At 3.1.0 the result is 148 safe, 0 allowlisted, 0 vulnerable. The first run found 28 quadratic-or-worse patterns in 3.0.0 and one more once the fuzzer had enough time. I rewrote all 29 and no benchmark number moved.

The library fails closed. If anything inside it throws (a rule, a policy, a sink resolver, a classifier adapter) the verdict is `block`, with a synthetic `internal-error` match and `result.error` set, and the logger receives the event with `error`. Set `failMode: 'open'` to let input through instead; the error is still reported. A logger that throws never changes a verdict.

| Fault | prompt-protection (default) | `failMode: 'open'` | For comparison |
|---|---|---|---|
| Rule / allowlist regex throws | `block`, rule `internal-error` | `allow`, `error` set | n/a |
| Guard policy throws | `block`, `policy` = the faulty policy id | policy skipped | n/a |
| Sink resolver throws | `block`, `policy: 'internal-error'` | `allow`, `error` set | n/a |
| LLM adapter (`verifyPromptAsync`) throws | rejects, nothing passes | sync verdict stands | openai-agents-js guardrails fail open on unexpected results ([#1810](https://github.com/openai/openai-agents-js/issues/1810), [#1816](https://github.com/openai/openai-agents-js/issues/1816), [#1803](https://github.com/openai/openai-agents-js/issues/1803)) |
| Logger throws | verdict unchanged, `onLoggerError` called | same | Vercel AI SDK `onToolExecutionStart` swallows throws, so it cannot deny ([#15842](https://github.com/vercel/ai/issues/15842)); use `toolApproval` / `wrapTools` |

## Runtime compatibility

Verified in CI on every push (`scripts/compat/`):

| Runtime | How it is proven |
|---|---|
| Node 20 / 22 / 24 | full test suite + bench gate |
| Bun (latest) | `bun scripts/compat/smoke.mjs`: rules verdict, guard decision, canary detection against the built package |
| Deno 2 | `deno run --allow-read scripts/compat/smoke.mjs` |
| Edge / browser | `node --experimental-vm-modules scripts/compat/no-globals.mjs` evaluates `dist/lite.js`, `dist/guard/index.js`, `dist/index.js` and `dist/canary/index.js` in a bare `vm` context with no `process`, `Buffer`, `require`, `setTimeout` or `fetch`, and a linker that rejects every import. Only `TextEncoder`, `atob`, `crypto` and core ECMAScript are available, the same surface Cloudflare Workers, Vercel Edge and browsers give you. |

The library makes no network calls and reads no environment: `grep -rE "fetch\(|XMLHttpRequest|sendBeacon" dist/` returns nothing.
