# API stability

Three tiers. The tier decides what a version bump means for you.

| Tier | Contract | Where |
|---|---|---|
| **Stable** | Full semver. Removing or narrowing anything here is a major, announced one minor ahead with a deprecation note. | root entry, `/guard`, `/spotlight` (since 4.2), `/adapters/vercel`, `/mcp`, `/middleware/*`, `/react`, `/adapters/claude`, `/adapters/openai` |
| **Preview** | May change in a **minor**. Every change is listed under "Preview changes" in the CHANGELOG. Entry files carry a `@beta` header. | `/ml`, `/atr`, `/atr/yaml`, `/audit`, `/otel`, `/canary`, `/adapters/vercel-guardrail`, `/adapters/openai-agents` (4.3), `/adapters/langchain` (4.3), `/envelope` (4.4), `/lite`, the Python package `prompt-protection` (4.5) |
| **Internal** | No contract. Any release may change or remove it. | `/internal` |

`tests/api-surface.test.ts` asserts the root runtime export list; a change there is a change here.

## Stable root exports

| Export | Kind |
|---|---|
| `analyzePrompt`, `verifyPrompt`, `stripPrompt`, `verifyPromptAsync` | input scoring |
| `analyzeOutput` | output scoring |
| `redact` | secret and PII redaction. See [GUARD_REFERENCE.md](GUARD_REFERENCE.md#root-export-redact) |
| `scanToolDefinition` | tool-definition scoring |
| `createProtectionSession` | multi-turn correlation |
| `createConsoleLogger` | logging |
| `PromptInjectionError` | thrown by `verify*` on `block` |
| `ClaudeAdapter`, `OpenAIAdapter` | optional second-opinion adapters (also on their subpaths) |
| `RULES_VERSION` | rule-pack pin |
| every `type` export | result, option and event shapes |

## Open unions

`ThreatCategory`, `ProtectionEvent['type']`, `ProtectionEvent['direction']`, guard `SinkKind`,
`FlowKind`, `DecisionReason`, `TrustLabel` and `LineageKind` are declared as `'known' | ... | (string & {})`.
New members arrive in minors. Handle an unknown value as `flag`; do not `switch` exhaustively over them.
Closed unions (`Action`, `SeverityLevel`, `RulePrecision`, `FailMode`, guard `PolicyAction`) stay closed
and are stable.

## Guard additions are appended

A minor may append policies to `DEFAULT_POLICIES` (4.1 added `approval-mismatch`, `approval-expired`,
`lineage-untrusted`). A `policies:` override replaces the whole list, so an override written against an
older minor keeps its old behaviour and gains nothing; spread `DEFAULT_POLICIES` to keep up. New
`GuardDecision` fields (`depth`, `approval`) and new `Guard` methods are additive; `GuardDecision.reasons`
is now typed `DecisionReason[]`, which every `string[]` consumer already accepts.
`tests/api-surface.test.ts` asserts the exact `/guard` runtime export list.

## What versions independently of the package

- **Rules**: `RULES_VERSION`. Adding, removing or reweighting rules is at most a minor; the benchmark
  gates in `bench/run.mjs` are the compatibility contract for rules.
- **Classifier**: `ModelMeta.version` (`/ml`, preview). A retrain never bumps the package major.

## Cadence

- patch: fixes and rule updates, at most weekly
- minor: additive stable API, preview changes, monthly
- major: at least six months apart, only for an incompatible change to the stable tier, always with
  `docs/migrations/v<N>.md`

Pre-releases publish under the `next` dist-tag; `latest` never moves to one.

## Version policy and migrations

1.0, 2.0 and 3.0 were cut as majors for milestone reasons. From 4.0, a major means an incompatible change to the stable tier. Majors come at least six months apart and ship with a migration document.

| Migration | Where |
|---|---|
| 4.0 | [migrations/v4.md](migrations/v4.md). Import-path changes only. Nothing was renamed and no behaviour changed. |
| 2.x | [REFERENCE.md](REFERENCE.md#migration-from-2x) |

`ThreatCategory` and the event unions are open, so new categories arrive in minors. Rules version separately as `RULES_VERSION`.
