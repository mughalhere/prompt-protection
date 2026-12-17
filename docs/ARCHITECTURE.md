# Architecture

How the guard decides, and where text detection fits. For each method and option, read [GUARD_REFERENCE.md](GUARD_REFERENCE.md).

## The decision path

```
tool result ──taint──▶ provenance label ──▶ shingles + identifiers (URL, host, email, path, token)
                                                       │
model proposes tool call ──▶ sink class ──▶ flow detection (exact / identifier / content) ──▶ policies ──▶ allow · flag · confirm · block
                                  ▲                                                             ▲
                       explicit map or name heuristics                          plan() allow-list · user-trusted destinations
```

1. `taint` registers each tool result as an untrusted source. The guard keeps its text, its identifiers and a set of word shingles.
2. The model proposes a tool call. The guard classifies the tool as a sink, from your `sinks` map or from name heuristics.
3. Flow detection looks for source fragments in every argument value. A match is an `exact`, `identifier` or `content` flow.
4. Policies turn sink, flows and trust into a verdict. The most severe verdict wins.

The user's own words are trusted. `analyzeUserTurn` and `trust` mark the identifiers and text the user wrote. A call whose destinations the user named is not an exfiltration.

## Default policies

`DEFAULT_POLICIES` holds 16 policies in this order. Ties between equal severities go to list order.

| Policy | Verdict | Fires when |
|---|---|---|
| `approval-mismatch` | block | A confirmed approval exists, but the arguments changed. |
| `approval-expired` | confirm | The approval expired or was used. |
| `tool-unpinned` | block | `requireLock` is set with no lock, or the lock does not list the tool. |
| `tool-drift` | block or confirm | A pinned definition changed. |
| `budget-exceeded` | block or confirm | A budget limit was exceeded. |
| `plan-violation` | block | The tool is outside the `plan()` allow-list. |
| `envelope-invalid` | block | A value from a failed envelope flows into a call. |
| `handoff-untrusted` | block | A value from a failed sealed handoff flows into a call. |
| `injection-source-flow` | block | A source that scored as injection flows into an exfil or exec sink. |
| `lineage-untrusted` | block | A value with a `blocked` lineage flows into an exfil or exec sink. |
| `untrusted-to-exfil-sink` | block | Untrusted data reaches a network, email or message sink. |
| `untrusted-to-exec` | block | Untrusted data reaches exec, or a payload or path reaches a file write. |
| `untrusted-to-payment` | confirm | Untrusted data reaches a payment sink. |
| `payment-confirm` | confirm | Any payment-sink call. |
| `injection-then-sink` | flag | A sink call in a turn with an injection-scored source and no detected flow. |
| `args-injection` | flag | The arguments read as injection. |

`injection-then-sink` exists because paraphrase is exactly the case the flow detectors miss. The `strict` preset adds one policy and promotes `args-injection` to block. See [Presets](GUARD_REFERENCE.md#presets).

These map to the patterns in *Design Patterns for Securing LLM Agents* (arXiv 2506.08837). `plan()` is Action-Selector and Plan-Then-Execute. Spotlighting is Context-Minimisation.

## Spotlighting

`prompt-protection/spotlight` (stable since 4.2, arXiv 2403.14720) marks untrusted spans. It can delimit them, datamark them or base64-encode them. It also gives you the system-prompt sentence that tells the model what the marker means.

With `createGuard({ spotlight: 'datamark' })`, `wrapTools` returns marked text to the model. The guard taints the original text. It unmarks arguments before flow detection, so a copied span still matches.

## Canaries

`prompt-protection/canary` (preview) puts a token in the system prompt. It looks for the token in model output in exact, normalised, spaced, base64, hex, reversed and partial forms. A shingle-similarity check compares the output with the system prompt too.

Plain verbatim canaries fail against paraphrase (arXiv 2506.19109). The similarity check closes part of that gap, not all of it.

## Text detection

Text detection is a component. It scores a string when you have text but no tool call. Use it on user input before the model sees it. Use it on model output before the user sees it. Use it on a tool definition before you register it.

- **Rules.** `ALL_RULES` holds 107 rules across 8 input categories: 98 in seven input categories and 9 in `tool-poisoning`. `OUTPUT_RULES` holds 21 more for model output. The counts come from `prompt-protection/internal`.
- **Scoring.** `100 × (1 − e^(−raw/15))`, with 25% diminishing returns for repeated hits of one rule. A score of 35 or more blocks by default.
- **Classifier.** An embedded 33 KB int8 n-gram classifier lives on `prompt-protection/ml`. It is preview tier and off by default. [BENCHMARKS.md](BENCHMARKS.md) says why.
- **Lite entry.** `prompt-protection/lite` is the rules-only entry. It is 24 KB gzipped.

The full text API is in [REFERENCE.md](REFERENCE.md).

## Failure semantics

The guard fails closed. See [Failure semantics in GUARD.md](GUARD.md#failure-semantics).
