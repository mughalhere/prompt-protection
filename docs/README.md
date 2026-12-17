# Documentation index

Find the page for what you want to do. The [main README](../README.md) has the install line and the quickstart.

## I want to…

| I want to… | Read |
|---|---|
| Install the package and block my first unsafe tool call | [README quickstart](../README.md#quickstart) |
| Wire the guard into the Vercel AI SDK, OpenAI Agents SDK, LangChain.js or MCP | [INTEGRATIONS.md](INTEGRATIONS.md) |
| Run an example that needs no API key | [examples/README.md](../examples/README.md) |
| Look up a guard method, a `createGuard` option, a preset or a reason code | [GUARD_REFERENCE.md](GUARD_REFERENCE.md) |
| Carry taint through memory and sub-agents | [GUARD.md](GUARD.md#taint-across-memory-sub-agents-and-approvals) |
| Show a human what they approve, and reject changed arguments | [GUARD.md](GUARD.md#taint-across-memory-sub-agents-and-approvals) |
| Pin tool definitions, set budgets, pick a preset or run in observe mode | [GUARD.md](GUARD.md) |
| Sign taint labels across processes | [GUARD.md](GUARD.md) (envelopes) and [GUARD_REFERENCE.md](GUARD_REFERENCE.md#envelopes) |
| Understand how the guard decides and in which order policies run | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Check which guard behaviours are tested, by number | [CONFORMANCE.md](CONFORMANCE.md) |
| Scan user input, model output or a tool definition as a string | [REFERENCE.md](REFERENCE.md) |
| Tune false positives in the text scan | [REFERENCE.md](REFERENCE.md#threshold-tuning) |
| Add custom text rules | [REFERENCE.md](REFERENCE.md#custom-rules) |
| Redact secrets and PII | [GUARD_REFERENCE.md](GUARD_REFERENCE.md#root-export-redact) |
| Load Agent Threat Rules packs, or map to OWASP and ATLAS | [ATR.md](ATR.md) and [GUARD.md](GUARD.md#standards-atr-owasp-atlas) |
| Send decisions to an audit log or OpenTelemetry | [GUARD.md](GUARD.md#observability) |
| Understand the assets, the attacker model and the non-goals | [THREAT_MODEL.md](THREAT_MODEL.md) |
| See what the guard misses | [LIMITATIONS.md](LIMITATIONS.md) |
| Read the benchmark and dataset numbers | [BENCHMARKS.md](BENCHMARKS.md) |
| Compare it with LLM Guard, Rebuff, NeMo Guardrails or Lakera | [COMPARISON.md](COMPARISON.md) |
| Find a quick answer on frameworks, speed, privacy or false positives | [FAQ.md](FAQ.md) |
| Know which imports are stable and which may change | [API_STABILITY.md](API_STABILITY.md) |
| Upgrade from 3.x to 4.x, or from 2.x | [migrations/v4.md](migrations/v4.md) and [REFERENCE.md](REFERENCE.md#migration-from-2x) |
| Use it from Python | [PYTHON.md](PYTHON.md) and the [Python package README](../python/README.md) |
| Know what failure does to a verdict, and which runtimes CI proves | [GUARD.md](GUARD.md#failure-semantics) |

## Pages

| Page | Contents |
|---|---|
| [GUARD_REFERENCE.md](GUARD_REFERENCE.md) | Every guard method, all 19 `GuardOptions` keys, presets, decision shape, reason codes, `redact` |
| [GUARD.md](GUARD.md) | Advanced guard usage with worked examples, standards, observability, failure semantics, runtimes |
| [INTEGRATIONS.md](INTEGRATIONS.md) | Framework adapters, the MCP server and its 7 tools, middleware |
| [ARCHITECTURE.md](ARCHITECTURE.md) | The decision path, the default policy order, spotlighting, canaries, where text detection fits |
| [CONFORMANCE.md](CONFORMANCE.md) | Numbered guard behaviours and the tests behind them |
| [REFERENCE.md](REFERENCE.md) | Text-detection API, options, categories, custom rules, middleware, adapters, tuning |
| [ATR.md](ATR.md) | What maps, what is skipped and what differs against Agent Threat Rules |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, trust boundaries, attacker capabilities, defences, non-goals, residual risks |
| [LIMITATIONS.md](LIMITATIONS.md) | What the guard and the text scan miss |
| [BENCHMARKS.md](BENCHMARKS.md) | Benchmark results, the classifier report, latency, size and datasets |
| [COMPARISON.md](COMPARISON.md) | Comparison with other tools, with sources |
| [FAQ.md](FAQ.md) | Short answers |
| [API_STABILITY.md](API_STABILITY.md) | Tiers, root exports, open unions, cadence, migrations |
| [migrations/v4.md](migrations/v4.md) | The 4.0 import-path changes |
| [PYTHON.md](PYTHON.md) | Where the Python port differs from the JS package |

## Outside docs/

- [llms.txt](../llms.txt): a link index for AI agents
- [CHANGELOG.md](../CHANGELOG.md), [ROADMAP.md](../ROADMAP.md), [CONTRIBUTING.md](../CONTRIBUTING.md), [SECURITY.md](../SECURITY.md)
- [datasets/README.md](../datasets/README.md) and [training/REPORT.md](../training/REPORT.md)
- [Demo site and guides](https://mughalhere.github.io/prompt-protection/)

## Keep the docs correct

`npm run docs:check` verifies every relative Markdown link and anchor. It also checks the version claims in the docs and the names in `llms.txt` against the package.
