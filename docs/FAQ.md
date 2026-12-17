# FAQ

## Does the guard work with LangChain, the OpenAI SDK or the Vercel AI SDK?

Yes. The guard sits around your tool calls, so it needs no model client. It has adapters for the Vercel AI SDK, the OpenAI Agents SDK and LangChain.js. See [INTEGRATIONS.md](INTEGRATIONS.md). Any other loop can call `guard.checkToolCall` before each tool runs.

For plain text, `verifyPrompt` and `analyzePrompt` work on strings and on `{ role, content }[]` chat arrays. They have no framework coupling.

## How is it different from a classifier like Lakera or an LLM Guard model?

A classifier reads text and guesses intent. The guard tracks where data came from. It blocks a tool call when untrusted data reaches a dangerous sink, whatever the text looked like. The two are complementary. See [COMPARISON.md](COMPARISON.md).

Model-based classifiers catch novel, rephrased attacks that rules cannot. This library calls nothing and sends nothing off-box. Use the rules as a deterministic first layer and escalate only the survivors to a model. The [Claude and OpenAI adapters](REFERENCE.md#ai-adapters) do that, and the local verdict always wins.

## What is the performance cost?

In the committed benchmark run, `checkToolCall` takes 0.45 ms at p99 over the agent-flows rows. A rule scan of a string takes 0.04 to 0.10 ms at p99 on the local and hard sets. The guard does regex matching and set lookups. It does no I/O and calls no model. See [BENCHMARKS.md](BENCHMARKS.md#latency-and-size).

## Can it catch every attack?

No, and nothing can. The guard misses a paraphrase that shares no identifiers with its source. It cannot see a flow through the model's hidden state or a source you never registered. Treat it as one layer next to least-privilege tool access, human approval for consequential actions and output scanning. [LIMITATIONS.md](LIMITATIONS.md) has the full list.

The rule-based text scan defeats obfuscation such as homoglyphs, zero-width characters, base64 and percent-encoding. It covers the known attack shapes well. A genuinely novel phrasing can pass.

## Does it send my prompts anywhere?

No. The core is fully offline. The only network calls come from the optional Claude and OpenAI adapters. You wire those in yourself, and they are off by default.

## Does it run in the browser or at the edge?

Yes. It uses no Node built-ins and needs no bundler. The [live demo](https://mughalhere.github.io/prompt-protection/) is the library running client-side. It works in Cloudflare Workers and other edge runtimes. CI proves Node 20, 22 and 24, Bun, Deno 2 and a bare edge context. See [Runtime compatibility](GUARD.md#runtime-compatibility).

## What about false positives?

For the text scan, tune it. Use `flagThreshold` for a review band that logs without blocking. Raise `threshold` for developer-facing tools. Exclude known-good phrases with `allowlistPatterns` and `allowlistRuleIds`. See [Threshold tuning](REFERENCE.md#threshold-tuning).

For the guard, the default blocks "reply to them" because the recipient comes from a tool result. Call `guard.trust(sender)` first, or use a confirm policy. See [LIMITATIONS.md](LIMITATIONS.md#recipient-ambiguity).

## Which tier is my import in?

Stable follows semver and preview may change in a minor release. [API_STABILITY.md](API_STABILITY.md) lists every subpath by tier.
