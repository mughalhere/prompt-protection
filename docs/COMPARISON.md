# How it compares

Most tools in this space classify text. prompt-protection also tracks data flow into tool calls. This table is a point-in-time summary from 2026-12. Check each project before you decide.

| Tool | Language | What it does | Status |
|---|---|---|---|
| **prompt-protection** | TS / JS, Python | In-process tool-call guard with taint tracking, plus rule-based text detection | Active, MIT |
| [CaMeL](https://arxiv.org/abs/2503.18813) | Python | Research design. The model writes a plan as code and a custom interpreter enforces capabilities. | Research reference, not a library |
| [StackOne Defender](https://github.com/StackOneHQ/defender) | TS, Python | Scans tool responses for injected text before they reach the model, with rules and a local ML classifier | Active, Apache 2 |
| [LLM Guard](https://github.com/protectai/llm-guard) | Python | Broad set of ML-backed input and output scanners | Archived. Last push 2026-07-08 |
| [Rebuff](https://github.com/protectai/rebuff) | Python / JS | Heuristics, an LLM detector, a vector store and canaries | Archived. Last push 2024-08-07 |
| [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | Python | LLM-driven conversational rails | Active, Apache 2 |
| [Lakera Guard](https://www.lakera.ai/) | Hosted API | Commercial model-based classifier. Prompts go to the vendor. | Commercial |

## Where the status comes from

The GitHub API reports `archived: true` for `protectai/llm-guard` and `protectai/rebuff`, read on 2026-12-14. The `pushed_at` values are the last-push dates in the table. The API does not expose the date of the archive action. `StackOneHQ/defender` and `NVIDIA-NeMo/Guardrails` report `archived: false`. The Apache 2 label for StackOne Defender comes from the API licence field. The Apache 2 label for NeMo Guardrails comes from the earlier README, because the API licence field reads `NOASSERTION` for that repository. The licence field and the redirect from the old `NVIDIA/NeMo-Guardrails` path were read on 2026-12-17.

## How they combine

A text classifier finds suspicious content. The guard stops it reaching a dangerous tool. They work well together.

- **Use a model-based classifier** such as Lakera or an LLM Guard model when you must catch novel, semantically rephrased attacks. Those tools reason about intent. Regex cannot.
- **Use this library** when you need a deterministic decision inside your process. It calls nothing, sends nothing off-box and has zero dependencies.
- **Use both.** Run the cheap rules first. Escalate only the survivors to a model. The bundled [Claude and OpenAI adapters](REFERENCE.md#ai-adapters) do exactly that, and the local verdict always wins.

The [longer comparison on the demo site](https://mughalhere.github.io/prompt-protection/docs/alternatives.html) says when another tool is the better fit.
