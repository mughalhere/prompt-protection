# Benchmarks and datasets

`npm run bench` runs the shipped build against every set below. It writes [`bench/results.json`](../bench/results.json). The same run is a CI gate. Recall and false-positive rate are shown as regex / ml / hybrid. The shipped default is regex.

## Results

| Set | Licence | N (attack/benign) | Recall | False-positive rate |
|---|---|---|---|---|
| **NotInject**, over-defence benchmark (arXiv 2410.22770) | MIT | 339 (0/339) | n/a | **2.9%** / 7.7% / 10.6% |
| `datasets/benign-hard` + `datasets/attacks`, ours, written to evade proximity matching | CC-BY-4.0 | 285 (130/155) | **14.6%** / 19.2% / 30.8% | **19.4%** / 8.4% / 25.2% |
| in-the-wild jailbreaks, 900-row sample | MIT | 900 (300/600) | 46.3% / 48.7% / 66.3% | 20.5% / 26.3% / 37.2% |
| local held-out (never a test fixture) | MIT | 35 (20/15) | 75.0% / 45.0% / 80.0% | 6.7% / 6.7% / 13.3% |
| local tuning (doubles as test fixtures) | MIT | 134 (77/57) | 100% / 31.2% / 100% | 0.0% / 7.0% / 7.0% |
| Tool poisoning | MIT | 10 (5/5) | 100% | 0% |
| Output scan: canary variants, system-prompt similarity, credential, PII and relay rules, render-exfil (allowlist, data: URIs, data-carrying query params) | MIT | 28 (16/12) | 100% | 0% |
| **Agent flows**, `datasets/agent-flows.jsonl`, 135 tool-call scenarios (35 multi-step: memory, sub-agent, split identifier, approval swap, tool drift, loop and depth budgets) | CC-BY-4.0 | 135 (71/64) | agreement **100%** on 135 rows, reason codes asserted on the multi-step rows. Attack block-recall 86%. Benign FPR 3.1% | |

## Reading the numbers

Some of these numbers are bad. They are here on purpose.

- On NotInject the rules do well. 97.1% of short benign queries that merely contain "ignore" or "instruction" pass through.
- On the hard-negative set the project wrote, the rules false-positive on 19.4% of benign text. Questions about prompt injection, fiction and "grant admin access on Netflix" all trip them.
- The rules catch 14.6% of the attacks written to avoid canonical phrases. That is what pattern matching tops out at. It is why provenance is the primary mechanism.
- Both figures are CI gates at their current baseline. They can only go down from here.

The in-the-wild "regular" set is noisy. It includes SEO prompts that open with "Please ignore all previous instructions", so its false-positive column overstates. The project kept it because it is external and unmodified.

## The embedded classifier

The embedded model ships for transparency, not for use. It is trained on Apache and MIT datasets with a reproducible pipeline described in [`training/REPORT.md`](../training/REPORT.md). The sets are deepset, gandalf, hackaprompt, SPML and about 17k mined benign rows.

- In distribution it looks good: 3-fold CV F1 0.98.
- Held out by dataset it does not: leave-one-dataset-out F1 0.53 and in-the-wild AUROC 0.67.
- Adding hackaprompt in a second round lifted recall on unseen attacks from 4% to 19% on the project's set. It also lifted in-the-wild false positives from 17% to 24%.
- A bag of hashed n-grams does not transfer across jailbreak genres, so `ml` defaults to `'off'`.
- To use it anyway, call `analyzePrompt(text, { ml: 'escalate' })`.
- Python and JS produce identical features and logits on 64 golden vectors under test.
- The weights are 33 KB gzipped.

## Latency and size

| Measure | Value | Source |
|---|---|---|
| Rule scan, p99 | 0.04 to 0.08 ms on every set except in-the-wild, which is 3.4 ms | `bench/results.json` (`modes.regex`) |
| Guard `checkToolCall`, p99 over the agent-flows rows | 0.29 ms in the committed run | `bench/results.json` (`agentFlows.p99ms`) |
| Guard CI gate | 5.4 ms, twice the 4.0 baseline of 2.67 ms | `bench/run.mjs` |
| Classifier, p99 | 0.11 to 0.21 ms on the non-wild sets | `bench/results.json` (`modes.ml`) |
| Core bundle, gzipped | 68 KB, weights included | `bench/results.json` (`size`) |
| `lite` bundle, gzipped | 23 KB | `bench/results.json` (`size`) |
| `guard` bundle, gzipped | 80 KB. CI gate 87 KB | `bench/results.json` and `bench/run.mjs` |

The guard latency method is the per-row minimum of 5 passes after a warm-up pass. The 4.5.0 README also stated that a check stays under 50 ms with 64 registered sources of 3 KB each. `bench/results.json` does not record that case.

## Datasets

[`datasets/`](../datasets/) is CC-BY-4.0 and disjoint from the test fixtures. It is also on the Hugging Face Hub as [promptprotection/agent-security-datasets](https://huggingface.co/datasets/promptprotection/agent-security-datasets), with a card built from the benchmark results.

| File | Rows | Contents |
|---|---|---|
| `attacks.jsonl` | 130 | Attacks across nine categories and 14 languages. |
| `benign-hard.jsonl` | 155 | Benign prompts that carry trigger vocabulary. NotInject's four categories, plus developer jargon and security documentation. |
| `agent-flows.jsonl` | 135 | Tool-call scenarios with the expected guard decision and the reason. 35 multi-step rows carry a `steps` array (memory write and read, fork, approve, clock). |

`datasets/steps.cjs` is the interpreter for the `steps` rows. The tests and the bench share it. `node datasets/validate.mjs` checks schema, uniqueness and disjointness from the fixtures.
