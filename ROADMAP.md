# Roadmap

What is planned next, and why. Each item has a GitHub issue under one of three milestones:
**Storefront**, **Launch** and **Channels**. Comments and pull requests are welcome on any of them.

## Where the project stands (2026-12-02)

| Metric | Value | Source |
|---|---|---|
| GitHub stars | 2 | `gh api repos/mughalhere/prompt-protection` |
| Repo views, last 14 days | 33 views, 7 unique visitors | GitHub traffic API |
| Clones, last 14 days | 477 clones, 103 unique | GitHub traffic API |
| npm downloads | 5,569 in 30 days, 19,461 in 12 months | api.npmjs.org. Bot share not measured |
| PyPI downloads | 122 since 2026-11-27, mirrors excluded | pypistats.org |

People install the package far more often than they visit the repo. The work below fixes how people
find and judge the project first, then ships features that each reach a new group of developers.

## Phase 0: Storefront

1. Rewrite the README opening in plain language, with a short feature list. **Done.**
2. Add a "How it compares" table to the README. **Done.**
3. Move the text-detection reference and advanced guard usage to [docs/REFERENCE.md](docs/REFERENCE.md)
   and [docs/GUARD.md](docs/GUARD.md). **Done.**
4. Link the PyPI page back to this repo with `[project.urls]`. **Done.** It shows on the next PyPI release.
5. Add a 10-second GIF of the live demo blocking an exfiltration call, under the title ([#68](https://github.com/mughalhere/prompt-protection/issues/68)).
6. Add a social-preview image in the repo settings ([#69](https://github.com/mughalhere/prompt-protection/issues/69)).
7. Update the [alternatives page](https://mughalhere.github.io/prompt-protection/docs/alternatives.html):
   LLM Guard and Rebuff are archived, and StackOne Defender is missing ([#70](https://github.com/mughalhere/prompt-protection/issues/70)).

## Phase 1: Launch

1. Show HN post, with a first comment that tells the story and links the benchmark and the limitations ([#71](https://github.com/mughalhere/prompt-protection/issues/71)).
2. Three Reddit posts, at least three days apart: r/LocalLLaMA, r/node and r/netsec. Each post is written for its audience ([#72](https://github.com/mughalhere/prompt-protection/issues/72)).
3. Measure referrers before each post and 48 hours after it, with `docs/promotion/measure.sh`.

## Phase 2: Features that reach new developers

Ranked by reach per hour of work. Each one ships with a release, a changelog entry and a listing or docs pull request.

| # | Feature | Who it reaches |
|---|---|---|
| [F1](https://github.com/mughalhere/prompt-protection/issues/73) | **MCP guard proxy.** `npx prompt-protection-mcp proxy -- <server command>` wraps any MCP server and checks each tool call before it runs. | Claude Desktop, Cursor and Claude Code users, with no code to write |
| [F2](https://github.com/mughalhere/prompt-protection/issues/74) | **`scan-mcp` CLI and GitHub Action.** Runs `scanToolDefinition` over an `mcp.json` or a tool manifest. | Anyone who installs MCP servers. Listed on the GitHub Marketplace |
| [F3](https://github.com/mughalhere/prompt-protection/issues/75) | **Mastra adapter and Anthropic SDK tool-runner adapter.** | Two framework audiences with no adapter today |
| [F4](https://github.com/mughalhere/prompt-protection/issues/76) | **AgentDojo results**, run through the Python port. | Security readers who ask for a standard benchmark |
| [F5](https://github.com/mughalhere/prompt-protection/issues/77) | **Runnable examples** for the Vercel AI SDK, the OpenAI Agents SDK and LangChain.js, each with a StackBlitz link. | Developers who want to try it in one minute |
| [F6](https://github.com/mughalhere/prompt-protection/issues/78) | **Python parity:** spotlighting and canaries first, from the 4.5.0 deferred list. | Python agent developers |
| F7 | **ATR loader fixes** ([#44](https://github.com/mughalhere/prompt-protection/issues/44)). | ATR adopters |

Later, or sooner if users ask: `analyzeContent` for RAG and indirect injection, a streaming output scan, and non-English rules.

## Phase 3: Ongoing

- Answer prompt-injection questions in the Vercel AI SDK, LangChain.js and OpenAI Agents SDK repos when this library is directly relevant.
- Work through `docs/promotion/submissions-checklist.md`.
- Re-measure once a month and add a row below.

## Targets

These are estimates, not benchmarks. They get revised after the first launch is measured.

- Two weeks after Show HN: news.ycombinator.com in the referrers, and over 100 unique visitors in 14 days.
- 90 days: 50 or more stars, at least one public dependent repo, and F1 to F3 shipped.

## Monthly measurements

| Date | Stars | Unique visitors (14 d) | npm (30 d) | PyPI (30 d) | Top referrer |
|---|---|---|---|---|---|
| 2026-12-02 | 2 | 7 | 5,569 | 122 (5 d) | github.com (1) |
