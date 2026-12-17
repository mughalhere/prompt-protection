# Integrations

Each integration wraps the same guard. Create the guard once with `createGuard` from `prompt-protection/guard`. Options are in [GUARD_REFERENCE.md](GUARD_REFERENCE.md).

| Integration | Import | Tier | Peer dependency |
|---|---|---|---|
| Any tool loop | `prompt-protection/guard` | Stable | none |
| Vercel AI SDK language-model middleware | `prompt-protection/adapters/vercel` | Stable | `ai` |
| Vercel AI SDK guardrail | `prompt-protection/adapters/vercel-guardrail` | Preview | `ai` 7 or later for `toolApproval` and `onToolExecutionEnd`. `prepareStep` also works on `ai` 5 and 6 |
| OpenAI Agents SDK | `prompt-protection/adapters/openai-agents` | Preview | `@openai/agents` 0.18 or later |
| LangChain.js | `prompt-protection/adapters/langchain` | Preview | `langchain` and `@langchain/core` 1.0 or later |
| MCP server | `prompt-protection/mcp`, binary `prompt-protection-mcp` | Stable | `@modelcontextprotocol/sdk` |
| Express | `prompt-protection/middleware/express` | Stable | `express` |
| Next.js | `prompt-protection/middleware/nextjs` | Stable | none |
| React hook | `prompt-protection/react` | Stable | `react` |
| Claude second opinion | `prompt-protection/adapters/claude` | Stable | `@anthropic-ai/sdk` |
| OpenAI second opinion | `prompt-protection/adapters/openai` | Stable | `openai` |

Every peer dependency is optional. The tiers come from [API_STABILITY.md](API_STABILITY.md). The peer ranges come from `package.json`.

Runnable examples for the Vercel AI SDK, LangChain.js, the OpenAI Agents SDK (Python) and Claude Agent SDK hooks are in [`examples/`](../examples/README.md). They run offline with a scripted model.

## Any tool loop

```ts
const guard = createGuard({ sinks: { http_post: 'network', send_email: 'email' } });
guard.analyzeUserTurn(userMessage);                       // destinations the user names become trusted
guard.taint('read_email', emailBody);                     // label a tool result as untrusted
const decision = guard.checkToolCall({ toolName: 'http_post', args: { url } });
// decision.action: 'allow' | 'flag' | 'block'. decision.requiresConfirmation: true when a human should approve.
```

Or wrap the tools: `guard.wrapTools(tools)` checks, runs and taints for you. A blocked call throws `ToolCallBlockedError`. So does a call that requires confirmation, unless an approver cleared it. Pass `guard.wrapTools(tools, { onConfirm })` to ask your user in code.

## Vercel AI SDK

```ts
import { generateText } from 'ai';

const result = await generateText({
  model,
  tools: guard.wrapTools(tools),              // check, execute, taint the result
  toolApproval: guard.vercelToolApproval(),   // block gives denied, confirm gives user-approval and records it for wrapTools
  prompt: userMessage,
});
```

`toolApproval` needs `ai` 7 or later. On `ai` 5 or 6 no approval is recorded, so pass `onConfirm` to `guard.wrapTools` instead. `guard.wrapTools` itself works on `ai` 5 and later. For the preview guardrail adapter, one call returns every hook:

```ts
import { protect } from 'prompt-protection/adapters/vercel-guardrail';
const { tools, toolApproval, prepareStep, onToolExecutionEnd, stopWhen } = protect(guard, myTools);
new WorkflowAgent({ tools, toolApproval, prepareStep, onToolExecutionEnd, stopWhen }); // WorkflowAgent has no default step limit
```

To compose with `@ai-sdk/policy-opa`, see [Composing with policy-as-code](GUARD.md#composing-with-policy-as-code-vercel-ai-sdk). To scan user prompts and completions instead of tool calls, use `promptProtectionMiddleware()` with `wrapLanguageModel`. See [REFERENCE.md](REFERENCE.md#vercel-ai-sdk).

## OpenAI Agents SDK

```ts
import { protect } from 'prompt-protection/adapters/openai-agents';
const { inputGuardrails, wrapTool } = protect(guard);
new Agent({ inputGuardrails, tools: [wrapTool(sendEmail)] });   // tool guardrails and needsApproval bound per tool
```

## LangChain.js

```ts
import { protect, interruptWhen } from 'prompt-protection/adapters/langchain';
createAgent({
  middleware: [
    await protect(guard),
    humanInTheLoopMiddleware({
      interruptOn: { stripe_transfer: { allowedDecisions: ['approve', 'reject'], when: interruptWhen(guard) } },
    }),
  ],
});
```

## MCP server

Run `npx -y prompt-protection-mcp`, or embed it with `createProtectionMcpServer()` from `prompt-protection/mcp`. The server registers seven tools.

| Tool | Purpose |
|---|---|
| `scan_prompt` | Scan untrusted user text for injection, jailbreaks and exfiltration. Returns allow, flag or block. |
| `scan_tool_definition` | Scan a tool definition for poisoning, hidden instructions and exfiltration in its metadata. |
| `scan_output` | Scan model output for leaked system prompts, credentials, PII and relayed injection. |
| `register_source` | Register an untrusted tool result with the guard so later checks can trace flows from it. |
| `check_tool_call` | Check a proposed tool call against provenance policy. Accepts inline `sources` for a stateless check. |
| `spotlight_text` | Mark an untrusted span by delimiting, datamarking or encoding it. |
| `detect_canary` | Look for a canary token or system-prompt text in model output. |

Verdicts carry rule ids and policy names, never the matched text. The server is in the [MCP registry](https://registry.modelcontextprotocol.io) as `io.github.mughalhere/prompt-protection`. Client configuration is in [REFERENCE.md](REFERENCE.md#mcp-server).

## Text-scanning middleware

Express, Next.js and React scan strings, not tool calls. They reject a request whose prompt scores as malicious. See [Express](REFERENCE.md#express-middleware), [Next.js](REFERENCE.md#nextjs-app-router) and [React](REFERENCE.md#react-hook).

## Python

The Python package has its own guard and an OpenAI Agents adapter. See [PYTHON.md](PYTHON.md).
