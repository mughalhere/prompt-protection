# Examples

Each folder shows an exfiltration attempt being refused. They run offline with a scripted model, so
no API key is needed, and each script exits non-zero if an assertion fails.

| Folder | Stack | Run | What it shows |
|---|---|---|---|
| [`vercel-ai-sdk`](vercel-ai-sdk) | `ai` 7 | `npm install && npm start` | A denied call two ways (`wrapTools`, `toolApproval`), what the model receives, and that a parallel call is not affected. [Open in StackBlitz](https://stackblitz.com/github/mughalhere/prompt-protection/tree/main/examples/vercel-ai-sdk) |
| [`langchain`](langchain) | `langchain` 1.x | `npm install && npm start` | `protect(guard)` as a `wrapToolCall` middleware refusing a call to a tool the agent author never named (the MCP case). [Open in StackBlitz](https://stackblitz.com/github/mughalhere/prompt-protection/tree/main/examples/langchain) |
| [`openai-agents-python`](openai-agents-python) | `openai-agents` (Python) | `pip install -r requirements.txt && python main.py` | The email reaches the model unchanged; the send to the address inside it is denied. |
| [`claude-agent-sdk`](claude-agent-sdk) | Claude Agent SDK hooks | `npm install && npm start` | Hand-written `PreToolUse` / `PostToolUse` hooks around the guard. There is no adapter for this SDK yet; the hooks are called directly with the SDK's input shapes. [Open in StackBlitz](https://stackblitz.com/github/mughalhere/prompt-protection/tree/main/examples/claude-agent-sdk) |
| [`vercel-policy-opa`](vercel-policy-opa) | `ai` + OPA | documentation only | Composing an OPA policy with the guard's `toolApproval`. |

These folders are not part of the build or the published package.
