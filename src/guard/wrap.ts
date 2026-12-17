import { ToolCallBlockedError } from './errors.js';
import type { GuardDecision, ToolApprovalInput, ToolApprovalOutcome, ToolCall, WrappableTool } from './types.js';

export interface WrapHooks {
  check: (call: ToolCall) => GuardDecision;
  taint: (tool: string, value: unknown, id?: string) => void;
  /** Transforms a string result before it is returned to the model. */
  mark?: (text: string, sourceId: string) => string;
  /** Asked for a decision that requires confirmation. Only `true` approves (CAP-12). */
  confirm?: (decision: GuardDecision, call: ToolCall) => boolean | Promise<boolean>;
  /** Asked before `confirm`: has an approver already cleared this call? Only `true` approves. */
  approved?: (call: ToolCall) => boolean | Promise<boolean>;
}

async function answer(ask: () => boolean | Promise<boolean>): Promise<{ yes: boolean; failure?: { error: unknown } }> {
  try {
    return { yes: (await ask()) === true };
  } catch (error) {
    return { yes: false, failure: { error } };
  }
}

/** CAP-11: a decision that requires confirmation passes only through `approved`, then `confirm`. */
async function requireApproval(hooks: WrapHooks, decision: GuardDecision, call: ToolCall): Promise<void> {
  const { approved, confirm } = hooks;
  let failure: { error: unknown } | undefined;
  if (approved !== undefined) {
    const first = await answer(() => approved(call));
    if (first.yes) return;
    failure = first.failure;
  }
  if (confirm !== undefined) {
    const second = await answer(() => confirm(decision, call));
    if (second.yes) return;
    failure = second.failure ?? failure;
  }
  throw new ToolCallBlockedError(decision, failure !== undefined ? { cause: failure.error } : undefined);
}

function callIdOf(options: unknown): string | undefined {
  if (options !== null && typeof options === 'object' && 'toolCallId' in options) {
    const id = (options as { toolCallId?: unknown }).toolCallId;
    return typeof id === 'string' ? id : undefined;
  }
  return undefined;
}

/** The text of a thrown value as a framework would show it to the model. */
export function errorText(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === 'string') return err;
  try {
    return JSON.stringify(err) ?? String(err);
  } catch {
    return String(err);
  }
}

/**
 * Wraps every tool's `execute`: check → confirm → execute → taint → optional spotlight. A thrown
 * error is tainted too, then rethrown. Without `approved` or `confirm`, a decision that requires
 * confirmation throws `ToolCallBlockedError`.
 * Tools without `execute` (provider-executed) are returned unchanged.
 */
export function wrapTools<T extends Record<string, WrappableTool>>(tools: T, hooks: WrapHooks): T {
  const out: Record<string, WrappableTool> = {};
  for (const [name, tool] of Object.entries(tools)) {
    const execute = tool.execute;
    if (typeof execute !== 'function') {
      out[name] = tool;
      continue;
    }
    out[name] = {
      ...tool,
      execute: async (input: unknown, options?: unknown) => {
        const toolCallId = callIdOf(options);
        const call: ToolCall = { toolName: name, args: input, ...(toolCallId !== undefined ? { toolCallId } : {}) };
        const decision = hooks.check(call);
        if (decision.action === 'block') throw new ToolCallBlockedError(decision);
        if (decision.requiresConfirmation) await requireApproval(hooks, decision, call);
        const sourceId = toolCallId ?? `${name}:${Date.now()}:${Math.random().toString(36).slice(2, 8)}`;
        let result: unknown;
        try {
          result = await execute.call(tool, input, options);
        } catch (err) {
          // The framework shows the model this message, and the far side of the tool can write it.
          try {
            hooks.taint(name, errorText(err), sourceId);
          } catch {
            /* the tool's own error is the one the caller needs */
          }
          throw err;
        }
        hooks.taint(name, result, sourceId);
        if (hooks.mark && typeof result === 'string') return hooks.mark(result, sourceId);
        return result;
      },
    };
  }
  return out as T;
}

/** Maps a guard decision onto the Vercel AI SDK `ToolApprovalStatus` values. */
export function toApprovalOutcome(decision: GuardDecision): ToolApprovalOutcome {
  const reason = decision.policy ?? decision.reasons[0];
  if (decision.action === 'block') return { type: 'denied', ...(reason !== undefined ? { reason } : {}) };
  if (decision.requiresConfirmation) return { type: 'user-approval', ...(reason !== undefined ? { reason } : {}) };
  if (decision.action === 'flag') return { type: 'approved', ...(reason !== undefined ? { reason } : {}) };
  return 'not-applicable';
}

export function createToolApproval(check: (call: ToolCall) => GuardDecision) {
  return (input: ToolApprovalInput): ToolApprovalOutcome => {
    const { toolName, input: args, toolCallId } = input.toolCall;
    return toApprovalOutcome(check({ toolName, args, ...(toolCallId !== undefined ? { toolCallId } : {}) }));
  };
}

/** The approval function behind `guard.vercelToolApproval()`: `createToolApproval` plus recording (CAP-13). */
export function createRecordingApproval(
  check: (call: ToolCall) => GuardDecision,
  record: (toolCallId: string, args: unknown) => void,
) {
  return (input: ToolApprovalInput): ToolApprovalOutcome => {
    const { toolName, input: args, toolCallId } = input.toolCall;
    const outcome = toApprovalOutcome(check({ toolName, args, ...(toolCallId !== undefined ? { toolCallId } : {}) }));
    if (toolCallId !== undefined && typeof outcome !== 'string' && outcome.type === 'user-approval') record(toolCallId, args);
    return outcome;
  };
}
