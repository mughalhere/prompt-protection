import type { GuardDecision } from './types.js';

/** Thrown by `wrapTools` / `verify` paths when the guard blocks a tool call. */
export class ToolCallBlockedError extends Error {
  readonly decision: GuardDecision;
  /** The error an approver threw or rejected with, when that is why the call was blocked. */
  declare readonly cause?: unknown;

  constructor(decision: GuardDecision, options?: { cause?: unknown }) {
    const policy = decision.policy ?? 'guard';
    super(
      `prompt-protection: tool call "${decision.toolName}" blocked by ${policy} (sink ${decision.sink}, ${decision.flows.length} flow(s))`,
    );
    this.name = 'ToolCallBlockedError';
    this.decision = decision;
    if (options !== undefined && 'cause' in options) this.cause = options.cause;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
