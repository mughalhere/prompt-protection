import { canonicalJson } from '../utils/canonical.js';
import type { ApprovalStore } from './approval.js';

/** Shared by symbol, not by import: each tsup entry bundles its own copy of this module. */
const RECORDER = Symbol.for('prompt-protection.approval-recorder');

type Recorder = (toolCallId: string, args: unknown) => void;

/** Binds a `user-approval` answer to `(toolCallId, canonicalJson(args))` in the guard's approval store. */
export function recordGrant(store: Pick<ApprovalStore, 'grant'>, toolCallId: string, args: unknown): void {
  try {
    store.grant(toolCallId, canonicalJson(args));
  } catch {
    /* args that cannot be canonicalised cannot be bound, so no grant exists */
  }
}

/** Lets adapters record against a guard without a public member on it. */
export function publishRecorder(guard: object, store: Pick<ApprovalStore, 'grant'>): void {
  const record: Recorder = (toolCallId, args) => recordGrant(store, toolCallId, args);
  Object.defineProperty(guard, RECORDER, { value: record });
}

export function recordApproval(guard: object, toolCallId: string, args: unknown): void {
  const record = (guard as { [RECORDER]?: Recorder })[RECORDER];
  if (typeof record === 'function') record(toolCallId, args);
}
