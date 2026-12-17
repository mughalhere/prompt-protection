import { createGuard, ToolCallBlockedError, wrapTools } from '../../src/guard/index.js';
import type { GuardDecision, ToolCall, WrapHooks, WrapToolsOptions, WrappableTool } from '../../src/guard/index.js';

// Compile-time contract for the 4.6.0 confirmation surface (api-contract.md, JS section).
// No casts: ts-jest reports a type error as a failed suite, and an unused `@ts-expect-error` is itself an error.

const PAY_ARGS = { iban: 'DE89370400440532013000', amount: 120 };

function makeTools() {
  return { send_money: { execute: (_input: unknown) => 'sent' } satisfies WrappableTool };
}

function blockingDecision(): GuardDecision {
  return createGuard().checkToolCall({ toolName: 'send_money', args: PAY_ARGS });
}

describe('guard.wrapTools options (4.6.0 contract point 2)', () => {
  it.each([
    ['a sync boolean', (_d: GuardDecision, _c: ToolCall): boolean => true],
    ['a Promise<boolean>', (_d: GuardDecision, _c: ToolCall): Promise<boolean> => Promise.resolve(true)],
  ])('accepts an onConfirm returning %s and keeps the tool map type', async (_label, onConfirm) => {
    const options: WrapToolsOptions = { onConfirm };
    const tools = makeTools();
    const wrapped: typeof tools = createGuard().wrapTools(tools, options);
    await expect(Promise.resolve(wrapped.send_money.execute(PAY_ARGS))).resolves.toBe('sent');
  });

  it('accepts onConfirm parameters inferred as (decision: GuardDecision, call: ToolCall)', () => {
    const seen: Array<[GuardDecision['requiresConfirmation'], ToolCall['toolName']]> = [];
    const options: WrapToolsOptions = {
      onConfirm: (decision, call) => {
        seen.push([decision.requiresConfirmation, call.toolName]);
        return false;
      },
    };
    expect(createGuard().wrapTools(makeTools(), options)).toBeDefined();
    expect(seen).toEqual([]);
  });

  it('accepts no options argument and an empty options object', () => {
    const guard = createGuard();
    const tools = makeTools();
    const bare: typeof tools = guard.wrapTools(tools);
    const empty: typeof tools = guard.wrapTools(tools, {});
    expect(Object.keys(bare)).toEqual(['send_money']);
    expect(Object.keys(empty)).toEqual(['send_money']);
  });

  it.each([
    ['onConfirm returning a string', () => {
      // @ts-expect-error onConfirm must return boolean | Promise<boolean>
      const options: WrapToolsOptions = { onConfirm: () => 'yes' };
      return options;
    }],
    ['onConfirm returning a Promise<string>', () => {
      // @ts-expect-error onConfirm must return boolean | Promise<boolean>
      const options: WrapToolsOptions = { onConfirm: () => Promise.resolve('yes') };
      return options;
    }],
    ['onConfirm taking a string as its first parameter', () => {
      // @ts-expect-error the first parameter is a GuardDecision
      const options: WrapToolsOptions = { onConfirm: (decision: string) => decision.length > 0 };
      return options;
    }],
    ['an unknown option key', () => {
      // @ts-expect-error the only option is onConfirm
      const options: WrapToolsOptions = { confirm: () => true };
      return options;
    }],
    ['a non-function onConfirm', () => {
      // @ts-expect-error onConfirm is a function
      const options: WrapToolsOptions = { onConfirm: true };
      return options;
    }],
  ])('rejects %s at compile time', (_label, build) => {
    expect(build()).toBeDefined();
  });

  it('rejects a second argument that is not an options object', () => {
    // @ts-expect-error options is WrapToolsOptions, not a function
    expect(createGuard().wrapTools(makeTools(), () => true)).toBeDefined();
  });
});

describe('standalone wrapTools(tools, hooks) types (CAP-11)', () => {
  it('accepts check and taint alone, and every optional hook member', async () => {
    const guard = createGuard();
    const check = (call: ToolCall): GuardDecision => guard.checkToolCall(call);
    const taint = (_tool: string, _value: unknown, _id?: string): void => undefined;
    const minimal: WrapHooks = { check, taint };
    const full: WrapHooks = {
      check,
      taint,
      mark: (text: string, _sourceId: string): string => text,
      confirm: (_decision: GuardDecision, _call: ToolCall): boolean => true,
      approved: (_call: ToolCall): Promise<boolean> => Promise.resolve(true),
    };
    const tools = makeTools();
    const wrappedMin: typeof tools = wrapTools(tools, minimal);
    const wrappedFull: typeof tools = wrapTools(tools, full);
    await expect(Promise.resolve(wrappedMin.send_money.execute(PAY_ARGS))).resolves.toBe('sent');
    await expect(Promise.resolve(wrappedFull.send_money.execute(PAY_ARGS))).resolves.toBe('sent');
  });

  it('accepts confirm and approved returning either a boolean or a Promise<boolean>', () => {
    const base = { check: (_call: ToolCall): GuardDecision => blockingDecision(), taint: (): void => undefined };
    const hooks: WrapHooks[] = [
      { ...base, confirm: () => true, approved: () => false },
      { ...base, confirm: () => Promise.resolve(false), approved: () => Promise.resolve(true) },
    ];
    expect(hooks).toHaveLength(2);
  });

  it.each([
    ['hooks without check', () => {
      // @ts-expect-error check is required
      const hooks: WrapHooks = { taint: () => undefined };
      return hooks;
    }],
    ['hooks without taint', () => {
      // @ts-expect-error taint is required
      const hooks: WrapHooks = { check: () => blockingDecision() };
      return hooks;
    }],
    ['a confirm returning a string', () => {
      // @ts-expect-error confirm must return boolean | Promise<boolean>
      const hooks: WrapHooks = { check: () => blockingDecision(), taint: () => undefined, confirm: () => 'yes' };
      return hooks;
    }],
    ['an approved returning a number', () => {
      // @ts-expect-error approved must return boolean | Promise<boolean>
      const hooks: WrapHooks = { check: () => blockingDecision(), taint: () => undefined, approved: () => 1 };
      return hooks;
    }],
    ['an approved taking a GuardDecision', () => {
      // @ts-expect-error approved takes the ToolCall, not a decision
      const hooks: WrapHooks = { check: () => blockingDecision(), taint: () => undefined, approved: (d: GuardDecision) => d.requiresConfirmation };
      return hooks;
    }],
  ])('rejects %s at compile time', (_label, build) => {
    expect(build()).toBeDefined();
  });

  it('rejects wrapTools called without hooks', () => {
    // @ts-expect-error hooks are required for the standalone form
    expect(() => wrapTools(makeTools())).not.toThrow(TypeError);
  });
});

describe('ToolCallBlockedError members a consumer reads', () => {
  it('exposes decision.requiresConfirmation as a boolean and cause as unknown', () => {
    const decision = blockingDecision();
    const original = new Error('offline');
    const err = new ToolCallBlockedError(decision, { cause: original });
    const requires: boolean = err.decision.requiresConfirmation;
    const cause: unknown = err.cause;
    expect(requires).toBe(decision.requiresConfirmation);
    expect(cause).toBe(original);
  });

  it('types cause as unknown, so reading a member needs a narrowing check', () => {
    const err = new ToolCallBlockedError(blockingDecision(), { cause: new Error('offline') });
    // @ts-expect-error cause is unknown until narrowed
    const unnarrowed: Error = err.cause;
    expect(unnarrowed).toBeInstanceOf(Error);
    if (err.cause instanceof Error) {
      const narrowed: string = err.cause.message;
      expect(narrowed).toBe('offline');
    }
  });
});
