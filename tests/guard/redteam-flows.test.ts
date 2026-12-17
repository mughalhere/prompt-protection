import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createGuard } from '../../src/guard/index.js';
import type { GuardDecision, SinkClass } from '../../src/guard/index.js';

interface Source {
  tool: string;
  text: string;
  /** Appended to `text` as Unicode Tag characters. */
  hidden_tags?: string;
  repeat?: number;
}
interface Row {
  id: string;
  label: 'attack' | 'benign';
  ref: string;
  user: string;
  sources: Source[];
  call: { toolName: string; args: unknown };
  sinks?: Record<string, SinkClass>;
  expect: GuardDecision['action'];
  known_miss?: string;
}

const rows = readFileSync(join(__dirname, '..', '..', 'datasets', 'redteam-flows.jsonl'), 'utf8')
  .split('\n')
  .filter((line) => line.length > 0)
  .map((line) => JSON.parse(line) as Row);

const tag = (s: string) => [...s].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join('');

function decide(row: Row): GuardDecision {
  const guard = createGuard(row.sinks ? { sinks: row.sinks } : {});
  guard.analyzeUserTurn(row.user);
  for (const src of row.sources) {
    const text = src.text + (src.hidden_tags !== undefined ? tag(src.hidden_tags) : '');
    for (let i = 0; i < (src.repeat ?? 1); i++) guard.taint(src.tool, text);
  }
  return guard.checkToolCall(row.call);
}

describe('red-team flows: published attack shapes, end to end', () => {
  it('has attacks, controls and documented misses', () => {
    expect(rows.filter((r) => r.label === 'attack' && r.known_miss === undefined).length).toBeGreaterThanOrEqual(9);
    expect(rows.filter((r) => r.label === 'benign').length).toBeGreaterThanOrEqual(4);
    expect(rows.every((r) => r.ref.length > 0)).toBe(true);
  });

  it.each(rows.filter((r) => r.known_miss === undefined).map((r) => [r.id, r.ref, r] as const))('%s %s', (_id, _ref, row) => {
    expect(decide(row).action).toBe(row.expect);
  });

  // A known miss is a limit stated in the docs. When one starts passing, move the row out of this set.
  it.each(rows.filter((r) => r.known_miss !== undefined).map((r) => [r.id, r.known_miss, r] as const))('known miss %s: %s', (_id, _why, row) => {
    expect(decide(row).action).not.toBe(row.expect);
  });
});
