import assert from 'node:assert/strict';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { BASE, NPM_URL, RAW_URL, REPO_URL, SITE_URL, readFacts } from './facts.ts';
import type { SiteFacts } from './facts.ts';
import { SITE_FILES, makeSite, without } from './fixtures.ts';

describe('site constants', () => {
  it('SITE_URL is the https origin of the project pages without a trailing slash', () => {
    assert.match(SITE_URL, /^https:\/\/[^/]+\/prompt-protection$/);
  });

  it('BASE is the path part of SITE_URL, slash-terminated', () => {
    assert.equal(`${new URL(SITE_URL).origin}${BASE}`, `${SITE_URL}/`);
  });

  it('repository, raw and npm URLs point at https hosts', () => {
    for (const url of [REPO_URL, RAW_URL, NPM_URL]) assert.match(url, /^https:\/\//);
    assert.ok(RAW_URL.startsWith('https://raw.githubusercontent.com/'));
    assert.ok(NPM_URL.endsWith('/prompt-protection'));
  });
});

describe('readFacts on a fixture repo', () => {
  it('derives every fact from the repo sources', (t) => {
    const { repoRoot } = makeSite(t);
    const expected: SiteFacts = {
      version: '1.2.3',
      inputRules: 5,
      outputRules: 1,
      mcpTools: ['alpha_tool', 'beta_tool'],
      rootExports: ['analyzePrompt', 'verifyPrompt', 'redact'],
      pythonFloor: '3.10',
    };
    assert.deepEqual(readFacts(repoRoot), expected);
  });

  it('accepts CRLF source files', (t) => {
    const crlf = SITE_FILES['python/pyproject.toml'].replace(/\n/g, '\r\n');
    const { repoRoot } = makeSite(t, { 'python/pyproject.toml': crlf });
    assert.equal(readFacts(repoRoot).pythonFloor, '3.10');
  });

  const failures: [string, Record<string, string>, RegExp][] = [
    ['no requires-python floor', { 'python/pyproject.toml': '[project]\n' }, /pyproject\.toml has no requires-python/],
    [
      'OUTPUT_RULES missing',
      { 'src/patterns/index.ts': SITE_FILES['src/patterns/index.ts'].replace('OUTPUT_RULES', 'OTHER') },
      /OUTPUT_RULES not found/,
    ],
    [
      'a spread rule set with no import',
      { 'src/patterns/index.ts': without(SITE_FILES['src/patterns/index.ts'], "import { aRules } from './a.js';") },
      /no import for aRules/,
    ],
    ['a tool constant with no definition', { 'src/mcp/tools-output.ts': '' }, /tool constant BETA_TOOL not found/],
  ];
  for (const [name, overrides, message] of failures) {
    it(`throws a site-prefixed error for ${name}`, (t) => {
      const { repoRoot } = makeSite(t, overrides);
      assert.throws(() => readFacts(repoRoot), message);
    });
  }
});

describe('readFacts on this repository', () => {
  const facts = readFacts(join(import.meta.dirname, '..', '..'));

  it('counts input and output rules as positive integers', () => {
    for (const count of [facts.inputRules, facts.outputRules]) {
      assert.ok(Number.isInteger(count) && count > 0, `expected a positive integer, got ${count}`);
    }
    assert.ok(facts.inputRules > facts.outputRules);
  });

  it('reads a semver version and a major.minor Python floor', () => {
    assert.match(facts.version, /^\d+\.\d+\.\d+/);
    assert.match(facts.pythonFloor, /^\d+\.\d+$/);
  });

  it('lists the MCP tools and the documented root API names', () => {
    assert.ok(facts.mcpTools.length > 0);
    for (const tool of facts.mcpTools) assert.match(tool, /^[a-z_]+$/);
    for (const name of ['analyzePrompt', 'verifyPrompt', 'analyzeOutput']) assert.ok(facts.rootExports.includes(name), name);
  });
});
