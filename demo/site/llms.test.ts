import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { RAW_URL, SITE_URL } from './facts.ts';
import { SITE_FILES, makeFacts, makeGuide, makeSite } from './fixtures.ts';
import type { SiteFacts } from './facts.ts';
import { absolutizeLinks, renderLlmsFull, renderLlmsTxt } from './llms.ts';

const SOURCE = 'https://raw.example/main/docs/GUIDE.md';
const guides = [
  makeGuide({ stem: 'one', heading: 'One', summary: 'First summary.', body: 'Read [two](./two.md).' }),
  makeGuide({ stem: 'two', heading: 'Two', summary: 'Second summary.', order: 2 }),
];

describe('absolutizeLinks', () => {
  const cases: [string, string, string][] = [
    ['a sibling link', '[a](./a.md)', '[a](https://raw.example/main/docs/a.md)'],
    ['a bare relative link', '[a](a.md)', '[a](https://raw.example/main/docs/a.md)'],
    ['a parent link', '[a](../README.md)', '[a](https://raw.example/main/README.md)'],
    ['a root-relative link', '[a](/top.md)', '[a](https://raw.example/top.md)'],
    ['a link with a fragment', '[a](./a.md#part)', '[a](https://raw.example/main/docs/a.md#part)'],
    ['a link with a title', '[a](./a.md "Title")', '[a](https://raw.example/main/docs/a.md "Title")'],
    ['every link on one line', '[a](a.md) and [b](b.md)', '[a](https://raw.example/main/docs/a.md) and [b](https://raw.example/main/docs/b.md)'],
  ];
  for (const [name, input, expected] of cases) {
    it(`makes ${name} absolute against the source URL`, () => assert.equal(absolutizeLinks(input, SOURCE), expected));
  }

  const kept: [string, string][] = [
    ['an http link', '[a](http://example.test/a)'],
    ['an https link', '[a](https://example.test/a)'],
    ['a fragment-only link', '[a](#section)'],
    ['a mailto link', '[a](mailto:me@example.test)'],
    ['text with no links', 'Just words (in brackets) [only].'],
  ];
  for (const [name, input] of kept) {
    it(`keeps ${name} unchanged`, () => assert.equal(absolutizeLinks(input, SOURCE), input));
  }

  const fenced: [string, string][] = [
    ['backtick', '```'],
    ['tilde', '~~~'],
    ['language-tagged', '```ts'],
  ];
  for (const [name, open] of fenced) {
    it(`leaves ${name} code fences untouched and rewrites links after them`, () => {
      const input = [open, '[in](./a.md)', open.slice(0, 3), '[out](./a.md)'].join('\n');
      const expected = [open, '[in](./a.md)', open.slice(0, 3), '[out](https://raw.example/main/docs/a.md)'].join('\n');
      assert.equal(absolutizeLinks(input, SOURCE), expected);
    });
  }
});

describe('renderLlmsTxt', () => {
  const render = (t: Parameters<typeof makeSite>[0], overrides: Record<string, string> = {}, facts: Partial<SiteFacts> = {}): string => {
    const { repoRoot } = makeSite(t, overrides);
    return renderLlmsTxt(repoRoot, guides, makeFacts(facts));
  };

  it('follows llms.txt structure: H1, blockquote, then linked list items with a note', (t) => {
    const out = render(t);
    const [h1, , quote] = out.split('\n');
    assert.match(h1, /^# \S/);
    assert.match(quote, /^> \S/);
    const items = out.split('\n').filter((line) => line.startsWith('- '));
    assert.ok(items.length > 0);
    for (const line of items) assert.match(line, /^- \[[^\]]+\]\(https:\/\/[^)]+\): \S/);
  });

  it('lists each guide as a markdown link with its summary', (t) => {
    const out = render(t);
    assert.ok(out.includes(`- [One](${SITE_URL}/docs/one.md): First summary.`));
    assert.ok(out.includes(`- [Two](${SITE_URL}/docs/two.md): Second summary.`));
  });

  it('links the guides index, the live demo and llms-full.txt', (t) => {
    const out = render(t);
    for (const url of [`${SITE_URL}/docs/`, `${SITE_URL}/`, `${SITE_URL}/llms-full.txt`]) assert.ok(out.includes(`](${url})`), url);
  });

  it('replaces the Site section and inserts Guides before Docs', (t) => {
    const out = render(t);
    assert.ok(!out.includes('## Site'));
    assert.ok(!out.includes('old.example'));
    assert.ok(out.indexOf('## Guides') < out.indexOf('## Docs'));
    assert.ok(out.indexOf('## Full text') < out.indexOf('## Docs'));
  });

  it('keeps the hand-written sections', (t) => {
    const out = render(t);
    for (const heading of ['## Root API', '## MCP tools', '## Docs', '## Optional']) assert.ok(out.includes(heading), heading);
  });

  const llms = SITE_FILES['llms.txt'];
  const failures: [string, string, Partial<SiteFacts>, RegExp][] = [
    ['no Site section', llms.replace(/\n## Site\n[\s\S]*?(?=\n## )/, ''), {}, /no "## Site" section to replace/],
    ['no Docs section', llms.replace('\n## Docs\n', '\n## Reading\n'), {}, /no "## Docs" section to insert before/],
    ['an MCP tool the file does not list', llms, { mcpTools: ['alpha_tool', 'beta_tool', 'gamma_tool'] }, /lacks MCP tools: gamma_tool/],
    ['a Root API name that src does not export', llms, { rootExports: ['analyzePrompt'] }, /missing from src\/index\.ts: verifyPrompt/],
  ];
  for (const [name, text, facts, message] of failures) {
    it(`throws for ${name}`, (t) => {
      assert.throws(() => render(t, { 'llms.txt': text }, facts), message);
    });
  }
});

describe('renderLlmsFull', () => {
  const render = (t: Parameters<typeof makeSite>[0]): string => renderLlmsFull(makeSite(t).repoRoot, guides, makeFacts());
  const sources = (out: string): string[] => [...out.matchAll(/^Source: (.+)$/gm)].map((match) => match[1]);

  it('opens with a title that names the version and points at llms.txt', (t) => {
    const out = render(t);
    assert.ok(out.startsWith('# prompt-protection: full text'));
    assert.ok(out.includes('1.2.3'));
    assert.ok(out.includes(`${SITE_URL}/llms.txt`));
  });

  it('includes the README, the repo docs in reading order, migrations, then the guides', (t) => {
    assert.deepEqual(sources(render(t)), [
      `${RAW_URL}/README.md`,
      `${RAW_URL}/docs/GUARD.md`,
      `${RAW_URL}/docs/FAQ.md`,
      `${RAW_URL}/docs/ZETA.md`,
      `${RAW_URL}/docs/migrations/v2.md`,
      `${SITE_URL}/docs/one.md`,
      `${SITE_URL}/docs/two.md`,
    ]);
  });

  it('contains no relative links outside code fences', (t) => {
    const prose = render(t).replace(/^(```|~~~)[\s\S]*?^\1/gm, '');
    assert.deepEqual(prose.match(/\]\((?!https?:|#|mailto:)[^)]*\)/g), null);
  });

  it('resolves each link against the document that contains it', (t) => {
    const out = render(t);
    assert.ok(out.includes(`[the FAQ](${RAW_URL}/docs/FAQ.md)`));
    assert.ok(out.includes(`[home](${RAW_URL}/README.md)`));
    assert.ok(out.includes(`[two](${SITE_URL}/docs/two.md)`));
  });

  it('leaves links inside code fences as written', (t) => {
    assert.ok(render(t).includes('[kept](./raw.md)'));
  });

  it('renders each guide as its markdown form', (t) => {
    assert.ok(render(t).includes('# One\n\nSample lede.'));
  });
});
