import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import type { TestContext } from 'node:test';
import type { SiteFacts } from './facts.ts';
import type { Guide } from './guides.ts';

export const GUIDE_FIELDS: Record<string, unknown> = {
  title: 'Title',
  heading: 'Heading',
  description: 'Description',
  summary: 'Summary',
  breadcrumb: 'Crumb',
  level: 'Beginner',
  about: 'Topic',
  order: 1,
  priority: 0.8,
  lede: 'Lede.',
};

/** A guide file as authored: JSON-valued front matter, then the body. An `undefined` field is omitted. */
export function guideSource(fields: Record<string, unknown> = {}, body = 'Body text.', eol = '\n'): string {
  const lines = Object.entries({ ...GUIDE_FIELDS, ...fields })
    .filter(([, value]) => value !== undefined)
    .map(([key, value]) => `${key}: ${JSON.stringify(value)}`);
  return `---\n${lines.join('\n')}\n---\n${body}\n`.replace(/\n/g, eol);
}

export const makeGuide = (overrides: Partial<Guide> = {}): Guide => ({
  stem: 'sample',
  title: 'Sample title',
  heading: 'Sample heading',
  description: 'Sample description',
  summary: 'Sample summary.',
  breadcrumb: 'Sample crumb',
  level: 'Beginner',
  about: 'Sampling',
  order: 1,
  priority: 0.8,
  lede: 'Sample lede.',
  body: '## Part\n\nSample body.',
  ...overrides,
});

export const makeFacts = (overrides: Partial<SiteFacts> = {}): SiteFacts => ({
  version: '1.2.3',
  inputRules: 5,
  outputRules: 1,
  mcpTools: ['alpha_tool', 'beta_tool'],
  rootExports: ['analyzePrompt', 'verifyPrompt'],
  pythonFloor: '3.10',
  ...overrides,
});

const ruleFile = (name: string, count: number): string =>
  `export const ${name} = [\n${Array.from({ length: count }, (_, i) => `  {\n    id: '${name}-${i}',\n  },`).join('\n')}\n];\n`;

const lines = (...rows: string[]): string => rows.join('\n') + '\n';
const item = (name: string, note: string): string => `- [${name}](https://example.test/${name}): ${note}`;

export const SITE_FILES: Record<string, string> = {
  'package.json': '{ "name": "pp", "version": "1.2.3" }\n',
  'python/pyproject.toml': 'requires-python = ">=3.10"\n',
  'src/patterns/index.ts': lines(
    "import { aRules } from './a.js';",
    "import { bRules } from './b.js';",
    "import { cRules } from './c.js';",
    'export const ALL_RULES: PatternRule[] = [',
    '  ...aRules,',
    '  ...bRules,',
    '];',
    'export const OUTPUT_RULES: PatternRule[] = [...cRules];',
  ),
  'src/patterns/a.ts': ruleFile('aRules', 2),
  'src/patterns/b.ts': ruleFile('bRules', 3),
  'src/patterns/c.ts': ruleFile('cRules', 1),
  'src/mcp/server.ts': lines("server.registerTool('alpha_tool', {});", 'server.registerTool(BETA_TOOL.name, {});'),
  'src/mcp/tools-output.ts': lines('export const BETA_TOOL = {', "  name: 'beta_tool',", '};'),
  'src/index.ts': lines("export { analyzePrompt, verifyPrompt } from './api.js';", "export { redact } from './redact.js';"),
  'llms.txt': lines(
    '# prompt-protection',
    '',
    '> Guard prompts.',
    '',
    '## Root API',
    '',
    item('analyzePrompt', 'score text'),
    item('verifyPrompt', 'throw on block'),
    '',
    '## MCP tools',
    '',
    item('alpha_tool', 'first'),
    item('beta_tool', 'second'),
    '',
    '## Docs',
    '',
    item('FAQ', 'questions'),
    '',
    '## Site',
    '',
    '- [Old site](https://old.example/): to be replaced',
    '',
    '## Optional',
    '',
    item('Extra', 'more'),
  ),
  'README.md': lines(
    '# pp',
    '',
    '## Quickstart',
    '',
    '```ts',
    "const tag = '<b>';",
    '```',
    '',
    'After the code, see [the FAQ](docs/FAQ.md).',
    '',
    '## Limitations',
    '',
    'It is pattern based.',
  ),
  'docs/FAQ.md': lines('# FAQ', '', 'Back to [home](../README.md).', '', '```md', '[kept](./raw.md)', '```'),
  'docs/GUARD.md': lines('# Guard', '', 'See [the FAQ](./FAQ.md) or [GitHub](https://github.com/x/y).'),
  'docs/ZETA.md': lines('# Zeta'),
  'docs/migrations/v2.md': lines('# Migrate to v2'),
  'demo/guides/guides.css': '.guide{}\n',
  'demo/src/tokens.css': ':root{}\n',
  'demo/site/software-application.json': '{ "@type": "SoftwareApplication", "name": "pp" }\n',
  'demo/guides/first.md': guideSource({ order: 1, heading: 'First guide', summary: 'First summary.' }, 'Read [next](./second.md).'),
  'demo/guides/second.md': guideSource({ order: 2, heading: 'Second guide', summary: 'Second summary.', priority: 0.6 }),
};

export function writeTree(root: string, files: Record<string, string>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), content);
  }
}

export function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'pp-site-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Builds a repo root holding the default site fixture with `overrides` applied on top. */
export function makeSite(t: TestContext, overrides: Record<string, string> = {}): { repoRoot: string; demoRoot: string } {
  const repoRoot = tempDir(t);
  writeTree(repoRoot, { ...SITE_FILES, ...overrides });
  return { repoRoot, demoRoot: join(repoRoot, 'demo') };
}

export const without = (source: string, text: string): string => source.replace(text, '');
