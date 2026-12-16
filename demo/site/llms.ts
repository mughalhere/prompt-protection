import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RAW_URL, SITE_URL } from './facts.ts';
import type { SiteFacts } from './facts.ts';
import { guideMarkdown, guideUrl } from './guides.ts';
import type { Guide } from './guides.ts';

const read = (path: string): string => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

function sectionLinks(llms: string, heading: string): string[] {
  const section = llms.split(`\n## ${heading}\n`)[1]?.split('\n## ')[0] ?? '';
  return [...section.matchAll(/^- \[([^\]]+)\]\(/gm)].map((match) => match[1]);
}

/** Fails the build when the hand-kept API lists in the root llms.txt drift from src. */
function assertInSync(llms: string, facts: SiteFacts): void {
  const missingTools = facts.mcpTools.filter((tool) => !sectionLinks(llms, 'MCP tools').includes(tool));
  const unknownExports = sectionLinks(llms, 'Root API').filter((name) => !facts.rootExports.includes(name));
  if (missingTools.length > 0) throw new Error(`site: llms.txt lacks MCP tools: ${missingTools.join(', ')}`);
  if (unknownExports.length > 0) throw new Error(`site: llms.txt lists names missing from src/index.ts: ${unknownExports.join(', ')}`);
}

export function renderLlmsTxt(repoRoot: string, guides: Guide[], facts: SiteFacts): string {
  const llms = read(join(repoRoot, 'llms.txt'));
  assertInSync(llms, facts);
  const withoutSite = llms.replace(/\n## Site\n[\s\S]*?(?=\n## )/, '\n');
  if (withoutSite === llms) throw new Error('site: root llms.txt has no "## Site" section to replace');
  const guideLines = guides.map((guide) => `- [${guide.heading}](${guideUrl(guide, 'md')}): ${guide.summary}`);
  const generated = [
    '## Guides',
    '',
    ...guideLines,
    `- [Guides index](${SITE_URL}/docs/): all guides as HTML pages`,
    `- [Live demo](${SITE_URL}/): runs the library in the browser`,
    '',
    '## Full text',
    '',
    `- [llms-full.txt](${SITE_URL}/llms-full.txt): README, repo docs and guides in one file`,
    '',
  ].join('\n');
  if (!withoutSite.includes('\n## Docs\n')) throw new Error('site: root llms.txt has no "## Docs" section to insert before');
  return withoutSite.replace('\n## Docs\n', `\n${generated}\n## Docs\n`);
}

const DOC_ORDER = [
  'README',
  'GUARD_REFERENCE',
  'INTEGRATIONS',
  'GUARD',
  'ARCHITECTURE',
  'REFERENCE',
  'LIMITATIONS',
  'THREAT_MODEL',
  'API_STABILITY',
  'BENCHMARKS',
  'CONFORMANCE',
  'COMPARISON',
  'FAQ',
  'PYTHON',
  'ATR',
];

function repoDocPaths(repoRoot: string): string[] {
  const docsDir = join(repoRoot, 'docs');
  const stems = readdirSync(docsDir)
    .filter((name) => name.endsWith('.md'))
    .map((name) => name.replace(/\.md$/, ''));
  const rank = (stem: string): number => {
    const position = DOC_ORDER.indexOf(stem);
    return position === -1 ? DOC_ORDER.length : position;
  };
  const top = stems.sort((first, second) => rank(first) - rank(second) || first.localeCompare(second));
  const migrations = existsSync(join(docsDir, 'migrations'))
    ? readdirSync(join(docsDir, 'migrations')).filter((name) => name.endsWith('.md')).sort().map((name) => `docs/migrations/${name}`)
    : [];
  return ['README.md', ...top.map((stem) => `docs/${stem}.md`), ...migrations];
}

const ABSOLUTE_TARGET = /^(?:[a-z][a-z0-9+.-]*:|#)/i;

/** Makes each relative inline link absolute against the document's own URL. Code fences are left alone. */
export function absolutizeLinks(markdown: string, sourceUrl: string): string {
  let inFence = false;
  return markdown
    .split('\n')
    .map((line) => {
      if (/^\s{0,3}(```|~~~)/.test(line)) inFence = !inFence;
      if (inFence) return line;
      return line.replace(/\]\(([^)\s]+)((?:\s+"[^"]*")?)\)/g, (whole, target: string, title: string) =>
        ABSOLUTE_TARGET.test(target) ? whole : `](${new URL(target, sourceUrl).href}${title})`,
      );
    })
    .join('\n');
}

export function renderLlmsFull(repoRoot: string, guides: Guide[], facts: SiteFacts): string {
  const documents = [
    ...repoDocPaths(repoRoot).map((path) => ({ source: `${RAW_URL}/${path}`, text: read(join(repoRoot, path)) })),
    ...guides.map((guide) => ({ source: guideUrl(guide, 'md'), text: guideMarkdown(guide) })),
  ];
  const header = `# prompt-protection: full text\n\n> The README, the repo docs and the site guides for prompt-protection ${facts.version} in one file. The index is at ${SITE_URL}/llms.txt.\n`;
  const parts = documents.map(
    (document) => `---\n\nSource: ${document.source}\n\n${absolutizeLinks(document.text.trim(), document.source)}\n`,
  );
  return [header, ...parts].join('\n');
}
