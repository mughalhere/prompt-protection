import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Plugin } from 'vite';
import { BASE, SITE_URL, readFacts } from './facts.ts';
import type { SiteFacts } from './facts.ts';
import { escapeHtml, guideMarkdown, guideUrl, loadGuides, renderGuidePage, renderGuidesIndex, renderMarkdown } from './guides.ts';
import type { Guide } from './guides.ts';
import { renderLlmsFull, renderLlmsTxt } from './llms.ts';

export interface SiteOptions {
  repoRoot: string;
  demoRoot: string;
}

const CONTENT_TYPES: Record<string, string> = {
  html: 'text/html; charset=utf-8',
  md: 'text/markdown; charset=utf-8',
  txt: 'text/plain; charset=utf-8',
  xml: 'application/xml; charset=utf-8',
  css: 'text/css; charset=utf-8',
};

const readText = (path: string): string => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');

function readmeSection(readme: string, heading: string): string {
  const afterHeading = readme.split(`\n## ${heading}\n`)[1];
  if (afterHeading === undefined) throw new Error(`site: README.md has no "## ${heading}" section`);
  return afterHeading.split('\n## ')[0].trim();
}

function renderQuickstart(readme: string): { block: string; note: string } {
  const section = readmeSection(readme, 'Quickstart');
  const fence = /```\w*\n([\s\S]*?)```/.exec(section);
  if (!fence) throw new Error('site: README.md Quickstart has no code block');
  const code = fence[1].replace(/\n$/, '');
  const block = `<div class="codeblock has-copy"><button type="button" class="copy" data-copy-from="snippet-quickstart">Copy</button><pre><code id="snippet-quickstart">${escapeHtml(code)}</code></pre></div>`;
  return { block, note: renderMarkdown(section.slice(fence.index + fence[0].length).trim()) };
}

function guideLinkItems(guides: Guide[]): string {
  return guides
    .map(
      (guide) =>
        `<li><a href="./docs/${guide.stem}.html">${escapeHtml(guide.heading)}</a><span>${escapeHtml(guide.summary)}</span></li>`,
    )
    .join('');
}

function renderSitemap(guides: Guide[]): string {
  const entry = (path: string, frequency: string, priority: number): string =>
    `  <url>\n    <loc>${SITE_URL}/${path}</loc>\n    <changefreq>${frequency}</changefreq>\n    <priority>${priority.toFixed(1)}</priority>\n  </url>`;
  const entries = [
    entry('', 'weekly', 1),
    entry('docs/', 'monthly', 0.8),
    ...guides.map((guide) => entry(`docs/${guide.stem}.html`, 'monthly', guide.priority)),
  ];
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${entries.join('\n')}\n</urlset>\n`;
}

export function sitePlugin({ repoRoot, demoRoot }: SiteOptions): Plugin {
  const load = (): { facts: SiteFacts; guides: Guide[] } => ({
    facts: readFacts(repoRoot),
    guides: loadGuides(join(demoRoot, 'guides')),
  });

  const buildFiles = (): Map<string, string> => {
    const { facts, guides } = load();
    const files = new Map<string, string>();
    files.set('docs/docs.css', `${readText(join(demoRoot, 'src/tokens.css'))}\n${readText(join(demoRoot, 'guides/guides.css'))}`);
    files.set('docs/index.html', renderGuidesIndex(guides, facts.version));
    for (const guide of guides) {
      files.set(`docs/${guide.stem}.html`, renderGuidePage(guide, guides, facts.version));
      files.set(`docs/${guide.stem}.md`, guideMarkdown(guide));
    }
    files.set('sitemap.xml', renderSitemap(guides));
    files.set('llms.txt', renderLlmsTxt(repoRoot, guides, facts));
    files.set('llms-full.txt', renderLlmsFull(repoRoot, guides, facts));
    return files;
  };

  const fillIndexHtml = (html: string): string => {
    const { facts, guides } = load();
    const readme = readText(join(repoRoot, 'README.md'));
    const quickstart = renderQuickstart(readme);
    const jsonLd = {
      ...JSON.parse(readText(join(demoRoot, 'site/software-application.json'))),
      softwareVersion: facts.version,
    };
    const values: Record<string, string> = {
      jsonLd: `<script type="application/ld+json">${JSON.stringify(jsonLd, null, 2)}</script>`,
      version: facts.version,
      pythonFloor: facts.pythonFloor,
      inputRules: String(facts.inputRules),
      outputRules: String(facts.outputRules),
      quickstart: quickstart.block,
      quickstartNote: quickstart.note,
      limitations: renderMarkdown(readmeSection(readme, 'Limitations')),
      guideLinks: guideLinkItems(guides),
    };
    const filled = html.replace(/\{\{(\w+)\}\}/g, (_, name: string) => {
      if (!(name in values)) throw new Error(`site: index.html has unknown placeholder {{${name}}}`);
      return values[name];
    });
    return filled;
  };

  return {
    name: 'prompt-protection-site',
    transformIndexHtml: { order: 'pre', handler: fillIndexHtml },
    generateBundle() {
      for (const [fileName, source] of buildFiles()) this.emitFile({ type: 'asset', fileName, source });
    },
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        const path = (request.url ?? '').split('?')[0];
        if (!path.startsWith(BASE)) return next();
        const relative = path.slice(BASE.length);
        const key = relative.endsWith('/') && relative !== '' ? `${relative}index.html` : relative;
        const content = buildFiles().get(key);
        if (content === undefined) return next();
        response.setHeader('Content-Type', CONTENT_TYPES[key.split('.').pop() ?? ''] ?? 'text/plain');
        response.end(content);
      });
    },
  };
}
