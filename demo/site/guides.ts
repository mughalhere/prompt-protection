import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { marked } from 'marked';
import { BASE, NPM_URL, REPO_URL, SITE_URL } from './facts.ts';

export interface Guide {
  stem: string;
  title: string;
  heading: string;
  description: string;
  summary: string;
  breadcrumb: string;
  level: string;
  about: string;
  order: number;
  priority: number;
  lede: string;
  body: string;
}

export const SHIELD_PATHS = `<path d="M16 1 29 5.5V17c0 8.5-5.5 14.5-13 18C8.5 31.5 3 25.5 3 17V5.5z" fill="#5c6470"/><path d="M16 4 26.5 7.6V17c0 6.8-4.2 11.7-10.5 14.8C9.7 28.7 5.5 23.8 5.5 17V7.6z" fill="#b8401f"/><path d="M16 7.5 12.5 13l5 3.5-5 5.5 3.5 6" fill="none" stroke="#f6f4ef" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>`;

export const escapeHtml = (text: string): string =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

export const guideUrl = (guide: Guide, extension: 'html' | 'md'): string =>
  `${SITE_URL}/docs/${guide.stem}.${extension}`;

const REQUIRED_KEYS: Record<string, 'string' | 'number'> = {
  title: 'string',
  heading: 'string',
  description: 'string',
  summary: 'string',
  breadcrumb: 'string',
  level: 'string',
  order: 'number',
  priority: 'number',
  lede: 'string',
};

function parseFrontMatter(file: string, source: string): { data: Record<string, unknown>; body: string } {
  const match = /^---\n([\s\S]*?)\n---\n/.exec(source);
  if (!match) throw new Error(`site: ${file} has no front matter`);
  const data: Record<string, unknown> = {};
  for (const line of match[1].split('\n')) {
    const separator = line.indexOf(': ');
    const key = line.slice(0, separator);
    try {
      data[key] = JSON.parse(line.slice(separator + 2));
    } catch {
      throw new Error(`site: ${file} front matter key "${key}" is not valid JSON`);
    }
  }
  for (const [key, type] of Object.entries(REQUIRED_KEYS)) {
    if (!(key in data)) throw new Error(`site: ${file} front matter key "${key}" is missing`);
    if (typeof data[key] !== type) throw new Error(`site: ${file} front matter key "${key}" must be a ${type}`);
  }
  if ('about' in data && typeof data.about !== 'string') {
    throw new Error(`site: ${file} front matter key "about" must be a string`);
  }
  return { data, body: source.slice(match[0].length).trim() };
}

export function loadGuides(guidesDir: string): Guide[] {
  return readdirSync(guidesDir)
    .filter((name) => name.endsWith('.md'))
    .map((name) => {
      const source = readFileSync(join(guidesDir, name), 'utf8').replace(/\r\n/g, '\n');
      const { data, body } = parseFrontMatter(name, source);
      return { stem: name.replace(/\.md$/, ''), ...data, body } as Guide;
    })
    .sort((first, second) => first.order - second.order);
}

export function renderMarkdown(markdown: string): string {
  const html = marked.parse(markdown, { async: false });
  return html.replace(/<table>/g, '<div class="table-wrap"><table>').replace(/<\/table>/g, '</table></div>');
}

export function guideMarkdown(guide: Guide): string {
  return `# ${guide.heading}\n\n${guide.lede}\n\n${guide.body}\n`;
}

interface Page {
  title: string;
  description: string;
  canonical: string;
  ogType: 'article' | 'website';
  jsonLd: object[];
  alternateMarkdown?: string;
  main: string;
  version: string;
}

function renderPage(page: Page): string {
  const title = escapeHtml(page.title);
  const description = escapeHtml(page.description);
  const image = `${SITE_URL}/og-image.png`;
  const jsonLd = page.jsonLd
    .map((entry) => `<script type="application/ld+json">${JSON.stringify(entry)}</script>`)
    .join('\n');
  const alternate = page.alternateMarkdown
    ? `<link rel="alternate" type="text/markdown" href="${page.alternateMarkdown}" />\n`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<link rel="icon" type="image/svg+xml" href="${BASE}favicon.svg" />
<title>${title}</title>
<meta name="description" content="${description}" />
<link rel="canonical" href="${page.canonical}" />
${alternate}<link rel="describedby" href="${BASE}llms.txt" />
<link rel="preload" href="${BASE}fonts/ibm-plex-mono-latin-600.woff2" as="font" type="font/woff2" crossorigin />
<meta property="og:type" content="${page.ogType}" />
<meta property="og:site_name" content="prompt-protection" />
<meta property="og:title" content="${title}" />
<meta property="og:description" content="${description}" />
<meta property="og:url" content="${page.canonical}" />
<meta property="og:image" content="${image}" />
<meta property="og:image:width" content="1200" />
<meta property="og:image:height" content="630" />
<meta name="twitter:card" content="summary_large_image" />
<meta name="twitter:title" content="${title}" />
<meta name="twitter:description" content="${description}" />
<meta name="twitter:image" content="${image}" />
<link rel="stylesheet" href="${BASE}docs/docs.css" />
${jsonLd}
</head>
<body>
<a class="skip-link" href="#main">Skip to the content</a>
<nav class="topbar" aria-label="Site"><div class="topbar-inner">
  <a class="brand" href="${BASE}"><svg viewBox="0 0 32 36" width="22" height="25" aria-hidden="true" xmlns="http://www.w3.org/2000/svg">${SHIELD_PATHS}</svg>prompt-protection</a>
  <div class="topbar-links">
    <a href="${BASE}">Live demo</a>
    <a href="${BASE}docs/">Guides</a>
    <a href="${REPO_URL}" rel="noopener">GitHub</a>
    <a href="${NPM_URL}" rel="noopener">npm</a>
  </div>
</div></nav>
<main id="main">
${page.main}
</main>
<footer class="page-footer">
  <span>prompt-protection ${page.version}</span>
  <span>MIT licence</span>
  <a href="${BASE}">Live demo</a>
  <a href="${REPO_URL}" rel="noopener">GitHub</a>
  <a href="${NPM_URL}" rel="noopener">npm</a>
</footer>
</body>
</html>
`;
}

const breadcrumbList = (trail: { name: string; url: string }[]): object => ({
  '@context': 'https://schema.org',
  '@type': 'BreadcrumbList',
  itemListElement: trail.map((step, index) => ({
    '@type': 'ListItem',
    position: index + 1,
    name: step.name,
    item: step.url,
  })),
});

const homeStep = { name: 'prompt-protection', url: `${SITE_URL}/` };
const guidesStep = { name: 'Guides', url: `${SITE_URL}/docs/` };

export function renderGuidePage(guide: Guide, guides: Guide[], version: string): string {
  const related = guides
    .filter((other) => other.stem !== guide.stem)
    .map((other) => `<li><a href="./${other.stem}.html">${escapeHtml(other.heading)}</a></li>`)
    .join('\n');
  const main = `<div class="crumbs"><a href="${BASE}">Home</a> / <a href="${BASE}docs/">Guides</a> / ${escapeHtml(guide.breadcrumb)}</div>
<h1>${escapeHtml(guide.heading)}</h1>
<p class="lede">${escapeHtml(guide.lede)}</p>
<div class="guide-body">
${renderMarkdown(guide.body)}
</div>
<a class="cta" href="${BASE}">Try the live demo</a>
<div class="related">
<h2>Related guides</h2>
<ul>
${related}
</ul>
</div>`;
  return renderPage({
    title: guide.title,
    description: guide.description,
    canonical: guideUrl(guide, 'html'),
    ogType: 'article',
    alternateMarkdown: `./${guide.stem}.md`,
    version,
    main,
    jsonLd: [
      {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: guide.heading,
        description: guide.description,
        url: guideUrl(guide, 'html'),
        image: `${SITE_URL}/og-image.png`,
        proficiencyLevel: guide.level,
        author: { '@type': 'Person', name: 'mughalhere', url: 'https://github.com/mughalhere' },
        publisher: { '@type': 'Organization', name: 'prompt-protection', url: `${SITE_URL}/` },
        ...(guide.about ? { about: { '@type': 'Thing', name: guide.about } } : {}),
      },
      breadcrumbList([homeStep, guidesStep, { name: guide.breadcrumb, url: guideUrl(guide, 'html') }]),
    ],
  });
}

export function renderGuidesIndex(guides: Guide[], version: string): string {
  const items = guides
    .map(
      (guide) =>
        `<li><a href="./${guide.stem}.html">${escapeHtml(guide.heading)}</a><span>${escapeHtml(guide.summary)}</span></li>`,
    )
    .join('\n');
  const main = `<div class="crumbs"><a href="${BASE}">Home</a> / Guides</div>
<h1>Guides</h1>
<p class="lede">Practical pages on prompt injection, jailbreaks, output leaks and how prompt-protection compares with other tools.</p>
<ul class="guide-index">
${items}
</ul>
<div class="related">
<h2>Reference</h2>
<ul>
<li><a href="${REPO_URL}/blob/main/docs/README.md" rel="noopener">Docs index on GitHub</a>: guard reference, integrations, limitations, threat model</li>
<li><a href="${BASE}llms.txt">llms.txt</a> and <a href="${BASE}llms-full.txt">llms-full.txt</a>: the same material for AI agents</li>
</ul>
</div>`;
  return renderPage({
    title: 'Guides: prompt-protection',
    description:
      'Guides on preventing prompt injection in Node.js, detecting jailbreaks, scanning model output, OWASP LLM01 and how prompt-protection compares with other tools.',
    canonical: `${SITE_URL}/docs/`,
    ogType: 'website',
    version,
    main,
    jsonLd: [breadcrumbList([homeStep, guidesStep])],
  });
}
