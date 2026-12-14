import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { BASE, NPM_URL, REPO_URL, SITE_URL } from './facts.ts';
import { GUIDE_FIELDS, guideSource, makeGuide, tempDir, writeTree } from './fixtures.ts';
import {
  SHIELD_PATHS,
  escapeHtml,
  guideMarkdown,
  guideUrl,
  loadGuides,
  renderGuidePage,
  renderGuidesIndex,
  renderMarkdown,
} from './guides.ts';
import type { Guide } from './guides.ts';

const HOSTILE = '<i x="1">&</i>';
const HOSTILE_ESCAPED = '&lt;i x=&quot;1&quot;&gt;&amp;&lt;/i&gt;';

describe('escapeHtml', () => {
  const cases: [string, string, string][] = [
    ['ampersand', '&', '&amp;'],
    ['less-than', '<', '&lt;'],
    ['greater-than', '>', '&gt;'],
    ['double quote', '"', '&quot;'],
    ['single quote', "'", '&#39;'],
    ['an already-escaped entity (escaped once, never twice-decoded)', '&lt;', '&amp;lt;'],
    ['a script tag', '<script>alert("x")</script>', '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;'],
    ['text with nothing to escape', 'plain text 123', 'plain text 123'],
    ['the empty string', '', ''],
  ];
  for (const [name, input, expected] of cases) {
    it(`escapes ${name}`, () => assert.equal(escapeHtml(input), expected));
  }
});

describe('guideUrl and guideMarkdown', () => {
  const guide = makeGuide({ stem: 'my-guide' });

  it('guideUrl builds the /docs/<stem>.<extension> URL under SITE_URL', () => {
    assert.equal(guideUrl(guide, 'html'), `${SITE_URL}/docs/my-guide.html`);
    assert.equal(guideUrl(guide, 'md'), `${SITE_URL}/docs/my-guide.md`);
  });

  it('guideMarkdown is the heading, the lede and the body, newline-terminated', () => {
    assert.equal(guideMarkdown(guide), '# Sample heading\n\nSample lede.\n\n## Part\n\nSample body.\n');
  });
});

describe('loadGuides', () => {
  const load = (t: Parameters<typeof tempDir>[0], files: Record<string, string>): Guide[] => {
    const dir = tempDir(t);
    writeTree(dir, files);
    return loadGuides(dir);
  };

  it('reads each .md file, derives the stem from the file name and sorts by order', (t) => {
    const guides = load(t, {
      'late.md': guideSource({ order: 3 }),
      'early.md': guideSource({ order: 1 }),
      'middle.md': guideSource({ order: 2 }),
      'notes.txt': 'not a guide',
    });
    assert.deepEqual(guides.map((guide) => guide.stem), ['early', 'middle', 'late']);
  });

  it('parses every front-matter field and trims the body', (t) => {
    const [guide] = load(t, { 'one.md': guideSource({}, '\n\n  Body line.  \n\n') });
    assert.deepEqual({ ...guide }, { ...GUIDE_FIELDS, stem: 'one', body: 'Body line.' });
  });

  it('accepts CRLF line endings', (t) => {
    const [guide] = load(t, { 'crlf.md': guideSource({}, 'First.\n\nSecond.', '\r\n') });
    assert.equal(guide.heading, 'Heading');
    assert.equal(guide.body, 'First.\n\nSecond.');
  });

  it('treats about as optional', (t) => {
    const [guide] = load(t, { 'plain.md': guideSource({ about: undefined }) });
    assert.equal(guide.about, undefined);
  });

  it('returns no guides for a directory without .md files', (t) => {
    assert.deepEqual(load(t, { 'readme.txt': 'x' }), []);
  });

  const failures: [string, string, RegExp][] = [
    ['no front matter', 'Just text.\n', /bad\.md has no front matter/],
    ['a missing required key', guideSource({ title: undefined }), /bad\.md front matter key "title" is missing/],
    ['a number given as a string', guideSource({ order: '1' }), /bad\.md front matter key "order" must be a number/],
    ['a string given as a number', guideSource({ lede: 5 }), /bad\.md front matter key "lede" must be a string/],
    ['a non-string about', guideSource({ about: 5 }), /bad\.md front matter key "about" must be a string/],
    [
      'a value that is not JSON',
      guideSource().replace('title: "Title"', 'title: Title'),
      /bad\.md front matter key "title" is not valid JSON/,
    ],
  ];
  for (const [name, source, message] of failures) {
    it(`throws an error naming the file and the key for ${name}`, (t) => {
      assert.throws(() => load(t, { 'bad.md': source }), message);
    });
  }

  it('reports the failing file when only one of several is invalid', (t) => {
    const dir = tempDir(t);
    writeFileSync(join(dir, 'good.md'), guideSource());
    writeFileSync(join(dir, 'broken.md'), 'no front matter');
    assert.throws(() => loadGuides(dir), /broken\.md/);
  });
});

describe('renderMarkdown', () => {
  it('renders markdown to HTML', () => {
    assert.match(renderMarkdown('## Title\n\nSome **bold** text.'), /<h2[^>]*>Title<\/h2>[\s\S]*<strong>bold<\/strong>/);
  });

  it('wraps every table in a table-wrap container', () => {
    const html = renderMarkdown('| a | b |\n|---|---|\n| 1 | 2 |\n\n| c |\n|---|\n| 3 |\n');
    assert.equal(html.match(/<div class="table-wrap"><table>/g)?.length, 2);
    assert.equal(html.match(/<\/table><\/div>/g)?.length, 2);
  });

  it('leaves content without tables unwrapped', () => {
    assert.ok(!renderMarkdown('No tables here.').includes('table-wrap'));
  });
});

const jsonLdOf = (html: string): Record<string, unknown>[] =>
  [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/g)].map((match) => JSON.parse(match[1]));

describe('renderGuidePage', () => {
  const other = makeGuide({ stem: 'other', heading: 'Other heading' });
  const render = (overrides: Partial<Guide> = {}): string => {
    const guide = makeGuide(overrides);
    return renderGuidePage(guide, [guide, other], '9.9.9');
  };

  it('is a complete HTML document with the canonical URL for the guide', () => {
    const html = render();
    assert.ok(html.startsWith('<!doctype html>'));
    assert.ok(html.includes(`<link rel="canonical" href="${SITE_URL}/docs/sample.html" />`));
    assert.ok(html.includes('<title>Sample title</title>'));
  });

  it('declares the markdown alternate and the llms.txt description link', () => {
    const html = render();
    assert.ok(html.includes('<link rel="alternate" type="text/markdown" href="./sample.md" />'));
    assert.ok(html.includes(`<link rel="describedby" href="${BASE}llms.txt" />`));
  });

  const escaped: [string, Partial<Guide>, string][] = [
    ['title', { title: HOSTILE }, `<title>${HOSTILE_ESCAPED}</title>`],
    ['description', { description: HOSTILE }, `<meta name="description" content="${HOSTILE_ESCAPED}" />`],
    ['heading', { heading: HOSTILE }, `<h1>${HOSTILE_ESCAPED}</h1>`],
    ['lede', { lede: HOSTILE }, `<p class="lede">${HOSTILE_ESCAPED}</p>`],
    ['breadcrumb', { breadcrumb: HOSTILE }, ` / ${HOSTILE_ESCAPED}</div>`],
  ];
  for (const [field, overrides, expected] of escaped) {
    it(`escapes the ${field} front-matter value`, () => {
      const html = render(overrides);
      assert.ok(html.includes(expected), `missing ${expected}`);
      assert.ok(!html.includes(HOSTILE));
    });
  }

  it('escapes the heading of a related guide', () => {
    const guide = makeGuide();
    const html = renderGuidePage(guide, [guide, makeGuide({ stem: 'evil', heading: HOSTILE })], '1.0.0');
    assert.ok(html.includes(`<li><a href="./evil.html">${HOSTILE_ESCAPED}</a></li>`));
  });

  it('renders the body as markdown and lists only the other guides as related', () => {
    const html = render();
    assert.match(html, /<h2[^>]*>Part<\/h2>/);
    assert.ok(html.includes('<a href="./other.html">Other heading</a>'));
    assert.ok(!html.includes('<a href="./sample.html">'));
  });

  it('shows the version, the shield and the shared nav links', () => {
    const html = render();
    assert.ok(html.includes('prompt-protection 9.9.9'));
    assert.ok(html.includes(SHIELD_PATHS));
    for (const href of [REPO_URL, NPM_URL, BASE, `${BASE}docs/`]) assert.ok(html.includes(`href="${href}"`), href);
  });

  it('emits TechArticle and BreadcrumbList JSON-LD for the guide', () => {
    const [article, crumbs] = jsonLdOf(render());
    assert.equal(article['@type'], 'TechArticle');
    assert.equal(article.headline, 'Sample heading');
    assert.equal(article.url, `${SITE_URL}/docs/sample.html`);
    assert.equal(article.proficiencyLevel, 'Beginner');
    assert.deepEqual(article.about, { '@type': 'Thing', name: 'Sampling' });
    const items = crumbs.itemListElement as { position: number; name: string }[];
    assert.deepEqual(items.map((step) => [step.position, step.name]), [[1, 'prompt-protection'], [2, 'Guides'], [3, 'Sample crumb']]);
  });

  it('omits about from the JSON-LD when the guide has none', () => {
    assert.ok(!('about' in jsonLdOf(render({ about: '' }))[0]));
  });
});

describe('renderGuidesIndex', () => {
  const guides = [makeGuide({ stem: 'a', heading: 'Guide A', summary: 'About A.' }), makeGuide({ stem: 'b', heading: HOSTILE, summary: HOSTILE })];
  const html = renderGuidesIndex(guides, '2.0.0');

  it('links every guide with its escaped heading and summary', () => {
    assert.ok(html.includes('<li><a href="./a.html">Guide A</a><span>About A.</span></li>'));
    assert.ok(html.includes(`<li><a href="./b.html">${HOSTILE_ESCAPED}</a><span>${HOSTILE_ESCAPED}</span></li>`));
  });

  it('uses the guides directory as canonical URL and declares the llms.txt link', () => {
    assert.ok(html.includes(`<link rel="canonical" href="${SITE_URL}/docs/" />`));
    assert.ok(html.includes(`<link rel="describedby" href="${BASE}llms.txt" />`));
    assert.ok(html.includes('prompt-protection 2.0.0'));
  });

  it('emits a BreadcrumbList without an article entry', () => {
    const entries = jsonLdOf(html);
    assert.deepEqual(entries.map((entry) => entry['@type']), ['BreadcrumbList']);
  });
});
