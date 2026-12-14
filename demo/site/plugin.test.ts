import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Plugin } from 'vite';
import { BASE, SITE_URL } from './facts.ts';
import { makeSite } from './fixtures.ts';
import { sitePlugin } from './plugin.ts';
import type { SiteOptions } from './plugin.ts';

type Test = Parameters<typeof makeSite>[0];
interface Emitted {
  type: string;
  fileName: string;
  source: string;
}
interface Middleware {
  (request: { url?: string }, response: { setHeader: (name: string, value: string) => void; end: (body: string) => void }, next: () => void): void;
}
interface Hooks {
  name: string;
  transformIndexHtml: { order: string; handler: (html: string) => string };
  generateBundle: (this: { emitFile: (file: Emitted) => void }) => void;
  configureServer: (server: { middlewares: { use: (middleware: Middleware) => void } }) => void;
}

const hooksOf = (plugin: Plugin): Hooks => plugin as unknown as Hooks;

function pluginFor(t: Test, overrides: Record<string, string> = {}): Hooks {
  const options: SiteOptions = makeSite(t, overrides);
  return hooksOf(sitePlugin(options));
}

function emitted(plugin: Hooks): Emitted[] {
  const files: Emitted[] = [];
  plugin.generateBundle.call({ emitFile: (file) => files.push(file) });
  return files;
}

function request(plugin: Hooks, url: string | undefined): { passedOn: boolean; headers: Record<string, string>; body?: string } {
  const handlers: Middleware[] = [];
  plugin.configureServer({ middlewares: { use: (middleware) => handlers.push(middleware) } });
  const result: { passedOn: boolean; headers: Record<string, string>; body?: string } = { passedOn: false, headers: {} };
  handlers[0](
    { url },
    { setHeader: (name, value) => (result.headers[name] = value), end: (body) => (result.body = body) },
    () => (result.passedOn = true),
  );
  return result;
}

describe('sitePlugin', () => {
  it('returns a named Vite plugin with the hooks the build and dev server use', (t) => {
    const plugin = pluginFor(t);
    assert.equal(plugin.name, 'prompt-protection-site');
    assert.equal(plugin.transformIndexHtml.order, 'pre');
    for (const hook of [plugin.transformIndexHtml.handler, plugin.generateBundle, plugin.configureServer]) {
      assert.equal(typeof hook, 'function');
    }
  });

  describe('generateBundle', () => {
    it('emits the guide pages, the markdown copies, the stylesheet, the sitemap and both llms files as assets', (t) => {
      const files = emitted(pluginFor(t));
      assert.ok(files.every((file) => file.type === 'asset'));
      assert.deepEqual(files.map((file) => file.fileName).sort(), [
        'docs/docs.css',
        'docs/first.html',
        'docs/first.md',
        'docs/index.html',
        'docs/second.html',
        'docs/second.md',
        'llms-full.txt',
        'llms.txt',
        'sitemap.xml',
      ]);
    });

    it('lists the home page, the guides index and every guide in the sitemap with its priority', (t) => {
      const sitemap = emitted(pluginFor(t)).find((file) => file.fileName === 'sitemap.xml')?.source ?? '';
      assert.ok(sitemap.startsWith('<?xml version="1.0" encoding="UTF-8"?>'));
      for (const path of ['', 'docs/', 'docs/first.html', 'docs/second.html']) assert.ok(sitemap.includes(`<loc>${SITE_URL}/${path}</loc>`), path);
      assert.ok(sitemap.includes('<priority>0.8</priority>') && sitemap.includes('<priority>0.6</priority>'));
    });

    it('concatenates the design tokens and the guide styles into docs.css', (t) => {
      const css = emitted(pluginFor(t)).find((file) => file.fileName === 'docs/docs.css')?.source ?? '';
      assert.ok(css.indexOf(':root{}') < css.indexOf('.guide{}'));
    });
  });

  describe('transformIndexHtml', () => {
    const TEMPLATE =
      '<p>{{version}}|{{inputRules}}|{{outputRules}}|{{pythonFloor}}</p>{{quickstart}}{{quickstartNote}}{{limitations}}{{guideLinks}}{{jsonLd}}';
    const fill = (t: Test, overrides: Record<string, string> = {}, html = TEMPLATE): string =>
      pluginFor(t, overrides).transformIndexHtml.handler(html);

    it('fills the version, rule counts and Python floor from the repo facts', (t) => {
      assert.ok(fill(t).startsWith('<p>1.2.3|5|1|3.10</p>'));
    });

    it('renders the README quickstart code escaped, with the text after it as a note', (t) => {
      const html = fill(t);
      assert.ok(html.includes('id="snippet-quickstart"'));
      assert.ok(html.includes('&lt;b&gt;') && !html.includes('<b>'));
      assert.ok(html.includes('the FAQ</a>'));
    });

    it('renders the README limitations and links to each guide', (t) => {
      const html = fill(t);
      assert.ok(html.includes('It is pattern based.'));
      assert.ok(html.includes('<a href="./docs/first.html">First guide</a><span>First summary.</span>'));
    });

    it('embeds the software-application JSON-LD stamped with the current version', (t) => {
      const match = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(fill(t));
      assert.deepEqual(JSON.parse(match?.[1] ?? 'null'), { '@type': 'SoftwareApplication', name: 'pp', softwareVersion: '1.2.3' });
    });

    it('throws for a placeholder it has no value for', (t) => {
      assert.throws(() => fill(t, {}, '{{nope}}'), /index\.html has unknown placeholder \{\{nope\}\}/);
    });

    const readme = (body: string): string => `# pp\n\n${body}\n`;
    const failures: [string, string, RegExp][] = [
      ['no Quickstart section', readme('## Limitations\n\nx'), /README\.md has no "## Quickstart" section/],
      ['a Quickstart without a code block', readme('## Quickstart\n\nnone\n\n## Limitations\n\nx'), /Quickstart has no code block/],
      ['no Limitations section', readme('## Quickstart\n\n```ts\nx\n```\n'), /README\.md has no "## Limitations" section/],
    ];
    for (const [name, text, message] of failures) {
      it(`throws for a README with ${name}`, (t) => {
        assert.throws(() => fill(t, { 'README.md': text }), message);
      });
    }
  });

  describe('configureServer', () => {
    const served: [string, string, string, string][] = [
      ['llms.txt', `${BASE}llms.txt`, 'text/plain; charset=utf-8', '# prompt-protection'],
      ['the guides directory as its index page', `${BASE}docs/`, 'text/html; charset=utf-8', '<h1>Guides</h1>'],
      ['a guide as markdown', `${BASE}docs/first.md`, 'text/markdown; charset=utf-8', '# First guide'],
      ['a stylesheet, ignoring the query string', `${BASE}docs/docs.css?v=1`, 'text/css; charset=utf-8', ':root{}'],
      ['the sitemap', `${BASE}sitemap.xml`, 'application/xml; charset=utf-8', '<urlset'],
    ];
    for (const [name, url, type, text] of served) {
      it(`serves ${name} with its content type`, (t) => {
        const result = request(pluginFor(t), url);
        assert.equal(result.passedOn, false);
        assert.equal(result.headers['Content-Type'], type);
        assert.ok(result.body?.includes(text), text);
      });
    }

    const passedOn: [string, string | undefined][] = [
      ['a path outside the base', '/other/llms.txt'],
      ['the base root, which Vite serves itself', BASE],
      ['an unknown file under the base', `${BASE}missing.txt`],
      ['a request without a URL', undefined],
    ];
    for (const [name, url] of passedOn) {
      it(`passes ${name} to the next middleware`, (t) => {
        const result = request(pluginFor(t), url);
        assert.equal(result.passedOn, true);
        assert.equal(result.body, undefined);
      });
    }
  });
});
