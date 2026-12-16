#!/usr/bin/env node
// Docs checks, no dependencies. Run `npm run docs:check` from the repo root.
// Checks: links and anchors in *.md, `Package version:` claims, llms.txt names, docs index coverage.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_DIRS = new Set(['node_modules', 'dist', 'coverage', '.git', '.yarn', '.docs-scratch', 'demo', '.venv', '__pycache__']);
const RAW_BASE = 'https://raw.githubusercontent.com/mughalhere/prompt-protection/main/';

const errors = [];
const fail = (where, msg) => errors.push(`${where}: ${msg}`);
const read = (p) => readFileSync(p, 'utf8');
const rel = (p) => relative(ROOT, p).split(sep).join('/');

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (name.endsWith('.md')) out.push(full);
  }
  return out;
}

/** One entry per source line. Lines inside fenced code come back empty, so links in code are ignored. */
function proseOf(text) {
  const out = [];
  let fence = null;
  for (const line of text.split('\n')) {
    const m = /^\s{0,3}(```+|~~~+)/.exec(line);
    if (m) {
      if (fence === null) fence = m[1][0];
      else if (m[1][0] === fence) fence = null;
      out.push('');
      continue;
    }
    out.push(fence === null ? line : '');
  }
  return out;
}

const plainHeading = (s) =>
  s
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replace(/[`*~]/g, '')
    .trim();

/** GitHub heading slug: lowercase, drop punctuation, spaces to hyphens. */
const slug = (s) =>
  plainHeading(s)
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\p{M}_\- ]/gu, '')
    .replace(/ /g, '-');

const anchorCache = new Map();
function anchorsOf(file) {
  if (anchorCache.has(file)) return anchorCache.get(file);
  const set = new Set();
  const seen = new Map();
  for (const line of proseOf(read(file))) {
    const h = /^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
    if (h) {
      const base = slug(h[1]);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      set.add(n === 0 ? base : `${base}-${n}`);
    }
    for (const a of line.matchAll(/<a\s+[^>]*(?:name|id)="([^"]+)"/g)) set.add(a[1]);
  }
  anchorCache.set(file, set);
  return set;
}

function linksOf(file) {
  const found = [];
  proseOf(read(file)).forEach((line, i) => {
    const bare = line.replace(/`[^`]*`/g, '');
    for (const m of bare.matchAll(/!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) found.push([i + 1, m[1]]);
    const ref = /^\s{0,3}\[[^\]]+\]:\s+<?(\S+?)>?(?:\s|$)/.exec(bare);
    if (ref) found.push([i + 1, ref[1]]);
  });
  return found;
}

let linkCount = 0;
let anchorCount = 0;

function checkLinks(file) {
  for (const [line, href] of linksOf(file)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) continue;
    linkCount++;
    const [pathPart, rawAnchor] = href.split('#');
    let target = file;
    if (pathPart !== '') {
      const decoded = decodeURIComponent(pathPart);
      target = pathPart.startsWith('/') ? join(ROOT, decoded) : resolve(dirname(file), decoded);
      if (!existsSync(target)) {
        fail(`${rel(file)}:${line}`, `link target not found: ${href}`);
        continue;
      }
    }
    if (rawAnchor === undefined || rawAnchor === '' || !target.endsWith('.md')) continue;
    anchorCount++;
    if (!anchorsOf(target).has(decodeURIComponent(rawAnchor).toLowerCase())) {
      fail(`${rel(file)}:${line}`, `anchor not found in ${rel(target)}: #${rawAnchor}`);
    }
  }
}

const pkg = JSON.parse(read(join(ROOT, 'package.json')));

function checkVersionClaims(files) {
  let claims = 0;
  for (const file of files) {
    if (file.endsWith('CHANGELOG.md')) continue;
    read(file)
      .split('\n')
      .forEach((line, i) => {
        for (const m of line.matchAll(/Package version:\s*v?(\d+\.\d+\.\d+(?:-[\w.]*\w)?)/g)) {
          claims++;
          if (m[1] !== pkg.version) fail(`${rel(file)}:${i + 1}`, `version claim ${m[1]} does not match package.json ${pkg.version}`);
        }
      });
  }
  return claims;
}

/** Names exported by a TypeScript entry file. Regex based, so it reads the entry's own `export` lines only. */
function exportsOf(file) {
  const src = read(file);
  const names = new Set();
  for (const m of src.matchAll(/export\s+(?:type\s+)?\{([^}]*)\}/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().replace(/^type\s+/, '').split(/\s+as\s+/).pop();
      if (name) names.add(name);
    }
  }
  for (const m of src.matchAll(/export\s+(?:declare\s+)?(?:async\s+)?(?:function|const|class|interface|type|enum)\s+(\w+)/g)) names.add(m[1]);
  return names;
}

function guardMembers() {
  const src = read(join(ROOT, 'src/guard/types.ts'));
  const start = src.indexOf('export interface Guard {');
  const names = new Set();
  if (start === -1) return names;
  const body = src.slice(start).split(/\n\}\n/)[0];
  for (const m of body.matchAll(/^ {2}(?:readonly\s+)?(\w+)\s*[(:<]/gm)) names.add(m[1]);
  return names;
}

function mcpToolNames() {
  const server = read(join(ROOT, 'src/mcp/server.ts'));
  const consts = read(join(ROOT, 'src/mcp/tools-output.ts'));
  const names = new Set();
  for (const m of server.matchAll(/registerTool\(\s*(?:'([^']+)'|([A-Z_]+)\.name)/g)) {
    if (m[1]) {
      names.add(m[1]);
      continue;
    }
    const c = new RegExp(`${m[2]}\\s*=\\s*\\{\\s*name:\\s*'([^']+)'`).exec(consts);
    if (c) names.add(c[1]);
    else fail('src/mcp', `cannot resolve tool name for ${m[2]}`);
  }
  return names;
}

function checkLlms() {
  const where = 'llms.txt';
  const lines = read(join(ROOT, 'llms.txt')).split('\n');
  if (!/^# \S/.test(lines[0])) fail(where, 'first line must be an H1');
  if (!lines.some((l) => l.startsWith('> '))) fail(where, 'missing blockquote summary');
  const tools = mcpToolNames();
  const sources = {
    'Root API': exportsOf(join(ROOT, 'src/index.ts')),
    'Guard API': new Set([...exportsOf(join(ROOT, 'src/guard/index.ts')), ...guardMembers()]),
    'MCP tools': tools,
  };
  const sectionItems = new Map();
  let section = null;
  lines.forEach((line, i) => {
    const h = /^## (.+)$/.exec(line);
    if (h) {
      section = h[1].trim();
      sectionItems.set(section, []);
      return;
    }
    if (!line.startsWith('- ')) return;
    const m = /^- \[([^\]]+)\]\((\S+)\)(?:: .+)?$/.exec(line);
    if (!m) return fail(`${where}:${i + 1}`, 'item must look like "- [name](url): note"');
    const [, name, url] = m;
    if (section) sectionItems.get(section).push(name);
    if (url.startsWith(RAW_BASE)) {
      const path = url.slice(RAW_BASE.length);
      if (!existsSync(join(ROOT, path))) fail(`${where}:${i + 1}`, `raw URL points at a missing file: ${path}`);
    } else if (!url.startsWith('https://')) fail(`${where}:${i + 1}`, `URL must be absolute https: ${url}`);
  });
  let checked = 0;
  for (const [title, names] of sectionItems) {
    const known = sources[title];
    if (!known) {
      if (/API$/.test(title)) fail(where, `unknown API section "${title}": add its source to check-docs.mjs`);
      continue;
    }
    for (const n of names) {
      checked++;
      if (!known.has(n.replace(/^guard\./, ''))) fail(where, `"${n}" listed under "${title}" is not exported by the source`);
    }
  }
  const listed = new Set(sectionItems.get('MCP tools') ?? []);
  for (const t of tools) if (!listed.has(t)) fail(where, `MCP tool ${t} is registered in src/mcp but missing from llms.txt`);
  return checked;
}

function checkDocsIndex() {
  const index = join(ROOT, 'docs/README.md');
  const text = read(index);
  const pages = [];
  (function collect(dir) {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) collect(full);
      else if (name.endsWith('.md') && full !== index) pages.push(full);
    }
  })(join(ROOT, 'docs'));
  for (const page of pages) {
    const r = relative(dirname(index), page).split(sep).join('/');
    if (!text.includes(`](${r}`)) fail('docs/README.md', `index does not link ${r}`);
  }
  return pages.length;
}

const mdFiles = walk(ROOT);
mdFiles.forEach(checkLinks);
const claims = checkVersionClaims([...mdFiles, join(ROOT, 'llms.txt')]);
const apiNames = checkLlms();
const pages = checkDocsIndex();

if (errors.length > 0) {
  for (const e of errors) console.error(`error ${e}`);
  console.error(`docs:check FAILED with ${errors.length} error(s)`);
  process.exit(1);
}
console.log(
  `docs:check OK: ${mdFiles.length} Markdown files, ${linkCount} relative links, ${anchorCount} anchors, ` +
    `${claims} version claim(s) against ${pkg.version}, ${apiNames} llms.txt names, ${pages} docs pages indexed`,
);
