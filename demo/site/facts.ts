import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const SITE_URL = 'https://mughalhere.github.io/prompt-protection';
export const BASE = '/prompt-protection/';
export const REPO_URL = 'https://github.com/mughalhere/prompt-protection';
export const RAW_URL = 'https://raw.githubusercontent.com/mughalhere/prompt-protection/main';
export const NPM_URL = 'https://www.npmjs.com/package/prompt-protection';

export interface SiteFacts {
  version: string;
  inputRules: number;
  outputRules: number;
  mcpTools: string[];
  rootExports: string[];
  pythonFloor: string;
}

function readPythonFloor(repoRoot: string): string {
  const requires = /^requires-python\s*=\s*"(?:>=)?([\d.]+)"/m.exec(read(join(repoRoot, 'python', 'pyproject.toml')));
  if (!requires) throw new Error('site: python/pyproject.toml has no requires-python floor');
  return requires[1];
}

const read = (path: string): string => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');
const countRuleIds = (path: string): number => (read(path).match(/^\s+id: '/gm) ?? []).length;

function countRules(patternsDir: string, arrayName: string): number {
  const index = read(join(patternsDir, 'index.ts'));
  const array = new RegExp(`export const ${arrayName}[^=]*=\\s*\\[([^\\]]*)\\]`).exec(index);
  if (!array) throw new Error(`site: ${arrayName} not found in src/patterns/index.ts`);
  const ruleSets = [...array[1].matchAll(/\.\.\.(\w+)/g)].map((match) => match[1]);
  return ruleSets.reduce((total, name) => {
    const source = new RegExp(`import \\{ ${name} \\} from '\\./([\\w-]+)\\.js'`).exec(index);
    if (!source) throw new Error(`site: no import for ${name} in src/patterns/index.ts`);
    return total + countRuleIds(join(patternsDir, `${source[1]}.ts`));
  }, 0);
}

function listMcpTools(mcpDir: string): string[] {
  const server = read(join(mcpDir, 'server.ts'));
  const toolConstants = read(join(mcpDir, 'tools-output.ts'));
  return [...server.matchAll(/registerTool\(\s*(?:'([a-z_]+)'|([A-Z_]+)\.name)/g)].map((match) => {
    if (match[1]) return match[1];
    const constant = new RegExp(`export const ${match[2]} = \\{\\s*name: '([a-z_]+)'`).exec(toolConstants);
    if (!constant) throw new Error(`site: tool constant ${match[2]} not found in src/mcp/tools-output.ts`);
    return constant[1];
  });
}

function listRootExports(srcDir: string): string[] {
  const index = read(join(srcDir, 'index.ts'));
  return [...index.matchAll(/^export \{([^}]*)\} from/gm)].flatMap((match) =>
    match[1].split(',').map((name) => name.trim()).filter(Boolean),
  );
}

export function readFacts(repoRoot: string): SiteFacts {
  const srcDir = join(repoRoot, 'src');
  return {
    version: JSON.parse(read(join(repoRoot, 'package.json'))).version,
    inputRules: countRules(join(srcDir, 'patterns'), 'ALL_RULES'),
    outputRules: countRules(join(srcDir, 'patterns'), 'OUTPUT_RULES'),
    mcpTools: listMcpTools(join(srcDir, 'mcp')),
    rootExports: listRootExports(srcDir),
    pythonFloor: readPythonFloor(repoRoot),
  };
}
