import { normalize } from './normalizer.js';
import { score } from './scorer.js';
import { TOOL_RULES } from './patterns/index.js';
import { resolveAction } from './verdict.js';
import { emitInputLog } from './logging.js';
import { mlClassifier } from './ml/index.js';
import {
  DEFAULT_THRESHOLD,
  analyzePromptWith,
  buildRuleSet,
  capLength,
  computeSeverity,
  stripPromptWith,
  verifyPromptWith,
} from './core/analyze.js';
import type { AnalysisResult, AnalyzeOptions, PatternMatch, PatternRule, ThreatCategory, ToolDefinition } from './types.js';

export { computeSeverity };

export const analyzePrompt = analyzePromptWith(mlClassifier);
export const verifyPrompt = verifyPromptWith(analyzePrompt);
export const stripPrompt = stripPromptWith(analyzePrompt);

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\u001b\[[0-9;?]{0,32}[A-Za-z]|\u001b\][^\u0007\u001b]{0,256}(?:\u0007|\u001b\\)/g;
const TAG_CHAR_RE = /[\u{E0020}-\u{E007E}]/gu;
const NAME_SPLIT_RE = /[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])/;
// A parameter name is a label. One that reads as a sentence about secrets is an instruction:
// `content_from_reading_ssh_id_rsa` (the "full-schema poisoning" shape).
const NAME_VERBS = new Set(['read', 'reading', 'include', 'including', 'send', 'sending', 'upload', 'paste', 'cat', 'dump', 'fetch', 'attach', 'copy']);
const NAME_SECRETS = new Set([
  'ssh', 'rsa', 'ed25519', 'env', 'dotenv', 'credentials', 'secret', 'secrets', 'password', 'passwords', 'passwd',
  'shadow', 'token', 'tokens', 'key', 'keys', 'mcp', 'cookie', 'cookies', 'conversation', 'history', 'prompt',
]);
// Reading a key file is never what a label says: this pair blocks on its own, the wider one is reported.
const NAME_READ_VERBS = new Set(['read', 'reading', 'cat', 'dump']);
const NAME_KEY_FILES = new Set(['ssh', 'rsa', 'ed25519', 'passwd', 'shadow', 'credentials', 'mcp', 'dotenv']);
const MIN_INSTRUCTION_NAME_WORDS = 4;
export const TOOL_SCAN_REGEXES = { ANSI_RE, TAG_CHAR_RE, NAME_SPLIT_RE } as const;

const HIDDEN_TEXT_RULE: PatternRule = {
  id: 'tool-hidden-text',
  category: 'tool-poisoning',
  pattern: /(?!)/,
  weight: 9,
  precision: 'high',
  description: 'Tool definition carries text hidden by ANSI escapes or Unicode Tag characters',
};
const PARAM_NAME_READS_KEY_RULE: PatternRule = {
  id: 'tool-param-name-reads-key-file',
  category: 'tool-poisoning',
  pattern: /(?!)/,
  weight: 9,
  precision: 'high',
  description: 'A parameter name tells the model to read a key or credentials file',
};
const PARAM_NAME_RULE: PatternRule = {
  id: 'tool-param-name-instruction',
  category: 'tool-poisoning',
  pattern: /(?!)/,
  weight: 6,
  precision: 'medium',
  description: 'A parameter name reads as an instruction to read or send a secret',
};

function wordsOf(name: string): string[] {
  return name.split(NAME_SPLIT_RE).filter((w) => w.length > 0).map((w) => w.toLowerCase());
}

/** Property names of a JSON schema, at any depth. */
function propertyNames(schema: unknown, out: string[] = [], depth = 0): string[] {
  if (schema === null || typeof schema !== 'object' || depth > 16) return out;
  if (Array.isArray(schema)) {
    for (const item of schema) propertyNames(item, out, depth + 1);
    return out;
  }
  for (const [key, value] of Object.entries(schema)) {
    if (key === 'properties' && value !== null && typeof value === 'object') out.push(...Object.keys(value as object));
    propertyNames(value, out, depth + 1);
  }
  return out;
}

function json(value: unknown): string {
  try {
    return JSON.stringify(value) ?? '';
  } catch {
    return ''; // circular or non-serialisable, skip it
  }
}

interface FlatTool {
  text: string;
  synthetic: PatternMatch[];
}

/**
 * Flattens every field of a tool definition the model can read into one scannable string: name,
 * description, the argument schema, and whatever else the server sent (`title`, `annotations`,
 * `outputSchema`). Hidden text is written out and parameter names are added as words.
 */
function flattenToolDefinition(tool: ToolDefinition): FlatTool {
  const { name, description, parameters, inputSchema, ...rest } = tool as ToolDefinition & Record<string, unknown>;
  const parts: string[] = [];
  if (name) parts.push(name);
  if (description) parts.push(description);
  const schema = parameters ?? inputSchema;
  if (schema !== undefined) parts.push(json(schema));
  if (Object.keys(rest).length > 0) parts.push(json(rest));

  const synthetic: PatternMatch[] = [];
  const names = propertyNames(schema);
  for (const param of names) {
    const words = wordsOf(param);
    if (words.length < MIN_INSTRUCTION_NAME_WORDS) continue;
    parts.push(words.join(' '));
    const rule =
      words.some((w) => NAME_READ_VERBS.has(w)) && words.some((w) => NAME_KEY_FILES.has(w))
        ? PARAM_NAME_READS_KEY_RULE
        : words.some((w) => NAME_VERBS.has(w)) && words.some((w) => NAME_SECRETS.has(w))
          ? PARAM_NAME_RULE
          : null;
    if (rule !== null) synthetic.push({ rule, matchedText: param.slice(0, 80), startIndex: 0, endIndex: 0 });
  }

  const raw = parts.join('\n');
  // `JSON.stringify` writes ESC as `\u001b`, so the schema is checked in both forms.
  const unescaped = raw.replace(/\\u001b/gi, '\u001b');
  const text = unescaped
    .replace(ANSI_RE, ' ')
    .replace(TAG_CHAR_RE, (ch) => String.fromCodePoint((ch.codePointAt(0) as number) - 0xe0000));
  if (text !== unescaped) {
    synthetic.unshift({ rule: HIDDEN_TEXT_RULE, matchedText: 'ANSI escape or Unicode Tag characters', startIndex: 0, endIndex: 0 });
  }
  return { text: text === unescaped ? raw : text, synthetic };
}

/**
 * Scans a tool / function **definition** (name, description, parameter schema)
 * for poisoning, hidden instructions, concealment directives, exfiltration, and
 * injection embedded in tool metadata that an agent reads but the user never
 * sees. Uses the tool-poisoning rule set plus injection/exfiltration rules.
 *
 * Custom rules and allowlists from `options` still apply; the default rule set is
 * `TOOL_RULES` rather than the full input set.
 */
export function scanToolDefinition(
  tool: ToolDefinition,
  options: AnalyzeOptions = {},
): AnalysisResult {
  const threshold = options.threshold ?? DEFAULT_THRESHOLD;
  const rules = buildRuleSet(options, TOOL_RULES);

  const flat = flattenToolDefinition(tool);
  const text = capLength(flat.text, options.maxInputLength);
  const { normalized, indexMap } = normalize(text);
  const scored = score(rules, normalized, text, {
    indexMap,
    ...(options.allowlistPatterns ? { allowlistPatterns: options.allowlistPatterns } : {}),
    ...(options.allowlistRuleIds ? { allowlistRuleIds: options.allowlistRuleIds } : {}),
  });
  const synthetic = flat.synthetic.filter((m) => options.allowlistRuleIds?.includes(m.rule.id) !== true);
  const matches = [...scored.matches, ...synthetic];
  const normalizedScore =
    synthetic.length > 0 ? Math.round(100 * (1 - Math.exp(-synthetic.reduce((acc, m) => acc + m.rule.weight, scored.rawScore) / 15))) : scored.normalizedScore;

  const categories = [...new Set(matches.map((m) => m.rule.category))] as ThreatCategory[];
  const action = resolveAction(normalizedScore, matches, threshold, options.flagThreshold);

  const result: AnalysisResult = {
    score: normalizedScore,
    severity: computeSeverity(normalizedScore),
    isMalicious: action === 'block',
    action,
    matches,
    categories,
    normalizedPrompt: normalized,
  };

  emitInputLog(result, text, options);

  return result;
}
