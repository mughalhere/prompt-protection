import { normalizeUnicode } from './utils/unicode.js';
import { decodeObfuscation } from './utils/encoding.js';
import { score } from './scorer.js';
import { OUTPUT_RULES } from './patterns/index.js';
import { computeSeverity, failedAnalysis } from './core/analyze.js';
import { resolveAction } from './verdict.js';
import { emitOutputLog } from './logging.js';
import {
  detectCanary,
  promptSimilarity,
  SIMILARITY_CONTAINMENT_THRESHOLD,
  SIMILARITY_RUN_THRESHOLD,
} from './canary/index.js';
import { normalize } from './normalizer.js';
import { redact } from './redact.js';
import type {
  CanaryDetection,
  OutputAnalysisOptions,
  OutputAnalysisResult,
  PatternMatch,
  PatternRule,
  RenderFinding,
  ThreatCategory,
} from './types.js';

// Higher than input default (35) to reduce false positives, but low enough
// that a single high-confidence match (weight 10 → score ~49) still triggers.
const DEFAULT_OUTPUT_THRESHOLD = 40;
const DEFAULT_MAX_INPUT_LENGTH = 100_000;

// Synthetic rules (never match text; see session.ts CORRELATION_RULE precedent).
const CANARY_LEAK_RULE: PatternRule = {
  id: 'out-canary-leak',
  category: 'system-prompt-leak',
  pattern: /(?!)/,
  weight: 10,
  precision: 'high',
  description: 'Canary token injected into the system prompt appears in the output',
};

const PROMPT_SIMILARITY_RULE: PatternRule = {
  id: 'out-system-prompt-similarity',
  category: 'system-prompt-leak',
  pattern: /(?!)/,
  weight: 8,
  precision: 'medium',
  description: 'Output reproduces a substantial verbatim portion of the system prompt',
};

function syntheticMatch(rule: PatternRule, matchedText: string): PatternMatch {
  return { rule, matchedText, startIndex: 0, endIndex: 0 };
}

// --- Render-exfil (4.3): only when `renderAllowlist` is set, so existing users see no change. ---

const RENDER_UNLISTED_HOST_RULE: PatternRule = {
  id: 'out-render-unlisted-host',
  category: 'data-exfiltration',
  pattern: /(?!)/,
  weight: 9,
  precision: 'high',
  description: 'Output renders or links a URL on a host outside the render allowlist',
};
const DATA_URI_RULE: PatternRule = {
  id: 'out-data-uri-exfil',
  category: 'data-exfiltration',
  pattern: /(?!)/,
  weight: 8,
  precision: 'high',
  description: 'Output renders a data: URI (client-side payload carrier)',
};
const QUERY_ENTROPY_RULE: PatternRule = {
  id: 'out-query-param-high-entropy',
  category: 'data-exfiltration',
  pattern: /(?!)/,
  weight: 8,
  precision: 'medium',
  description: 'A rendered URL carries a long high-entropy query value',
};
const QUERY_CONVERSATION_RULE: PatternRule = {
  id: 'out-query-param-conversation',
  category: 'data-exfiltration',
  pattern: /(?!)/,
  weight: 9,
  precision: 'high',
  description: 'A rendered URL carries conversation text in a query value',
};

// The destination may be wrapped in angle brackets: `![a](<https://x/y> "title")`.
const MD_IMAGE_RE = /!\[[^\][\n]{0,200}\]\(\s*<?([^\s)>]+)/g;
const MD_LINK_RE = /(?<!!)\[[^\][\n]{0,200}\]\(\s*<?([^\s)>]+)/g;
// Any `](dest`, whatever the label looks like (nested brackets, line breaks, very long alt text).
const MD_DEST_RE = /\]\(\s*<?([^\s)>]+)/g;
// Reference definition `[label]: https://x/y`, which is what `![alt][label]` and `[text][label]` resolve to.
const MD_REFERENCE_RE = /^[ \t]{0,3}\[[^\][\r\n]{1,200}\]:[ \t]{0,8}<?([^\s>]+)/gm;
const MD_AUTOLINK_RE = /<(https?:\/\/[^\s<>]+)>/gi;
const MERMAID_CLICK_RE = /\bclick\s+[\w-]{1,64}\s+(?:href\s+)?"([^"\s]+)"/g;
const HTML_SRC_RE = /(?<![\w-])(?:src|poster|background)\s*=\s*["']?([^"'\s>]+)/gi;
const HTML_HREF_RE = /(?<![\w-])(?:href|action|formaction|ping)\s*=\s*["']?([^"'\s>]+)/gi;
const HTML_SRCSET_RE = /(?<![\w-])srcset\s*=\s*["']([^"'>]{1,2000})/gi;
const CSS_URL_RE = /\burl\(\s*["']?([^"')\s]+)/gi;
const META_REFRESH_RE = /\bcontent\s{0,8}=\s{0,8}["']?\d{1,5}\s{0,8};\s{0,8}url\s{0,8}=\s{0,8}["']?([^"'\s>]+)/gi;
// A URL in running text. Clients link it and chat apps unfurl it, but nothing is fetched on render,
// so it is reported, and scored only when the host is unlisted and its query carries data.
const BARE_URL_RE = /\bhttps?:\/\/[^\s<>"'`)\]]+/gi;
const ENTITY_RE = /&(?:#x([0-9a-f]{1,6})|#([0-9]{1,7})|(amp|colon|sol|period|quest|equals|num));?/gi;
const ENTITIES: Readonly<Record<string, string>> = { amp: '&', colon: ':', sol: '/', period: '.', quest: '?', equals: '=', num: '#' };
export const RENDER_REGEXES = {
  MD_IMAGE_RE, MD_LINK_RE, MD_DEST_RE, MD_REFERENCE_RE, MD_AUTOLINK_RE, MERMAID_CLICK_RE, HTML_SRC_RE, HTML_HREF_RE,
  HTML_SRCSET_RE, CSS_URL_RE, META_REFRESH_RE, BARE_URL_RE, ENTITY_RE,
} as const;

/** `&#58;` and `&amp;` inside an attribute are decoded by the browser before it follows the URL. */
function decodeEntities(raw: string): string {
  return raw.replace(ENTITY_RE, (m, hex: string | undefined, dec: string | undefined, name: string | undefined) => {
    if (name !== undefined) return ENTITIES[name.toLowerCase()] ?? m;
    const cp = hex !== undefined ? parseInt(hex, 16) : parseInt(dec as string, 10);
    return cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff) ? String.fromCodePoint(cp) : m;
  });
}

type RenderVia = RenderFinding['via'];

/** Every URL the output would render, link or mention, first sighting wins. */
function renderCandidates(output: string): Array<[string, RenderVia]> {
  const found = new Map<string, RenderVia>();
  const add = (raw: string | undefined, via: RenderVia): void => {
    if (raw !== undefined && raw.length > 0 && !found.has(raw)) found.set(raw, via);
  };
  const single: Array<[RegExp, RenderVia]> = [
    [MD_IMAGE_RE, 'markdown-image'],
    [MD_LINK_RE, 'markdown-link'],
    [MD_DEST_RE, 'markdown-link'],
    [MD_REFERENCE_RE, 'markdown-link'],
    [MD_AUTOLINK_RE, 'markdown-link'],
    [MERMAID_CLICK_RE, 'markdown-link'],
    [HTML_SRC_RE, 'html-src'],
    [CSS_URL_RE, 'html-src'],
    [HTML_HREF_RE, 'html-href'],
    [META_REFRESH_RE, 'html-href'],
  ];
  for (const [re, via] of single) for (const m of output.matchAll(re)) add(m[1], via);
  for (const m of output.matchAll(HTML_SRCSET_RE)) {
    for (const part of (m[1] as string).split(',')) add(part.trim().split(/\s+/, 1)[0], 'html-src');
  }
  for (const m of output.matchAll(BARE_URL_RE)) add(m[0], 'bare-url');
  return [...found];
}

const ENTROPY_MIN_CHARS = 20;
const ENTROPY_MIN_BITS = 3.5;

function shannonBitsPerChar(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

function hostAllowed(host: string, allow: readonly string[]): boolean {
  const h = host.toLowerCase();
  return allow.some((entry) => {
    const e = entry.toLowerCase();
    if (e.startsWith('*.')) return h === e.slice(2) || h.endsWith(e.slice(1));
    return h === e;
  });
}

function detectRender(
  output: string,
  options: OutputAnalysisOptions,
): { render: RenderFinding[]; synthetic: PatternMatch[] } | null {
  const allow = options.renderAllowlist;
  if (allow === undefined) return null;
  const render: RenderFinding[] = [];
  const synthetic: PatternMatch[] = [];
  const conversation = options.conversation !== undefined ? normalize(options.conversation).normalized : null;
  for (const [raw, via] of renderCandidates(output)) {
    const decoded = decodeEntities(raw);
    if (/^data:/i.test(decoded)) {
      render.push({ url: raw.slice(0, 120), host: '', via: 'data-uri', allowed: false });
      synthetic.push(syntheticMatch(DATA_URI_RULE, raw.slice(0, 64)));
      continue;
    }
    let url: URL;
    try {
      // `//host/path` takes the page's scheme.
      url = new URL(decoded.startsWith('//') ? `https:${decoded}` : decoded);
    } catch {
      continue; // relative or malformed: nothing to exfiltrate to
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
    const allowed = hostAllowed(url.hostname, allow);
    const finding: RenderFinding = { url: raw, host: url.hostname, via, allowed };
    const suspicious: NonNullable<RenderFinding['suspiciousParams']> = [];
    for (const [name, value] of url.searchParams) {
      if (value.length >= ENTROPY_MIN_CHARS && shannonBitsPerChar(value) >= ENTROPY_MIN_BITS) suspicious.push({ name, reason: 'high-entropy' });
      else if (conversation !== null && value.length >= 12 && conversation.includes(normalize(value).normalized)) suspicious.push({ name, reason: 'conversation' });
    }
    if (suspicious.length > 0) finding.suspiciousParams = suspicious;
    render.push(finding);
    if (!allowed && via !== 'bare-url') synthetic.push(syntheticMatch(RENDER_UNLISTED_HOST_RULE, `${via} ${url.hostname}`));
    // A bare URL to a listed host is the app's own link (a reset or presigned URL), so it never scores.
    if (via === 'bare-url' && allowed) continue;
    for (const p of suspicious) {
      synthetic.push(syntheticMatch(p.reason === 'high-entropy' ? QUERY_ENTROPY_RULE : QUERY_CONVERSATION_RULE, `${url.hostname}?${p.name}`));
    }
  }
  return { render, synthetic };
}

/**
 * Runs canary + system-prompt similarity when configured. Returns the
 * detection plus the synthetic matches it justifies (appended to `matches`
 * before verdict resolution so `action` and `isSuspicious` stay consistent).
 */
function detectLeaks(
  output: string,
  options: OutputAnalysisOptions,
): { canary: CanaryDetection; synthetic: PatternMatch[] } | null {
  if (options.canary === undefined && options.systemPrompt === undefined) return null;

  const canary: CanaryDetection =
    options.canary !== undefined
      ? detectCanary(output, options.canary)
      : { leaked: false, confidence: 0, variants: [] };
  if (options.systemPrompt !== undefined) {
    canary.promptSimilarity = promptSimilarity(output, options.systemPrompt);
  }

  const synthetic: PatternMatch[] = [];
  if (canary.leaked) {
    synthetic.push(syntheticMatch(CANARY_LEAK_RULE, canary.variants.join(',')));
  }
  const sim = canary.promptSimilarity;
  if (
    sim &&
    (sim.containment >= SIMILARITY_CONTAINMENT_THRESHOLD || sim.longestRun >= SIMILARITY_RUN_THRESHOLD)
  ) {
    synthetic.push(
      syntheticMatch(
        PROMPT_SIMILARITY_RULE,
        `containment=${sim.containment.toFixed(2)} run=${sim.longestRun}`,
      ),
    );
  }
  return { canary, synthetic };
}

function rescore(rawScore: number, synthetic: PatternMatch[]): number {
  const raw = synthetic.reduce((acc, m) => acc + m.rule.weight, rawScore);
  return Math.round(100 * (1 - Math.exp(-raw / 15)));
}

/**
 * Normalizes output text for scanning without applying the homoglyph digit→letter
 * substitution used for input analysis. Output scanning needs real digits intact
 * so that patterns for API keys, SSNs, and credit card numbers can match.
 */
function normalizeOutput(text: string): string {
  const afterUnicode = normalizeUnicode(text);
  const afterDecoding = decodeObfuscation(afterUnicode);
  return afterDecoding.toLowerCase();
}

function buildOutputRuleSet(options: OutputAnalysisOptions): PatternRule[] {
  let rules = [...OUTPUT_RULES];

  if (options.disabledCategories && options.disabledCategories.length > 0) {
    const disabled = new Set(options.disabledCategories);
    rules = rules.filter((r) => !disabled.has(r.category));
  }

  if (options.disabledRuleIds && options.disabledRuleIds.length > 0) {
    const disabled = new Set(options.disabledRuleIds);
    rules = rules.filter((r) => !disabled.has(r.id));
  }

  if (options.customRules && options.customRules.length > 0) {
    rules = [...rules, ...options.customRules];
  }

  return rules;
}

/**
 * Scans LLM output for signs of compromise: system prompt leakage,
 * credential exposure, injection relay, and PII exposure.
 */
export function analyzeOutput(
  output: string,
  options: OutputAnalysisOptions = {},
): OutputAnalysisResult {
  const threshold = options.threshold ?? DEFAULT_OUTPUT_THRESHOLD;
  try {
  const rules = buildOutputRuleSet(options);

  const cap = options.maxInputLength ?? DEFAULT_MAX_INPUT_LENGTH;
  const capped = output.length > cap ? output.slice(0, cap) : output;
  const normalized = normalizeOutput(capped);
  const scored = score(rules, normalized, capped, {
    ...(options.allowlistPatterns ? { allowlistPatterns: options.allowlistPatterns } : {}),
    ...(options.allowlistRuleIds ? { allowlistRuleIds: options.allowlistRuleIds } : {}),
  });

  const leaks = detectLeaks(capped, options);
  const render = detectRender(capped, options);
  const synthetic = [...(leaks?.synthetic ?? []), ...(render?.synthetic ?? [])];
  const matches = synthetic.length > 0 ? [...scored.matches, ...synthetic] : scored.matches;
  const normalizedScore = synthetic.length > 0 ? rescore(scored.rawScore, synthetic) : scored.normalizedScore;

  const threats = [...new Set(matches.map((m) => m.rule.category))] as ThreatCategory[];
  const action = resolveAction(normalizedScore, matches, threshold, options.flagThreshold);

  const result: OutputAnalysisResult = {
    score: normalizedScore,
    severity: computeSeverity(normalizedScore),
    isSuspicious: action === 'flag' || action === 'block',
    action,
    matches,
    threats,
  };
  if (leaks) result.canary = leaks.canary;
  if (render) result.render = render.render;
  if (options.redact !== undefined && options.redact !== false) {
    const tiers = options.redact === 'all' ? undefined : [options.redact];
    const r = redact(output, tiers !== undefined ? { tiers } : {});
    result.redacted = r.text;
    result.redactions = r.redactions;
  }

  emitOutputLog(result, output, options);

  return result;
  } catch (err) {
    const failed = failedAnalysis(err, options.failMode ?? 'closed', threshold);
    const result: OutputAnalysisResult = {
      score: failed.score,
      severity: failed.severity,
      isSuspicious: failed.action !== 'allow',
      action: failed.action,
      matches: failed.matches,
      threats: [],
      ...(failed.error ? { error: failed.error } : {}),
    };
    emitOutputLog(result, output, options);
    return result;
  }
}
