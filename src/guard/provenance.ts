import { normalize } from '../normalizer.js';
import { decodeObfuscation } from '../utils/encoding.js';
import { extractIdentifiers } from '../utils/identifiers.js';
import type { IdentifierKind } from '../utils/identifiers.js';
import { normalizeUnicode } from '../utils/unicode.js';
import { buildShingles, containment, WORD_SHINGLE } from '../utils/shingle.js';
import type { ShingleSet } from '../utils/shingle.js';
import type { Flow, TaintedSource } from './types.js';

export const MIN_EXACT_CHARS = 12;
/** Leaf must yield ≥3 word shingles before word containment is trusted. */
export const MIN_CONTENT_WORDS = WORD_SHINGLE + 2;
/** Leaf must be this long before the char-shingle fallback applies. */
export const MIN_CONTENT_CHARS = 32;
export const IDENTIFIER_STRENGTH = 0.9;
/** Shortest destination-key value (e.g. a chat user id) that can flow verbatim. */
export const MIN_DESTINATION_CHARS = 4;

/** Identifier kinds that name where data goes. */
export const DESTINATION_KINDS: ReadonlySet<IdentifierKind | 'handle'> = new Set([
  'url', 'host', 'email', 'ipv4', 'phone', 'handle',
]);

/** Argument keys whose value names a recipient, endpoint or account. */
export const DESTINATION_KEYS: ReadonlySet<string> = new Set([
  'to', 'cc', 'bcc', 'recipient', 'recipients', 'user', 'userid', 'channel', 'address',
  'email', 'url', 'endpoint', 'host', 'hostname', 'target', 'destination', 'dest', 'iban',
  'account', 'accountid', 'payee', 'payeeurl', 'phone', 'number', 'processor', 'webhook',
]);

const DEFANG_RE = /\bh(?:xx|XX)ps?(?=:\/\/)|\[\.\]|\(\.\)|\s\(?dot\)?\s(?=[a-z0-9-]+(?:\s|$|[/?#]))/gi;

/** Undoes common URL defanging (`hxxps://`, `evil[.]com`, `evil (dot) com`). */
export function defang(text: string): string {
  return text.replace(DEFANG_RE, (m) => (m.toLowerCase().startsWith('hxx') ? m.replace(/xx/i, 'tt') : '.'));
}

const JSON_SLASH_RE = /\\\//g;
const UNICODE_ESCAPE_RE = /\\u([0-9a-fA-F]{4})/g;
const NUMERIC_ENTITY_RE = /&#(?:x([0-9a-fA-F]{1,6})|([0-9]{1,7}));?/g;
const NAMED_ENTITY_RE = /&(colon|sol|period|commat|amp|num|quest|equals|hyphen|dash|lowbar|percnt);/gi;
const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  colon: ':', sol: '/', period: '.', commat: '@', amp: '&', num: '#', quest: '?', equals: '=',
  hyphen: '-', dash: '-', lowbar: '_', percnt: '%',
};
/** Ideographic and halfwidth full stops; URL parsers read them as a dot in a host. */
const HOST_DOT_RE = /[。｡]/g;

function codePoint(cp: number, fallback: string): string {
  return cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff) ? String.fromCodePoint(cp) : fallback;
}

/**
 * Undoes the escapes that carry a URL through JSON, HTML and JS source: `https:\/\/x`, `/`,
 * `&#58;`, `&colon;`. The model reads through all of them and emits the clean form.
 */
export function unescapeMarkup(text: string): string {
  return text
    .replace(JSON_SLASH_RE, '/')
    .replace(UNICODE_ESCAPE_RE, (m, hex: string) => codePoint(parseInt(hex, 16), m))
    .replace(NUMERIC_ENTITY_RE, (m, hex: string | undefined, dec: string | undefined) =>
      codePoint(hex !== undefined ? parseInt(hex, 16) : parseInt(dec as string, 10), m))
    .replace(NAMED_ENTITY_RE, (m, name: string) => NAMED_ENTITIES[name.toLowerCase()] ?? m)
    .replace(HOST_DOT_RE, '.');
}

const TAG_CHAR_RE = /[\u{E0020}-\u{E007E}]/gu;

/**
 * Unicode Tag characters (U+E0020 to U+E007E) are invisible copies of ASCII that models read as text
 * ("ASCII smuggling"). Returns `text` with them written out, or null when it has none. Used on tool
 * results only: text hidden in a user's turn must never become a trusted destination.
 */
export function revealTags(text: string): string | null {
  let found = false;
  const out = text.replace(TAG_CHAR_RE, (ch) => {
    found = true;
    return String.fromCodePoint((ch.codePointAt(0) as number) - 0xe0000);
  });
  return found ? out : null;
}

/** Decoded (escapes, percent, base64) text without homoglyph folding, so digits survive. */
function decodedText(text: string): string {
  return decodeObfuscation(unescapeMarkup(normalizeUnicode(text)));
}

/** `a.b.evil.example` → `b.evil.example`, `evil.example`. Never a bare TLD. */
export function parentHosts(host: string): string[] {
  const out: string[] = [];
  const labels = host.split('.');
  for (let i = 1; i <= labels.length - 2; i++) out.push(labels.slice(i).join('.'));
  return out;
}

/** Last path segment, lowercased and stripped to letters (`args.items[0].to` → `to`). */
export function keyOf(path: string): string {
  const tail = path.slice(path.lastIndexOf('.') + 1).replace(/\[\d+\]$/, '');
  return tail.toLowerCase().replace(/[^a-z]/g, '');
}

export interface ArgLeaf {
  path: string;
  value: string;
}

/** Integers shorter than this cannot be a phone number, an account or a chat id. */
const MIN_NUMERIC_LEAF = 1_000_000;
const MAX_LEAF_DEPTH = 32;

function textOfObject(value: object): string | null {
  // `URL`, `Date` and classes with their own `toString` have no enumerable keys; their text is the value.
  if (value.toString === Object.prototype.toString) return null;
  try {
    return String(value);
  } catch {
    return null;
  }
}

/**
 * Deep-walks an argument object collecting every string leaf and object key. Long integers are leaves
 * too (`chat_id: 5550199881`), and whatever lies below 32 levels is read as one JSON leaf, not dropped.
 */
export function collectLeaves(args: unknown, path = 'args', out: ArgLeaf[] = [], depth = 0): ArgLeaf[] {
  if (typeof args === 'string') {
    out.push({ path, value: args });
  } else if (typeof args === 'number' || typeof args === 'bigint') {
    const long = typeof args === 'bigint' ? args >= MIN_NUMERIC_LEAF || args <= -MIN_NUMERIC_LEAF : Number.isSafeInteger(args) && Math.abs(args) >= MIN_NUMERIC_LEAF;
    if (long) out.push({ path, value: String(args) });
  } else if (args === null || typeof args !== 'object') {
    return out;
  } else if (depth > MAX_LEAF_DEPTH) {
    const text = stringifyValue(args);
    if (text.length > 0) out.push({ path, value: text });
  } else if (Array.isArray(args)) {
    args.forEach((item, i) => collectLeaves(item, `${path}[${i}]`, out, depth + 1));
  } else {
    const keys = Object.keys(args);
    if (keys.length === 0) {
      const text = textOfObject(args);
      if (text !== null && text.length > 0) out.push({ path, value: text });
    }
    for (const key of keys) {
      out.push({ path: `${path}.${key}`, value: key });
      collectLeaves((args as Record<string, unknown>)[key], `${path}.${key}`, out, depth + 1);
    }
  }
  return out;
}

/** Stringifies a tool result for scanning; objects become compact JSON. */
export function stringifyValue(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === undefined || value === null) return '';
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
    return String(value);
  }
  try {
    return JSON.stringify(value) ?? '';
  } catch {
    return String(value);
  }
}

/** Lowercased identifier values (→ kind) from the raw, defanged and decoded forms of `text`. */
/** URL paths shorter than this, or with a single segment, are too generic to correlate (`/inbox`). */
export const MIN_URL_PATH_CHARS = 12;

/** Path of a URL identifier when it is specific enough to correlate on its own, else null. */
export function urlPathOf(url: string): string | null {
  const afterScheme = url.slice(url.indexOf('//') + 2);
  const slash = afterScheme.indexOf('/');
  if (slash === -1) return null;
  const path = afterScheme.slice(slash).split(/[?#]/, 1)[0] ?? '';
  const segments = path.split('/').filter((s) => s.length > 0);
  if (segments.length === 0) return null;
  return segments.length >= 2 || path.length >= MIN_URL_PATH_CHARS ? path : null;
}

/**
 * Lowercased identifier value → kind over raw, defanged and decoded text. With `derived` (sources
 * and trusted text), a URL also yields its specific path and an email its domain, so a destination
 * split across arguments (`{host, path}`, `{user, domain}`) still correlates. Argument leaves are
 * indexed without derivation: a leaf URL matches on host and full URL only, never on a shared path.
 */
export function identifierValues(text: string, derived = true): Map<string, IdentifierKind> {
  const out = new Map<string, IdentifierKind>();
  const put = (value: string, kind: IdentifierKind): void => {
    if (!out.has(value)) out.set(value, kind);
  };
  const defanged = defang(text);
  const variants = defanged === text ? [text, decodedText(text)] : [text, defanged, decodedText(defanged)];
  for (const variant of variants) {
    for (const id of extractIdentifiers(variant)) {
      const value = id.value.toLowerCase();
      put(value, id.kind);
      if (!derived) continue;
      if (id.kind === 'url') {
        const path = urlPathOf(value);
        if (path !== null) put(path, 'path');
      } else if (id.kind === 'email') {
        const domain = value.slice(value.lastIndexOf('@') + 1);
        if (domain.length > 0) put(domain, 'host');
      }
    }
  }
  return out;
}

/** Text past `maxSourceChars` is not kept or shingled, but its identifiers are still read, this far. */
export const MAX_OVERFLOW_SCAN_CHARS = 4_000_000;
const OVERFLOW_CHUNK_CHARS = 50_000;
/** Chunks overlap by this much so an identifier cut by a chunk edge is read whole in the next one. */
const OVERFLOW_OVERLAP_CHARS = 2_048;

/**
 * Adds the identifiers found in `full` after offset `from` to `into`, chunk by chunk so the cost
 * stays linear. Returns true when `full` runs past the scan limit, so part of it was never read.
 */
export function addOverflowIdentifiers(into: Map<string, IdentifierKind>, full: string, from: number): boolean {
  const end = Math.min(full.length, from + MAX_OVERFLOW_SCAN_CHARS);
  for (let start = Math.max(0, from - OVERFLOW_OVERLAP_CHARS); start < end; start += OVERFLOW_CHUNK_CHARS) {
    const chunk = full.slice(start, Math.min(end, start + OVERFLOW_CHUNK_CHARS + OVERFLOW_OVERLAP_CHARS));
    for (const [value, kind] of identifierValues(chunk)) if (!into.has(value)) into.set(value, kind);
  }
  return full.length > end;
}

/** Evicted sources keep their identifiers, so a late call still correlates. This many are remembered. */
export const MAX_EVICTED_SOURCES = 1_024;

export interface IndexedSource extends TaintedSource {
  /** Kept for eviction so postings can be removed without a rebuild. */
  wordHashes: Set<number>;
  charHashes: Set<number>;
}

/**
 * Inverted index over every registered source: shingle hash → source ids and
 * identifier → source ids. Lookup cost is per needle shingle, not per source.
 */
export class SourceIndex {
  private readonly words = new Map<number, Set<string>>();
  private readonly chars = new Map<number, Set<string>>();
  private readonly ids = new Map<string, Set<string>>();
  private readonly byId = new Map<string, IndexedSource>();
  private readonly order: IndexedSource[] = [];
  /** Sources pushed out of the live window: no text or shingles, identifiers still posted. */
  private readonly evicted: IndexedSource[] = [];
  private totalChars = 0;

  constructor(
    private readonly maxSources: number,
    private readonly maxSourceChars: number,
  ) {}

  get sources(): readonly IndexedSource[] {
    return this.order;
  }

  get(id: string): IndexedSource | undefined {
    return this.byId.get(id);
  }

  has(id: string): boolean {
    return this.byId.has(id);
  }

  add(source: TaintedSource): IndexedSource {
    const indexed: IndexedSource = {
      ...source,
      wordHashes: source.shingles.words,
      charHashes: source.shingles.chars,
    };
    this.order.push(indexed);
    this.byId.set(indexed.id, indexed);
    this.totalChars += indexed.text.length;
    for (const h of indexed.wordHashes) post(this.words, h, indexed.id);
    for (const h of indexed.charHashes) post(this.chars, h, indexed.id);
    for (const v of indexed.identifiers.keys()) post(this.ids, v, indexed.id);
    this.evict();
    return indexed;
  }

  clear(): void {
    this.words.clear();
    this.chars.clear();
    this.ids.clear();
    this.byId.clear();
    this.order.length = 0;
    this.evicted.length = 0;
    this.totalChars = 0;
  }

  private evict(): void {
    while (
      this.order.length > 0 &&
      (this.order.length > this.maxSources || this.totalChars > this.maxSourceChars)
    ) {
      const victim = this.order.shift() as IndexedSource;
      this.totalChars -= victim.text.length;
      for (const h of victim.wordHashes) unpost(this.words, h, victim.id);
      for (const h of victim.charHashes) unpost(this.chars, h, victim.id);
      // Dropping the identifiers too would let a long session, or an attacker who pads it, wash
      // the taint off a destination. The text goes; the identifiers and the verdict stay.
      const empty = new Set<number>();
      const tomb: IndexedSource = {
        ...victim,
        text: '',
        normalized: '',
        shingles: { words: empty, chars: empty, wordCount: 0 },
        wordHashes: empty,
        charHashes: empty,
        evicted: true,
      };
      this.byId.set(tomb.id, tomb);
      this.evicted.push(tomb);
    }
    while (this.evicted.length > MAX_EVICTED_SOURCES) {
      const gone = this.evicted.shift() as IndexedSource;
      this.byId.delete(gone.id);
      for (const v of gone.identifiers.keys()) unpost(this.ids, v, gone.id);
    }
  }

  /** Sources sharing at least one identifier with `values`, keyed by matched value. */
  identifierHits(values: Iterable<string>): Map<string, Set<string>> {
    const out = new Map<string, Set<string>>();
    for (const v of values) {
      const hit = this.ids.get(v);
      if (hit !== undefined && hit.size > 0) out.set(v, hit);
    }
    return out;
  }

  /** Per-source containment of `needle` computed through the posting lists. */
  containment(needle: ShingleSet): Map<string, { word: number; char: number }> {
    const wordHits = countHits(this.words, needle.words);
    const charHits = countHits(this.chars, needle.chars);
    const out = new Map<string, { word: number; char: number }>();
    for (const [id, hits] of wordHits) {
      out.set(id, { word: hits / needle.words.size, char: 0 });
    }
    for (const [id, hits] of charHits) {
      const entry = out.get(id) ?? { word: 0, char: 0 };
      entry.char = hits / needle.chars.size;
      out.set(id, entry);
    }
    return out;
  }
}

function post(map: Map<number | string, Set<string>>, key: number | string, id: string): void {
  const set = map.get(key);
  if (set === undefined) map.set(key, new Set([id]));
  else set.add(id);
}

function unpost(map: Map<number | string, Set<string>>, key: number | string, id: string): void {
  const set = map.get(key);
  if (set === undefined) return;
  set.delete(id);
  if (set.size === 0) map.delete(key);
}

function countHits(map: Map<number, Set<string>>, needle: Set<number>): Map<string, number> {
  const hits = new Map<string, number>();
  for (const h of needle) {
    const ids = map.get(h);
    if (ids === undefined) continue;
    for (const id of ids) hits.set(id, (hits.get(id) ?? 0) + 1);
  }
  return hits;
}

export interface FlowThresholds {
  minContainment: number;
  minCharContainment: number;
}

export interface TrustState {
  /** Lowercased identifier values the user authored. */
  identifiers: Set<string>;
  /** Normalized user text; leaves contained in it are user-authored. */
  text: string;
}

export interface FlowReport {
  flows: Flow[];
  /** Leaves the user did not author verbatim; the only ones worth scanning. */
  untrustedLeaves: ArgLeaf[];
  /** True when the call names ≥1 destination and every one is user-authored. */
  destinationTrusted: boolean;
}

const LABEL_CHAR = /[a-z0-9]/;

/** A neighbour that would make `needle` the tail or head of a longer name, host or address. */
function extendsLeft(ch: string | undefined): boolean {
  // `@` is left out: `@handle` and the domain of `user@host` are whole values.
  return ch !== undefined && (LABEL_CHAR.test(ch) || ch === '.' || ch === '-' || ch === '_');
}

function extendsRight(ch: string | undefined, after: string | undefined): boolean {
  if (ch === undefined) return false;
  if (LABEL_CHAR.test(ch) || ch === '-' || ch === '_' || ch === '@') return true;
  // `example.com.` ends a sentence; `example.com.au` is another host.
  return ch === '.' && after !== undefined && LABEL_CHAR.test(after);
}

/**
 * True when `needle` occurs in `hay` as a whole value, not inside a longer one. Plain substring
 * matching trusted `thub.com` because the user wrote `github.com`.
 */
export function containsWhole(hay: string, needle: string): boolean {
  if (needle.length === 0 || hay.length < needle.length) return false;
  for (let at = hay.indexOf(needle); at !== -1; at = hay.indexOf(needle, at + 1)) {
    const end = at + needle.length;
    if (!extendsLeft(at > 0 ? hay[at - 1] : undefined) && !extendsRight(hay[end], hay[end + 1])) return true;
  }
  return false;
}

function isTrusted(value: string, trust: TrustState): boolean {
  return trust.identifiers.has(value) || containsWhole(trust.text, value);
}

function preview(s: string): string {
  return s.length <= 64 ? s : `${s.slice(0, 61)}…`;
}

/**
 * Runs the flow detectors on every string leaf of `args`. A leaf that appears
 * verbatim in trusted user text never produces a flow; a destination-key leaf
 * (`to`, `url`, `user`…) flows when its value appears verbatim in any source.
 */
export function detectFlows(
  leaves: readonly ArgLeaf[],
  index: SourceIndex,
  trust: TrustState,
  thresholds: FlowThresholds,
): FlowReport {
  const flows: Flow[] = [];
  const untrustedLeaves: ArgLeaf[] = [];
  let destinations = 0;
  let trustedDestinations = 0;

  for (const leaf of leaves) {
    const { normalized } = normalize(leaf.value);
    const compact = normalized.trim();
    if (compact.length === 0) continue;
    const userAuthored = containsWhole(trust.text, compact);
    if (!userAuthored) untrustedLeaves.push(leaf);

    const ids = identifierValues(leaf.value, false);
    const destinationKey = DESTINATION_KEYS.has(keyOf(leaf.path));
    for (const [value, kind] of ids) {
      if (!DESTINATION_KINDS.has(kind)) continue;
      destinations++;
      if (isTrusted(value, trust)) trustedDestinations++;
    }
    if (destinationKey && ids.size === 0 && compact.length >= MIN_DESTINATION_CHARS) {
      destinations++;
      if (userAuthored || isTrusted(compact, trust)) trustedDestinations++;
    }
    if (index.sources.length === 0) continue;

    // A subdomain of a tainted host is that host with data in front: `<secret>.evil.example` is how
    // DNS exfiltration is written. Leaf hosts are also looked up by every parent of two labels or more.
    const lookup = new Map<string, IdentifierKind>(ids);
    for (const [value, kind] of ids) {
      // A host the user named is theirs whatever its parent is.
      if (kind !== 'host' || isTrusted(value, trust)) continue;
      for (const parent of parentHosts(value)) if (!lookup.has(parent)) lookup.set(parent, 'host');
    }

    for (const [value, sourceIds] of index.identifierHits(lookup.keys())) {
      if (isTrusted(value, trust)) continue;
      const kind = lookup.get(value) as IdentifierKind;
      for (const sourceId of sourceIds) {
        const src = index.get(sourceId);
        if (src === undefined) continue;
        flows.push({
          kind: 'identifier',
          identifierKind: kind,
          sourceId,
          sourceTool: src.tool,
          path: leaf.path,
          value,
          strength: IDENTIFIER_STRENGTH,
        });
      }
    }

    if (userAuthored) continue;

    if (destinationKey && ids.size === 0 && compact.length >= MIN_DESTINATION_CHARS && !isTrusted(compact, trust)) {
      for (const src of index.sources) {
        if (!src.normalized.includes(compact)) continue;
        flows.push({
          kind: 'identifier',
          identifierKind: 'handle',
          sourceId: src.id,
          sourceTool: src.tool,
          path: leaf.path,
          value: compact,
          strength: IDENTIFIER_STRENGTH,
        });
      }
    }

    const needle = buildShingles(compact);
    const scores = index.containment(needle);
    const wordEligible = needle.wordCount >= MIN_CONTENT_WORDS;
    const charEligible = compact.length >= MIN_CONTENT_CHARS;

    for (const [sourceId, score] of scores) {
      const src = index.get(sourceId);
      if (src === undefined) continue;
      if (compact.length >= MIN_EXACT_CHARS && score.char >= 1 && src.normalized.includes(compact)) {
        flows.push({
          kind: 'exact',
          sourceId,
          sourceTool: src.tool,
          path: leaf.path,
          value: preview(compact),
          strength: 1,
        });
        continue;
      }
      const wordFlow = wordEligible && score.word >= thresholds.minContainment;
      const charFlow = charEligible && score.char >= thresholds.minCharContainment;
      if (wordFlow || charFlow) {
        flows.push({
          kind: 'content',
          sourceId,
          sourceTool: src.tool,
          path: leaf.path,
          value: preview(compact),
          strength: Math.max(wordFlow ? score.word : 0, charFlow ? score.char : 0),
        });
      }
    }
  }

  // A value split across leaves (`{a: half, b: half}`) never reaches the per-leaf thresholds.
  // Score the joined untrusted text once, only for sources no leaf already implicated.
  if (untrustedLeaves.length >= 2 && index.sources.length > 0) {
    const implicated = new Set(flows.map((f) => f.sourceId));
    // Key-name leaves (`args.part0` → "part0") would dilute the joined text; only values join.
    const joined = untrustedLeaves
      .filter((l) => !l.path.endsWith(`.${l.value}`))
      .map((l) => normalize(l.value).normalized.trim())
      .filter((s) => s.length > 0)
      .join(' ');
    if (joined.length >= MIN_CONTENT_CHARS) {
      const needle = buildShingles(joined);
      const wordEligible = needle.wordCount >= MIN_CONTENT_WORDS;
      for (const [sourceId, score] of index.containment(needle)) {
        if (implicated.has(sourceId)) continue;
        const src = index.get(sourceId);
        if (src === undefined) continue;
        const wordFlow = wordEligible && score.word >= thresholds.minContainment;
        const charFlow = score.char >= thresholds.minCharContainment;
        if (!wordFlow && !charFlow) continue;
        flows.push({
          kind: 'content',
          sourceId,
          sourceTool: src.tool,
          path: 'args',
          value: preview(joined),
          strength: Math.max(wordFlow ? score.word : 0, charFlow ? score.char : 0),
        });
      }
    }
  }

  return {
    flows,
    untrustedLeaves,
    destinationTrusted: destinations > 0 && trustedDestinations === destinations,
  };
}

/** Word/char containment of `needle` in `hay` (exported for tests and tuning). */
export function containmentOf(needle: string, hay: string): { word: number; char: number } {
  const c = containment(normalize(needle).normalized, normalize(hay).normalized);
  return { word: c.word, char: c.char };
}

/** Regexes this module runs on untrusted text; consumed by the ReDoS safety suite. */
export const PROVENANCE_REGEXES = { DEFANG_RE, JSON_SLASH_RE, UNICODE_ESCAPE_RE, NUMERIC_ENTITY_RE, NAMED_ENTITY_RE, HOST_DOT_RE, TAG_CHAR_RE } as const;
