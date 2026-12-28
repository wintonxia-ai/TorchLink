/**
 * Linear O(N), zero-dependency, ReDoS-proof HTML utilities for inbound & outbound emails:
 * 1. `extractPlainTextFromHtml`: safe HTML -> plain text extraction (strips script/style/noscript/head,
 *    even self-closing `<script/>` per HTML5, preserves UTF-16 indices via length-preserving ASCII lowercase,
 *    handles CDATA `]]>` properly, decodes entities, validates `Number.isFinite(maxLen)`).
 * 2. `sanitizeOutgoingHtml`: linear O(N) strict allowlist HTML sanitizer for outgoing Bot mail
 *    (blocks all `on*` handlers, `<script>`/`<style>`/`<svg>`/`<img>`/`<iframe>`/`<object>`/malformed tags,
 *    and validates `<a href>` after entity-decoding + control-char stripping strictly against `https:`/`http:`/`mailto:`).
 */

const MAX_HTML_SCAN_CHARS = 512_000;
const MAX_SINGLE_TAG_CHARS = 8_192;

const SKIP_BLOCK_TAGS = new Set(['script', 'style', 'noscript', 'head']);

const SANITIZE_DROP_BODY_TAGS = new Set([
  'script',
  'style',
  'noscript',
  'head',
  'iframe',
  'object',
  'embed',
  'applet',
  'svg',
  'math',
  'template',
  'textarea',
  'title',
]);

const ALLOWED_OUTGOING_HTML_TAGS = new Set([
  'p',
  'br',
  'div',
  'span',
  'b',
  'strong',
  'i',
  'em',
  'u',
  'ul',
  'ol',
  'li',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'blockquote',
  'pre',
  'code',
  'table',
  'thead',
  'tbody',
  'tr',
  'th',
  'td',
  'hr',
  'a',
]);

const VOID_HTML_TAGS = new Set(['br', 'hr']);

const NEWLINE_BEFORE_OR_AFTER_TAGS = new Set([
  'br',
  'hr',
  'p',
  'div',
  'tr',
  'li',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'blockquote',
  'pre',
  'section',
  'article',
  'header',
  'footer',
]);

const CELL_BREAK_TAGS = new Set(['td', 'th']);

const NAMED_HTML_ENTITIES: Record<string, string> = {
  nbsp: ' ',
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  '#39': "'",
  copy: '©',
  reg: '®',
  trade: '™',
  mdash: '—',
  ndash: '–',
  hellip: '…',
  bull: '•',
  middot: '·',
  lsquo: '‘',
  rsquo: '’',
  ldquo: '“',
  rdquo: '”',
  laquo: '«',
  raquo: '»',
  yen: '¥',
  euro: '€',
  pound: '£',
  times: '×',
  divide: '÷',
  plusmn: '±',
  deg: '°',
};

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiTagNameChar(code: number): boolean {
  return (
    isAsciiLetter(code) ||
    (code >= 48 && code <= 57) ||
    code === 45 || // -
    code === 58 // :
  );
}

function isWhitespaceCode(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}

/**
 * V2.21 P1-3: Length-preserving ASCII-only lowercasing.
 * Unlike `String.prototype.toLowerCase()` which expands Unicode `\u0130` (`İ`) into 2 code units
 * and shifts every subsequent index, this maps strictly ASCII `A-Z` (65..90) -> `a-z` (97..122),
 * guaranteeing `toAsciiLowerPreservingLength(s).length === s.length` for ALL Unicode strings.
 */
function toAsciiLowerPreservingLength(input: string): string {
  const len = input.length;
  const out: string[] = new Array(len);
  for (let i = 0; i < len; i += 1) {
    const code = input.charCodeAt(i);
    out[i] = code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : input[i]!;
  }
  return out.join('');
}

/**
 * Decodes HTML entities in a single O(N) pass without catastrophic backtracking.
 * When `preserveControlsForUrlCheck` is false (default), strips unsafe control characters.
 */
function decodeHtmlEntitiesLinear(input: string, allowControlCodePoints = false): string {
  const len = input.length;
  if (!input.includes('&')) return input;

  const out: string[] = [];
  let i = 0;
  while (i < len) {
    const ch = input[i]!;
    if (ch !== '&') {
      const nextAmp = input.indexOf('&', i);
      if (nextAmp === -1) {
        out.push(input.slice(i));
        break;
      }
      out.push(input.slice(i, nextAmp));
      i = nextAmp;
      continue;
    }

    const semiIdx = input.indexOf(';', i + 1);
    if (semiIdx === -1 || semiIdx - i > 16) {
      out.push('&');
      i += 1;
      continue;
    }

    const token = input.slice(i + 1, semiIdx);
    const lowerToken = toAsciiLowerPreservingLength(token);
    let decoded: string | null = null;

    if (Object.prototype.hasOwnProperty.call(NAMED_HTML_ENTITIES, lowerToken)) {
      decoded = NAMED_HTML_ENTITIES[lowerToken]!;
    } else if (token.startsWith('#x') || token.startsWith('#X')) {
      const hex = token.slice(2);
      if (hex.length >= 1 && hex.length <= 6 && /^[0-9a-fA-F]+$/.test(hex)) {
        const cp = Number.parseInt(hex, 16);
        if (
          cp <= 0x10ffff &&
          !(cp >= 0xd800 && cp <= 0xdfff) &&
          (cp >= 0x20 || cp === 9 || cp === 10 || (allowControlCodePoints && cp >= 0))
        ) {
          decoded = String.fromCodePoint(cp);
        }
      }
    } else if (token.startsWith('#')) {
      const dec = token.slice(1);
      if (dec.length >= 1 && dec.length <= 7 && /^[0-9]+$/.test(dec)) {
        const cp = Number.parseInt(dec, 10);
        if (
          cp <= 0x10ffff &&
          !(cp >= 0xd800 && cp <= 0xdfff) &&
          (cp >= 0x20 || cp === 9 || cp === 10 || (allowControlCodePoints && cp >= 0))
        ) {
          decoded = String.fromCodePoint(cp);
        }
      }
    }

    if (decoded !== null) {
      out.push(decoded);
      i = semiIdx + 1;
    } else {
      out.push('&');
      i += 1;
    }
  }
  return out.join('');
}

/**
 * Finds the end index (exclusive, right after `>`) of a matching closing tag like `</script>`
 * in linear time without backtracking on a length-preserving ASCII-lowercased copy.
 */
function findClosingBlockTagEnd(asciiLower: string, fromIdx: number, tagName: string): number {
  const len = asciiLower.length;
  const needle = `</${tagName}`;
  let searchPos = fromIdx;

  while (searchPos < len) {
    const idx = asciiLower.indexOf(needle, searchPos);
    if (idx === -1) return len;
    const afterName = idx + needle.length;
    if (afterName >= len) return len;
    const nextCode = asciiLower.charCodeAt(afterName);
    if (nextCode === 62 /* '>' */) {
      return afterName + 1;
    }
    if (isWhitespaceCode(nextCode) || nextCode === 47 /* '/' */) {
      const closeGt = asciiLower.indexOf('>', afterName);
      return closeGt === -1 ? len : closeGt + 1;
    }
    searchPos = afterName;
  }

  return len;
}

function escapeHtmlAttrValue(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeHtmlBodyText(raw: string): string {
  return raw.replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * Parses `<a ...>` attributes linearly in O(N) and extracts ONLY a safe `href`
 * whose entity-decoded, control-char-stripped scheme strictly matches `https://`, `http://`, or `mailto:`.
 */
function extractSafeAnchorHref(attrSource: string): string | null {
  const len = attrSource.length;
  let i = 0;
  while (i < len) {
    while (i < len && (isWhitespaceCode(attrSource.charCodeAt(i)) || attrSource[i] === '/')) {
      i += 1;
    }
    if (i >= len) break;

    const nameStart = i;
    while (
      i < len &&
      !isWhitespaceCode(attrSource.charCodeAt(i)) &&
      attrSource[i] !== '=' &&
      attrSource[i] !== '/' &&
      attrSource[i] !== '>'
    ) {
      i += 1;
    }
    const attrName = toAsciiLowerPreservingLength(attrSource.slice(nameStart, i));

    while (i < len && isWhitespaceCode(attrSource.charCodeAt(i))) {
      i += 1;
    }

    let rawVal = '';
    if (i < len && attrSource[i] === '=') {
      i += 1;
      while (i < len && isWhitespaceCode(attrSource.charCodeAt(i))) {
        i += 1;
      }
      if (i < len && (attrSource[i] === '"' || attrSource[i] === "'")) {
        const quote = attrSource[i]!;
        i += 1;
        const valStart = i;
        while (i < len && attrSource[i] !== quote) {
          i += 1;
        }
        rawVal = attrSource.slice(valStart, i);
        if (i < len && attrSource[i] === quote) {
          i += 1;
        }
      } else {
        const valStart = i;
        while (i < len && !isWhitespaceCode(attrSource.charCodeAt(i)) && attrSource[i] !== '>') {
          i += 1;
        }
        rawVal = attrSource.slice(valStart, i);
      }
    }

    if (attrName === 'href' && rawVal.length > 0 && rawVal.length <= 2048) {
      // Decode entities (including control code points like `java&#x09;script:`) twice to defeat double encoding
      const decodedOnce = decodeHtmlEntitiesLinear(rawVal, true);
      const decoded = decodeHtmlEntitiesLinear(decodedOnce, true);
      // Strip all ASCII control chars and whitespace for scheme verification
      const normalizedForScheme = toAsciiLowerPreservingLength(
        decoded.replace(/[\x00-\x20\x7f]+/g, ''),
      );
      if (
        normalizedForScheme.startsWith('https://') ||
        normalizedForScheme.startsWith('http://') ||
        normalizedForScheme.startsWith('mailto:')
      ) {
        // Return clean URL with control characters removed
        const cleanedUrl = decoded.replace(/[\x00-\x1f\x7f]/g, '').trim();
        if (cleanedUrl.length > 0) {
          return cleanedUrl;
        }
      }
      return null;
    }
  }
  return null;
}

export function extractPlainTextFromHtml(rawHtml: string, maxLen = 65_536): string {
  if (typeof rawHtml !== 'string' || rawHtml.length === 0) return '';
  const safeMaxLen =
    typeof maxLen === 'number' && Number.isFinite(maxLen) ? Math.floor(maxLen) : 65_536;
  const boundedMaxLen = Math.max(1, Math.min(safeMaxLen, 200_000));
  const input = rawHtml.length > MAX_HTML_SCAN_CHARS ? rawHtml.slice(0, MAX_HTML_SCAN_CHARS) : rawHtml;
  const lower = toAsciiLowerPreservingLength(input);
  const len = input.length;

  const chunks: string[] = [];
  let i = 0;

  while (i < len) {
    const ltIdx = input.indexOf('<', i);
    if (ltIdx === -1) {
      chunks.push(input.slice(i));
      break;
    }

    if (ltIdx > i) {
      chunks.push(input.slice(i, ltIdx));
    }

    // 1. HTML comment `<!-- ... -->`
    if (input.startsWith('<!--', ltIdx)) {
      const commentEnd = input.indexOf('-->', ltIdx + 4);
      i = commentEnd === -1 ? len : commentEnd + 3;
      continue;
    }

    // 2. CDATA `<![CDATA[ ... ]]>` (closed strictly by `]]>`, never premature `>`)
    if (lower.startsWith('<![cdata[', ltIdx)) {
      const cdataEnd = input.indexOf(']]>', ltIdx + 9);
      if (cdataEnd === -1) {
        i = len;
      } else {
        chunks.push(input.slice(ltIdx + 9, cdataEnd));
        i = cdataEnd + 3;
      }
      continue;
    }

    // 3. DOCTYPE / processing instruction `<!...>` / `<?...>`
    if (ltIdx + 1 < len && (input[ltIdx + 1] === '!' || input[ltIdx + 1] === '?')) {
      const gtIdx = input.indexOf('>', ltIdx + 2);
      i = gtIdx === -1 ? len : gtIdx + 1;
      continue;
    }

    // 4. Tag start: optional `/` followed by ASCII letter
    let cursor = ltIdx + 1;
    let isClosing = false;
    if (cursor < len && input[cursor] === '/') {
      isClosing = true;
      cursor += 1;
    }

    if (cursor >= len || !isAsciiLetter(input.charCodeAt(cursor))) {
      chunks.push('<');
      i = ltIdx + 1;
      continue;
    }

    const nameStart = cursor;
    while (cursor < len && isAsciiTagNameChar(input.charCodeAt(cursor))) {
      cursor += 1;
    }
    const tagName = lower.slice(nameStart, cursor);

    const tagScanLimit = Math.min(len, ltIdx + MAX_SINGLE_TAG_CHARS);
    let quoteChar: string | null = null;
    let tagEnd = -1;
    let interruptedAtNextLt = -1;
    while (cursor < tagScanLimit) {
      const c = input[cursor]!;
      if (quoteChar !== null) {
        if (c === quoteChar) {
          quoteChar = null;
        }
      } else if (c === '"' || c === "'") {
        quoteChar = c;
      } else if (c === '<') {
        interruptedAtNextLt = cursor;
        break;
      } else if (c === '>') {
        tagEnd = cursor;
        break;
      }
      cursor += 1;
    }

    if (interruptedAtNextLt !== -1) {
      if (SKIP_BLOCK_TAGS.has(tagName) && !isClosing) {
        i = findClosingBlockTagEnd(lower, interruptedAtNextLt, tagName);
      } else {
        i = interruptedAtNextLt;
      }
      continue;
    }

    if (tagEnd === -1) {
      if (SKIP_BLOCK_TAGS.has(tagName) && !isClosing) {
        i = findClosingBlockTagEnd(lower, cursor, tagName);
      } else {
        let earliestBlockTag = -1;
        for (const blocked of SKIP_BLOCK_TAGS) {
          const pos = lower.indexOf(`<${blocked}`, ltIdx + 1);
          if (pos !== -1 && pos < cursor && (earliestBlockTag === -1 || pos < earliestBlockTag)) {
            earliestBlockTag = pos;
          }
        }
        i = earliestBlockTag !== -1 ? earliestBlockTag : cursor;
      }
      continue;
    }

    i = tagEnd + 1;

    // 5. Completely strip `<script>`, `<style>`, `<noscript>`, `<head>` bodies
    //    V2.21 P1-3: Ignore `selfClosing` on raw-text block tags (HTML5 treats `<script/>` as opening `<script>`)!
    if (!isClosing && SKIP_BLOCK_TAGS.has(tagName)) {
      i = findClosingBlockTagEnd(lower, i, tagName);
      continue;
    }

    // 6. Structural whitespace conversion
    if (tagName === 'br' || tagName === 'hr') {
      chunks.push('\n');
    } else if (NEWLINE_BEFORE_OR_AFTER_TAGS.has(tagName)) {
      if (isClosing || tagName === 'li') {
        chunks.push('\n');
      }
    } else if (isClosing && CELL_BREAK_TAGS.has(tagName)) {
      chunks.push(' ');
    }
  }

  const decoded = decodeHtmlEntitiesLinear(chunks.join(''), false);
  const normalized = decoded
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n[ \t]+/g, '\n')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  if (normalized.length <= boundedMaxLen) {
    return normalized;
  }
  return `${normalized.slice(0, boundedMaxLen)}…`;
}

/**
 * V2.21 P1-1: Linear O(N) strict allowlist HTML sanitizer for outgoing Bot HTML emails.
 * - Keeps ONLY safe formatting tags (`p,br,div,span,b,strong,i,em,u,ul,ol,li,h1-h6,blockquote,pre,code,table,thead,tbody,tr,th,td,hr,a`).
 * - Strips ALL attributes from every tag except `<a href>` where `href` is validated (post entity-decode
 *   & control-char strip) to strictly start with `https://`, `http://`, or `mailto:`.
 * - Completely drops dangerous block bodies (`script`, `style`, `noscript`, `head`, `iframe`, `object`,
 *   `embed`, `applet`, `svg`, `math`, `template`, `textarea`, `title`) including `<script/>` self-closing forms.
 * - Drops comments, CDATA, DOCTYPE, PIs, `<img>`, and malformed/unclosed tags with zero regex backtracking.
 */
export function sanitizeOutgoingHtml(rawHtml: string, maxLen = 200_000): string {
  if (typeof rawHtml !== 'string' || rawHtml.length === 0) return '';
  const safeMaxLen =
    typeof maxLen === 'number' && Number.isFinite(maxLen) ? Math.floor(maxLen) : 200_000;
  const boundedMaxLen = Math.max(1, Math.min(safeMaxLen, 200_000));
  const input = rawHtml.length > MAX_HTML_SCAN_CHARS ? rawHtml.slice(0, MAX_HTML_SCAN_CHARS) : rawHtml;
  const lower = toAsciiLowerPreservingLength(input);
  const len = input.length;

  const out: string[] = [];
  let i = 0;

  while (i < len) {
    const ltIdx = input.indexOf('<', i);
    if (ltIdx === -1) {
      out.push(escapeHtmlBodyText(input.slice(i)));
      break;
    }

    if (ltIdx > i) {
      out.push(escapeHtmlBodyText(input.slice(i, ltIdx)));
    }

    // 1. Strip HTML comments `<!-- ... -->`
    if (input.startsWith('<!--', ltIdx)) {
      const commentEnd = input.indexOf('-->', ltIdx + 4);
      i = commentEnd === -1 ? len : commentEnd + 3;
      continue;
    }

    // 2. Strip CDATA `<![CDATA[ ... ]]>`
    if (lower.startsWith('<![cdata[', ltIdx)) {
      const cdataEnd = input.indexOf(']]>', ltIdx + 9);
      i = cdataEnd === -1 ? len : cdataEnd + 3;
      continue;
    }

    // 3. Strip DOCTYPE / PI `<!...>` / `<?...>`
    if (ltIdx + 1 < len && (input[ltIdx + 1] === '!' || input[ltIdx + 1] === '?')) {
      const gtIdx = input.indexOf('>', ltIdx + 2);
      i = gtIdx === -1 ? len : gtIdx + 1;
      continue;
    }

    // 4. Parse tag name
    let cursor = ltIdx + 1;
    let isClosing = false;
    if (cursor < len && input[cursor] === '/') {
      isClosing = true;
      cursor += 1;
    }

    if (cursor >= len || !isAsciiLetter(input.charCodeAt(cursor))) {
      out.push('&lt;');
      i = ltIdx + 1;
      continue;
    }

    const nameStart = cursor;
    while (cursor < len && isAsciiTagNameChar(input.charCodeAt(cursor))) {
      cursor += 1;
    }
    const tagName = lower.slice(nameStart, cursor);
    const attrStart = cursor;

    const tagScanLimit = Math.min(len, ltIdx + MAX_SINGLE_TAG_CHARS);
    let quoteChar: string | null = null;
    let tagEnd = -1;
    let interruptedAtNextLt = -1;
    while (cursor < tagScanLimit) {
      const c = input[cursor]!;
      if (quoteChar !== null) {
        if (c === quoteChar) {
          quoteChar = null;
        }
      } else if (c === '"' || c === "'") {
        quoteChar = c;
      } else if (c === '<') {
        interruptedAtNextLt = cursor;
        break;
      } else if (c === '>') {
        tagEnd = cursor;
        break;
      }
      cursor += 1;
    }

    if (interruptedAtNextLt !== -1) {
      if (!isClosing && SANITIZE_DROP_BODY_TAGS.has(tagName)) {
        i = findClosingBlockTagEnd(lower, interruptedAtNextLt, tagName);
      } else {
        i = interruptedAtNextLt;
      }
      continue;
    }

    if (tagEnd === -1) {
      if (!isClosing && SANITIZE_DROP_BODY_TAGS.has(tagName)) {
        i = findClosingBlockTagEnd(lower, cursor, tagName);
      } else {
        let earliestDropTag = -1;
        for (const blocked of SANITIZE_DROP_BODY_TAGS) {
          const pos = lower.indexOf(`<${blocked}`, ltIdx + 1);
          if (pos !== -1 && pos < cursor && (earliestDropTag === -1 || pos < earliestDropTag)) {
            earliestDropTag = pos;
          }
        }
        i = earliestDropTag !== -1 ? earliestDropTag : cursor;
      }
      continue;
    }

    i = tagEnd + 1;

    // 5. Drop dangerous tags AND their full body (ignoring `/>` self-closing on raw-text tags!)
    if (SANITIZE_DROP_BODY_TAGS.has(tagName)) {
      if (!isClosing) {
        i = findClosingBlockTagEnd(lower, i, tagName);
      }
      continue;
    }

    // 6. Drop all non-allowlisted tags (e.g. img, form, input, meta, base, link, video, audio)
    if (!ALLOWED_OUTGOING_HTML_TAGS.has(tagName)) {
      continue;
    }

    // 7. Re-emit strictly allowlisted tag with ZERO dangerous attributes
    if (isClosing) {
      if (!VOID_HTML_TAGS.has(tagName)) {
        out.push(`</${tagName}>`);
      }
      continue;
    }

    if (VOID_HTML_TAGS.has(tagName)) {
      out.push(`<${tagName}>`);
      continue;
    }

    if (tagName === 'a') {
      const attrSource = input.slice(attrStart, tagEnd);
      const safeHref = extractSafeAnchorHref(attrSource);
      if (safeHref) {
        out.push(`<a href="${escapeHtmlAttrValue(safeHref)}" rel="noopener noreferrer">`);
      } else {
        out.push('<a>');
      }
      continue;
    }

    out.push(`<${tagName}>`);
  }

  const sanitized = out.join('').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  return sanitized.length > boundedMaxLen ? sanitized.slice(0, boundedMaxLen) : sanitized;
}
