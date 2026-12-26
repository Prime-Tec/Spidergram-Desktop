/**
 * SpiderEntities: single-pass, regex-free entity completion (URLs, @mentions, #hashtags)
 * for decrypted messages (since Telegram's servers cannot see the plaintext to parse them).
 * Ported from Android SpiderEntities.java (808ec7f3).
 */
import type { TlMessageEntity } from './tl';

const MAX_TEXT = 16_384;
const MAX_FOUND = 100;
const MAX_URL = 2048;

const SCHEMES = ['https://', 'http://', 'tg://', 'ftp://', 'ton://', 'tonsite://'];

const TLDS = new Set((
  'com org net info biz ru su by ua kz uz kg tj tm am az ge md lv lt ee io me dev app ai gg tv cc co uk de fr it es pt pl eu us ca cn jp kr '
  + 'br tr fi se no dk nl be ch at cz sk hu ro bg gr rs hr si il ir ae vn th my sg hk tw au nz za mx ar cl pe pro xyz online site store shop '
  + 'club top tech cloud space website live news blog wiki link page art games game media studio team world zone today network digital '
  + 'systems ly sh so to la fm st im is ws li nu gl tk ml ga cf gq edu gov mil int name mobi travel asia moscow email chat fun best life '
  + 'academy agency center company design education events finance group guru house international solutions support tools training video '
  + 'works codes software photos gallery health school science social market money one ink icu vip work bar cafe band party quest sale '
  + 'рф рус онлайн сайт москва орг com.ru бел укр қаз'
).split(' '));

const OWN_TYPES = new Set([
  'url', 'textUrl', 'email', 'mention', 'mentionName', 'hashtag', 'cashtag',
  'botCommand', 'phone', 'code', 'pre', 'customEmoji',
]);

function isGap(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return code <= 0x20 || ch === '\u00A0' || '<>"«»„“”‘’'.includes(ch) || /\s/.test(ch);
}

function isTrimTrail(ch: string): boolean {
  return '.,;:!?)]}…'.includes(ch);
}

function isTrimLead(ch: string): boolean {
  return '([{'.includes(ch);
}

function isMentionChar(ch: string): boolean {
  return /[A-Za-z0-9_]/.test(ch);
}

function isHashtagChar(ch: string): boolean {
  return /[\p{L}\p{N}_]/u.test(ch);
}

function isTaken(taken: Uint8Array | undefined, from: number, len: number): boolean {
  if (!taken) return false;
  for (let i = from; i < from + len && i < taken.length; i++) {
    if (taken[i]) return true;
  }
  return false;
}

export function completeSpiderEntities(text: string, entities: TlMessageEntity[]): TlMessageEntity[] {
  if (!text || text.length < 3 || text.length > MAX_TEXT) {
    return entities;
  }
  let candidates = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '@' || c === '#' || c === '.' || c === ':') {
      candidates = true;
      break;
    }
  }
  if (!candidates) {
    return entities;
  }

  let taken: Uint8Array | undefined;
  for (const e of entities) {
    if (OWN_TYPES.has(e.type)) {
      if (!taken) taken = new Uint8Array(text.length);
      const start = Math.max(0, e.offset);
      const end = Math.min(text.length, start + Math.max(0, e.length));
      taken.fill(1, start, end);
    }
  }

  const out = [...entities];
  let found = 0;
  let at = 0;
  const n = text.length;

  while (at < n && found < MAX_FOUND) {
    while (at < n && isGap(text[at])) at++;
    let end = at;
    while (end < n && !isGap(text[end])) end++;
    if (end > at) {
      let s = at;
      let e = end;
      while (s < e && isTrimLead(text[s])) s++;
      while (e > s && isTrimTrail(text[e - 1])) e--;
      const len = e - s;
      if (len >= 2 && len <= MAX_URL && !isTaken(taken, s, len)) {
        const word = text.slice(s, e);
        const lower = word.toLowerCase();
        if (SCHEMES.some((sc) => lower.startsWith(sc) && word.length > sc.length + 1)) {
          out.push({ type: 'url', offset: s, length: len });
          found++;
        } else if (word.startsWith('@') && len >= 5 && len <= 33 && /^[A-Za-z][A-Za-z0-9_]{3,31}$/.test(word.slice(1))) {
          out.push({ type: 'mention', offset: s, length: len });
          found++;
        } else if (word.startsWith('#') && len >= 2 && len <= 65) {
          let hEnd = s + 1;
          while (hEnd < e && isHashtagChar(text[hEnd])) hEnd++;
          if (hEnd > s + 1 && !isTaken(taken, s, hEnd - s)) {
            out.push({ type: 'hashtag', offset: s, length: hEnd - s });
            found++;
          }
        } else if (word.includes('@') && !word.startsWith('@') && !word.endsWith('@')) {
          const [local, domain] = word.split('@');
          if (local && domain && domain.includes('.') && !domain.includes('/')) {
            const tld = domain.slice(domain.lastIndexOf('.') + 1).toLowerCase();
            if (TLDS.has(tld)) {
              out.push({ type: 'email', offset: s, length: len });
              found++;
            }
          }
        } else if (word.includes('.')) {
          const hostEnd = word.search(/[/?#]/);
          const host = (hostEnd < 0 ? word : word.slice(0, hostEnd)).toLowerCase();
          const dot = host.lastIndexOf('.');
          if (dot > 0 && dot < host.length - 1) {
            const tld = host.slice(dot + 1);
            if (TLDS.has(tld) && !host.startsWith('.') && !host.includes('..') && isMentionChar(host[0])) {
              out.push({ type: 'url', offset: s, length: len });
              found++;
            }
          }
        }
      }
    }
    at = end;
  }

  if (found > 0) {
    out.sort((a, b) => (a.offset !== b.offset ? a.offset - b.offset : b.length - a.length));
  }
  return out;
}
