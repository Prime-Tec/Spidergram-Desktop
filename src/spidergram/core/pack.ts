/**
 * SpiderPack: integer PAQ/lpaq context-mixing compressor with built-in chat sample (SpiderPackDict).
 * Ported verbatim from Android SpiderPack.java (808ec7f3). Verified byte-for-byte against Java.
 */
import { getSpiderPackSample } from './packDict';

const VERSION = 1;
export const SPIDER_PACK_MAX_BODY = 48 * 1024;

const SQUASH = new Int32Array([
  1, 2, 3, 6, 10, 16, 27, 45, 73, 120, 194, 310, 488, 747, 1101, 1546, 2047, 2549, 2994, 3348, 3607, 3785,
  3901, 3975, 4022, 4050, 4068, 4079, 4085, 4089, 4092, 4093, 4094,
]);

function squash(d: number): number {
  if (d > 2047) {
    return 4095;
  }
  if (d < -2047) {
    return 1;
  }
  const w = d & 127;
  const i = (d >> 7) + 16;
  return (SQUASH[i] * (128 - w) + SQUASH[i + 1] * w + 64) >> 7;
}

const STRETCH = new Int32Array(4096);
const RATE = new Int32Array(16);
const MAX_COUNT = 15;

(() => {
  let pi = 0;
  for (let x = -2047; x <= 2047; x++) {
    const v = squash(x);
    for (let i = pi; i <= v; i++) {
      STRETCH[i] = x;
    }
    pi = v + 1;
  }
  for (let i = pi; i < 4096; i++) {
    STRETCH[i] = 2047;
  }
  for (let i = 0; i < RATE.length; i++) {
    RATE[i] = Math.trunc((65536 * 10) / (10 * i + 12));
  }
})();

function clamp(d: number): number {
  return d > 2047 ? 2047 : d < -2047 ? -2047 : d;
}

function squash16(d: number): number {
  const w = d & 127;
  const i = (d >> 7) + 16;
  const next = i + 1 < SQUASH.length ? SQUASH[i + 1] : 4095;
  return (SQUASH[i] * (128 - w) + next * w) >> 3;
}

function mix(a: number, b: number): number {
  let h = (Math.imul(a, 0x2c1b3c6d) + Math.imul(b, 0x297a2d39) + 0x5bd1e995) | 0;
  h ^= h >>> 15;
  return Math.imul(h, 0x85ebca6b);
}

function split(x1: number, x2: number, p: number): number {
  const ux1 = x1 >>> 0;
  const ux2 = x2 >>> 0;
  const range = ux2 - ux1;
  return (ux1 + (range >>> 16) * p + (((range & 0xffff) * p) >>> 16)) | 0;
}

const ORDERS = 9;
const INPUTS = ORDERS * 2 + 2;
const BITS = [16, 17, 18, 18, 18, 18, 18, 18, 18];
const HISTORY = 1 << 17;
const HISTORY_MASK = HISTORY - 1;
const MATCH_BITS = 15;
const MIN_MATCH = 7;
const SETS = ORDERS + 1;

class PackModel {
  private readonly prob: Uint16Array[] = [];
  private readonly seen: Uint8Array[] = [];
  private readonly hash = new Int32Array(ORDERS);
  private readonly slot = new Int32Array(ORDERS);
  private readonly check = new Uint8Array(ORDERS);
  private readonly input = new Int32Array(INPUTS);
  private readonly weights: Int32Array;
  private weightSet = 0;
  private weightSet2 = 0;
  private c0 = 1;
  private c4 = 0;
  private c8 = 0;
  private word = 0;
  private lastWord = 0;
  private mixed = 0;
  private mixed1 = 0;
  private mixed2 = 0;

  private readonly history = new Uint8Array(HISTORY);
  private pos = 0;
  private readonly matchAt = new Int32Array(1 << MATCH_BITS);
  private matchPtr = 0;
  private matchLen = 0;
  private matchBit = 0;
  private readonly matchProb = new Uint16Array(64);

  private undoSlot = new Int32Array(4096);
  private undoValue = new Int32Array(4096);
  private undo = -1;
  private saved = new Int32Array(8);
  private savedWeights!: Int32Array;
  private savedMatch!: Uint16Array;
  private undoMatch = new Int32Array(1024);
  private undoMatches = 0;

  constructor() {
    for (let i = 0; i < ORDERS; i++) {
      const size = 1 << BITS[i];
      const p = new Uint16Array(size);
      p.fill(0x8000);
      this.prob.push(p);
      this.seen.push(new Uint8Array(size));
    }
    this.weights = new Int32Array((SETS + 256) * INPUTS);
    this.weights.fill(Math.trunc((1 << 16) / 9));
    for (let i = 0; i < this.matchProb.length; i++) {
      this.matchProb[i] = 65535 - Math.trunc(65535 / (i + 2));
    }
    this.contexts();
  }

  begin(): void {
    this.undo = 0;
    this.undoMatches = 0;
    this.saved[0] = this.c0;
    this.saved[1] = this.c4;
    this.saved[2] = this.c8;
    this.saved[3] = this.word;
    this.saved[4] = this.lastWord;
    this.saved[5] = this.pos;
    this.saved[6] = this.matchPtr;
    this.saved[7] = this.matchLen;
    this.savedWeights = this.weights.slice();
    this.savedMatch = this.matchProb.slice();
  }

  end(): void {
    for (let i = this.undo - 1; i >= 0; i--) {
      const where = this.undoSlot[i];
      const order = where >>> 24;
      const index = where & 0xffffff;
      this.prob[order][index] = (this.undoValue[i] >>> 8) & 0xffff;
      this.seen[order][index] = this.undoValue[i] & 0xff;
    }
    for (let i = this.undoMatches - 2; i >= 0; i -= 2) {
      this.matchAt[this.undoMatch[i]] = this.undoMatch[i + 1];
    }
    this.undo = -1;
    this.c0 = this.saved[0];
    this.c4 = this.saved[1];
    this.c8 = this.saved[2];
    this.word = this.saved[3];
    this.lastWord = this.saved[4];
    this.pos = this.saved[5];
    this.matchPtr = this.saved[6];
    this.matchLen = this.saved[7];
    this.weights.set(this.savedWeights);
    this.matchProb.set(this.savedMatch);
    this.contexts();
  }

  private remember(order: number, index: number): void {
    if (this.undo < 0) {
      return;
    }
    if (this.undo === this.undoSlot.length) {
      const nextSlot = new Int32Array(this.undo * 2);
      nextSlot.set(this.undoSlot);
      this.undoSlot = nextSlot;
      const nextVal = new Int32Array(this.undo * 2);
      nextVal.set(this.undoValue);
      this.undoValue = nextVal;
    }
    this.undoSlot[this.undo] = (order << 24) | index;
    this.undoValue[this.undo++] = (this.prob[order][index] << 8) | this.seen[order][index];
  }

  private contexts(): void {
    this.hash[0] = mix(1, this.c4 & 0xff);
    this.hash[1] = mix(2, this.c4 & 0xffff);
    this.hash[2] = mix(3, this.c4 & 0xffffff);
    this.hash[3] = mix(4, this.c4);
    this.hash[4] = mix(mix(6, this.c4), this.c8 & 0xffff);
    this.hash[5] = mix(mix(8, this.c4), this.c8);
    this.hash[6] = mix(9, this.word);
    this.hash[7] = mix(mix(10, this.word), this.lastWord);
    this.hash[8] = mix(11, 0);
  }

  private bitsDone(): number {
    return 31 - Math.clz32(this.c0);
  }

  predict(): number {
    let known = 0;
    for (let i = 0; i < ORDERS; i++) {
      const h = mix(this.hash[i], this.c0);
      const index = h >>> (32 - BITS[i]);
      const mark = (h << 4) & 0xf0;
      this.slot[i] = index;
      this.check[i] = mark;
      const s = this.seen[i][index];
      if ((s & 0xf0) !== mark || (s & 15) === 0) {
        this.input[2 * i] = 0;
        this.input[2 * i + 1] = 0;
      } else {
        const p = this.prob[i][index];
        const n = s & 15;
        const st = STRETCH[p >>> 4];
        this.input[2 * i] = st;
        this.input[2 * i + 1] = ((p - 32768) * n) >> 10;
        if (i < 8) {
          known++;
        }
      }
    }
    const mi = ORDERS * 2;
    if (this.matchLen > 0) {
      const bd = this.bitsDone();
      const hb = this.history[this.matchPtr];
      this.matchBit = (hb >>> (7 - bd)) & 1;
      if (((hb | 256) >>> (8 - bd)) !== this.c0) {
        this.matchLen = 0;
      }
    }
    if (this.matchLen > 0) {
      const st = STRETCH[this.matchProb[Math.min(this.matchLen, 63)] >>> 4];
      this.input[mi] = this.matchBit === 1 ? st : -st;
    } else {
      this.input[mi] = 0;
    }
    this.input[mi + 1] = 256;

    this.weightSet = known * INPUTS;
    this.weightSet2 = (SETS + this.c0) * INPUTS;
    let a = 0;
    let b = 0;
    for (let i = 0; i < INPUTS; i++) {
      const inp = this.input[i];
      a += inp * this.weights[this.weightSet + i];
      b += inp * this.weights[this.weightSet2 + i];
    }
    this.mixed1 = clamp(Math.floor(a / 65536));
    this.mixed2 = clamp(Math.floor(b / 65536));
    this.mixed = clamp((this.mixed1 + this.mixed2) >> 1);
    const p = squash16(this.mixed);
    return p < 24 ? 24 : p > 65535 - 24 ? 65535 - 24 : p;
  }

  update(bit: number): void {
    const error1 = Math.imul((bit << 12) - squash(this.mixed1), 10);
    const error2 = Math.imul((bit << 12) - squash(this.mixed2), 12);
    for (let i = 0; i < INPUTS; i++) {
      const inp = this.input[i];
      this.weights[this.weightSet + i] = (this.weights[this.weightSet + i] + ((Math.imul(inp, error1) + 0x8000) >> 16)) | 0;
      this.weights[this.weightSet2 + i] = (this.weights[this.weightSet2 + i] + ((Math.imul(inp, error2) + 0x8000) >> 16)) | 0;
    }
    const target = bit === 1 ? 65535 : 0;
    for (let i = 0; i < ORDERS; i++) {
      const index = this.slot[i];
      this.remember(i, index);
      const s = this.seen[i][index];
      const mark = this.check[i];
      let n: number;
      let p: number;
      if ((s & 0xf0) !== mark || (s & 15) === 0) {
        n = 0;
        p = 32768;
      } else {
        n = s & 15;
        p = this.prob[i][index];
      }
      p = (p + Math.floor(((target - p) * RATE[n]) / 65536)) & 0xffff;
      this.prob[i][index] = p;
      const limit = i < 2 ? MAX_COUNT : MAX_COUNT - 3;
      this.seen[i][index] = mark | (n < limit ? n + 1 : n);
    }
    if (this.matchLen > 0) {
      const k = Math.min(this.matchLen, 63);
      let p = this.matchProb[k];
      p = (p + ((this.matchBit === bit ? 65535 - p : -p) >> 6)) & 0xffff;
      this.matchProb[k] = p;
      if (this.matchBit !== bit) {
        this.matchLen = 0;
      }
    }
    this.c0 = (this.c0 << 1) | bit;
    if (this.c0 >= 256) {
      this.byteDone(this.c0 & 0xff);
      this.c0 = 1;
    }
  }

  private byteDone(c: number): void {
    this.history[this.pos & HISTORY_MASK] = c;
    this.pos++;
    this.c8 = ((this.c8 << 8) | (this.c4 >>> 24)) | 0;
    this.c4 = ((this.c4 << 8) | c) | 0;
    if ((c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c >= 128) {
      this.word = mix(this.word, c >= 65 && c <= 90 ? c + 32 : c) | 1;
    } else if (this.word !== 0) {
      this.lastWord = this.word;
      this.word = 0;
    }
    if (this.matchLen > 0) {
      this.matchLen++;
      this.matchPtr = (this.matchPtr + 1) & HISTORY_MASK;
    }
    if (this.pos >= MIN_MATCH) {
      const h = mix(this.c4, this.c8 & 0xff) >>> (32 - MATCH_BITS);
      if (this.matchLen === 0) {
        const candidate = this.matchAt[h];
        if (candidate > 0) {
          let len = 0;
          while (
            len < 62
            && candidate - 1 - len >= 0
            && this.history[(candidate - 1 - len) & HISTORY_MASK] === this.history[(this.pos - 1 - len) & HISTORY_MASK]
          ) {
            len++;
          }
          if (len >= MIN_MATCH) {
            this.matchLen = len;
            this.matchPtr = candidate & HISTORY_MASK;
          }
        }
      }
      if (this.undo >= 0) {
        if (this.undoMatches + 2 > this.undoMatch.length) {
          const next = new Int32Array(this.undoMatch.length * 2);
          next.set(this.undoMatch);
          this.undoMatch = next;
        }
        this.undoMatch[this.undoMatches++] = h;
        this.undoMatch[this.undoMatches++] = this.matchAt[h];
      }
      this.matchAt[h] = this.pos;
    }
    this.contexts();
  }
}

let cachedModel: PackModel | undefined;

function getModel(): PackModel {
  if (!cachedModel) {
    const m = new PackModel();
    const sample = getSpiderPackSample();
    for (let s = 0; s < sample.length; s++) {
      const c = sample[s];
      for (let i = 7; i >= 0; i--) {
        m.predict();
        m.update((c >>> i) & 1);
      }
    }
    cachedModel = m;
  }
  return cachedModel;
}

export function warmUpSpiderPack(): void {
  getModel();
}

export function spiderPack(body: Uint8Array): Uint8Array | undefined {
  if (!body || body.length === 0 || body.length > SPIDER_PACK_MAX_BODY) {
    return undefined;
  }
  try {
    const out: number[] = [VERSION];
    let n = body.length;
    while (n >= 0x80) {
      out.push((n & 0x7f) | 0x80);
      n >>>= 7;
    }
    out.push(n);

    const m = getModel();
    m.begin();
    try {
      let x1 = 0;
      let x2 = -1;
      for (let idx = 0; idx < body.length; idx++) {
        const c = body[idx];
        for (let i = 7; i >= 0; i--) {
          const bit = (c >>> i) & 1;
          const mid = split(x1, x2, m.predict());
          if (bit === 1) {
            x2 = mid;
          } else {
            x1 = (mid + 1) | 0;
          }
          m.update(bit);
          while (((x1 ^ x2) & 0xff000000) === 0) {
            out.push((x2 >>> 24) & 0xff);
            x1 = (x1 << 8) | 0;
            x2 = ((x2 << 8) | 255) | 0;
          }
        }
      }
      // finish()
      const lo = BigInt(x1 >>> 0);
      const hi = BigInt(x2 >>> 0);
      for (let bytes = 0; bytes <= 4; bytes++) {
        const step = 1n << BigInt(8 * (4 - bytes));
        const v = ((lo + step - 1n) / step) * step;
        if (v <= hi) {
          for (let i = 0; i < bytes; i++) {
            out.push(Number((v >> BigInt(24 - 8 * i)) & 0xffn));
          }
          break;
        }
      }
    } finally {
      m.end();
    }

    let end = out.length;
    while (end > 2 && out[end - 1] === 0) {
      end--;
    }
    const packed = new Uint8Array(out.slice(0, end));
    const check = spiderUnpack(packed, SPIDER_PACK_MAX_BODY);
    if (!check || check.length !== body.length) {
      return undefined;
    }
    for (let i = 0; i < body.length; i++) {
      if (check[i] !== body[i]) {
        return undefined;
      }
    }
    return packed;
  } catch {
    return undefined;
  }
}

export function spiderUnpack(packed: Uint8Array, max: number): Uint8Array | undefined {
  if (!packed || packed.length < 2 || packed[0] !== VERSION) {
    return undefined;
  }
  let at = 1;
  let length = 0;
  let shift = 0;
  while (true) {
    if (at >= packed.length || shift > 21) {
      return undefined;
    }
    const b = packed[at++];
    length |= (b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) === 0) {
      break;
    }
  }
  if (length <= 0 || length > Math.min(max, SPIDER_PACK_MAX_BODY)) {
    return undefined;
  }
  const out = new Uint8Array(length);
  const m = getModel();
  m.begin();
  try {
    let x1 = 0;
    let x2 = -1;
    let x = 0;
    const next = () => (at < packed.length ? packed[at++] : 0);
    for (let i = 0; i < 4; i++) {
      x = ((x << 8) | next()) | 0;
    }
    for (let idx = 0; idx < length; idx++) {
      let c = 0;
      for (let i = 0; i < 8; i++) {
        const mid = split(x1, x2, m.predict());
        const bit = (x >>> 0) <= (mid >>> 0) ? 1 : 0;
        if (bit === 1) {
          x2 = mid;
        } else {
          x1 = (mid + 1) | 0;
        }
        m.update(bit);
        c = (c << 1) | bit;
        while (((x1 ^ x2) & 0xff000000) === 0) {
          x1 = (x1 << 8) | 0;
          x2 = ((x2 << 8) | 255) | 0;
          x = ((x << 8) | next()) | 0;
        }
      }
      out[idx] = c;
    }
  } finally {
    m.end();
  }
  return out;
}
