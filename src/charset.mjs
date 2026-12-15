// 纯叶子模块：UTF-16 码元字符集代数（区间表）。零内部 import。
//
// 字符集表示：[[lo, hi], ...] 的已排序、互不相交、互不相邻的闭区间数组，定义域 [0, 0xFFFF]。
// 这里只处理「非 unicode 模式」（无 u 标志）的 JS 语义：一个字符 = 一个 UTF-16 码元。
// 大小写折叠按规范的非 unicode Canonicalize（toUpperCase，单码元，非 ASCII 不折回 ASCII），
// 由 scripts/crosscheck.mjs 用真实 RegExp 引擎在全部 65536 个码元上逐点对账。

export const MAX_CODE = 0xFFFF;

export function csNormalize(ranges) {
  const list = [];
  for (const [lo, hi] of ranges) {
    const a = Math.max(0, lo);
    const b = Math.min(MAX_CODE, hi);
    if (a <= b) list.push([a, b]);
  }
  list.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const out = [];
  for (const [lo, hi] of list) {
    const last = out[out.length - 1];
    if (last && lo <= last[1] + 1) {
      if (hi > last[1]) last[1] = hi;
    } else {
      out.push([lo, hi]);
    }
  }
  return out;
}

export function csEmpty() {
  return [];
}

export function csSingleton(c) {
  return c < 0 || c > MAX_CODE ? [] : [[c, c]];
}

export function csRange(lo, hi) {
  return lo <= hi ? csNormalize([[lo, hi]]) : [];
}

export function csUnion(a, b) {
  if (a.length === 0) return b.map((x) => [x[0], x[1]]);
  if (b.length === 0) return a.map((x) => [x[0], x[1]]);
  return csNormalize([...a, ...b]);
}

export function csIntersect(a, b) {
  const out = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const lo = Math.max(a[i][0], b[j][0]);
    const hi = Math.min(a[i][1], b[j][1]);
    if (lo <= hi) out.push([lo, hi]);
    if (a[i][1] < b[j][1]) i += 1;
    else j += 1;
  }
  return out;
}

export function csComplement(a) {
  const out = [];
  let cur = 0;
  for (const [lo, hi] of a) {
    if (lo > cur) out.push([cur, lo - 1]);
    cur = hi + 1;
  }
  if (cur <= MAX_CODE) out.push([cur, MAX_CODE]);
  return out;
}

export function csContains(cs, c) {
  let lo = 0;
  let hi = cs.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (c < cs[mid][0]) hi = mid - 1;
    else if (c > cs[mid][1]) lo = mid + 1;
    else return true;
  }
  return false;
}

export function csIsEmpty(cs) {
  return cs.length === 0;
}

export function csSize(cs) {
  let n = 0;
  for (const [lo, hi] of cs) n += hi - lo + 1;
  return n;
}

export function csEquals(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i][0] !== b[i][0] || a[i][1] !== b[i][1]) return false;
  return true;
}

// ── 大小写折叠（非 unicode Canonicalize）────────────────────────
// 规范（ECMA-262 Canonicalize，非 unicode 模式）：
//   u = ch.toUpperCase()；若 u 不是单个码元 → 返回 ch；
//   若 ch ≥ 128 且 u 的码元 < 128 → 返回 ch（不把非 ASCII 折回 ASCII）；
//   否则返回 u。
// 实测：/k/i 不匹配 U+212A（Kelvin），/s/i 不匹配 U+017F（ſ），/é/i 匹配 É。
let CANON = null;

export function canonTable() {
  if (CANON) return CANON;
  const t = new Uint16Array(MAX_CODE + 1);
  for (let c = 0; c <= MAX_CODE; c += 1) {
    const ch = String.fromCharCode(c);
    const u = ch.toUpperCase();
    if (u.length !== 1) {
      t[c] = c;
      continue;
    }
    const uc = u.charCodeAt(0);
    t[c] = c >= 128 && uc < 128 ? c : uc;
  }
  CANON = t;
  return t;
}

export function canonicalCode(c) {
  return canonTable()[c];
}

// fold(S) = { c : Canonicalize(c) ∈ Canonicalize(S) }
export function csFold(cs) {
  if (cs.length === 0) return [];
  const table = canonTable();
  const inImage = new Uint8Array(MAX_CODE + 1);
  for (const [lo, hi] of cs) {
    for (let c = lo; c <= hi; c += 1) inImage[table[c]] = 1;
  }
  const out = [];
  let start = -1;
  for (let c = 0; c <= MAX_CODE; c += 1) {
    const hit = inImage[table[c]] === 1;
    if (hit && start < 0) start = c;
    else if (!hit && start >= 0) { out.push([start, c - 1]); start = -1; }
  }
  if (start >= 0) out.push([start, MAX_CODE]);
  return out;
}

// ── 常量字符集（非 unicode 模式，实测对齐 V8）────────────────────
export const CS_ALL = Object.freeze([[0, MAX_CODE]]);
export const CS_DIGIT = Object.freeze([[0x30, 0x39]]);
export const CS_WORD = Object.freeze([[0x30, 0x39], [0x41, 0x5A], [0x5F, 0x5F], [0x61, 0x7A]]);
export const CS_SPACE = Object.freeze([
  [0x09, 0x0D], [0x20, 0x20], [0xA0, 0xA0], [0x1680, 0x1680], [0x2000, 0x200A],
  [0x2028, 0x2029], [0x202F, 0x202F], [0x205F, 0x205F], [0x3000, 0x3000], [0xFEFF, 0xFEFF],
]);
export const CS_DOT = Object.freeze([[0x00, 0x09], [0x0B, 0x0C], [0x0E, 0x2027], [0x202A, MAX_CODE]]);

// ── 代表字符与显示 ──────────────────────────────────────────────
// 最短反例串里每个字符类取一个代表字符：优先可读的 ASCII（小写字母、数字、常见符号），
// 让见证串像人写的（"abc" 而不是 "\u0000\u0001"）。代表字符只用于展示与真实引擎复现；
// 同一个类里任何码元对策略里所有模式的行为完全一致（字母表划分保证）。
const PREF = 'abcdefghijklmnopqrstuvwxyz0123456789_-./:@ABCDEFGHIJKLMNOPQRSTUVWXYZ';

export function representative(cs) {
  if (cs.length === 0) throw new Error('空字符集没有代表字符');
  for (const ch of PREF) {
    const c = ch.charCodeAt(0);
    if (csContains(cs, c)) return c;
  }
  for (let c = 0x21; c <= 0x7E; c += 1) if (csContains(cs, c)) return c;
  if (csContains(cs, 0x20)) return 0x20;
  return cs[0][0];
}

export function displayChar(c) {
  if (c === 0x22) return '\\"';
  if (c === 0x5C) return '\\\\';
  if (c >= 0x20 && c <= 0x7E) return String.fromCharCode(c);
  return `\\u${c.toString(16).padStart(4, '0')}`;
}

export function displayString(str) {
  let out = '"';
  for (let i = 0; i < str.length; i += 1) out += displayChar(str.charCodeAt(i));
  return `${out}"`;
}

// 把字符集写成可读的区间表（用于 explain / 调试输出）。
export function csToString(cs) {
  if (cs.length === 0) return '∅';
  return cs.map(([lo, hi]) => (lo === hi ? displayChar(lo) : `${displayChar(lo)}-${displayChar(hi)}`)).join(' ');
}
