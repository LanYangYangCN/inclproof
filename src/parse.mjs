// L1：正则解析器 —— 把「可证明片段」内的模式解析成 AST；片段外抛 UnsupportedError（→ opaque）。
//
// 可证明片段（非 unicode 模式，无 u 标志）：
//   · 字面量、`.`（含 s 标志）、转义 \d \D \w \W \s \S \n \r \t \f \v \0 \xHH \uHHHH、标点恒等转义
//   · 字符类 [...] / [^...]（区间、类转义、Annex B 的 `[\d-a]` 口径）
//   · 分组 (...) / (?:...) / (?<name>...)、交替 |（含空分支）、量词 * + ? {n} {n,} {n,m}（含惰性后缀）
//   · 标志 i（按非 unicode Canonicalize 折叠）、s（dotAll）
//   · 锚点 ^ / $ 只允许出现在整个模式的首 / 尾，且模式顶层不能是交替（`^a|b$` 语义不同 → opaque）
//
// 片段外（语法合法但拒绝判定 → opaque，IP150）：
//   反向引用 \1 \k<name>、前后瞻 (?= (?! (?<= (?<!、内联修饰 (?i:、词边界 \b \B、
//   控制转义 \c、Unicode 属性 \p \P、\u{...}、旧式八进制、未知字母恒等转义（\a \q \e …）、
//   不支持的标志（m u y g d v）、量词上界 > 32、锚点出现在中间 / 顶层交替带锚点。
//
// 语法本身不合法（RegExp 构造抛错）→ PolicyError（CLI 退出 2），不是 opaque：
//   写错的正则和「写对了但超出片段」是两件事，不能折叠（铁律 141）。

import { PolicyError, UnsupportedError } from './errors.mjs';
import * as CS from './charset.mjs';

export const MAX_REPEAT = 32;
export const SUPPORTED_FLAGS = ['i', 's'];

export function parseRegex(source, flags = '') {
  if (typeof source !== 'string') throw new PolicyError('pattern 必须是字符串');
  if (typeof flags !== 'string') throw new PolicyError('flags 必须是字符串');
  // 1. 先用真实引擎校验语法 / 标志（不合法 → PolicyError，不是 opaque）
  try {
    new RegExp(source, flags); // eslint-disable-line no-new
  } catch (e) {
    throw new PolicyError(`正则语法不合法 /${source}/${flags}：${e.message}`);
  }
  // 2. 片段外标志 → opaque
  for (const f of flags) {
    if (!SUPPORTED_FLAGS.includes(f)) throw new UnsupportedError(`flag:${f}`);
  }
  const ignoreCase = flags.includes('i');
  const dotAll = flags.includes('s');

  // 3. 剥掉整个模式首 / 尾的锚点（中间锚点交给解析器报 opaque）
  let src = source;
  let anchoredStart = false;
  let anchoredEnd = false;
  if (src.startsWith('^')) {
    anchoredStart = true;
    src = src.slice(1);
  }
  if (src.endsWith('$') && !isEscapedAt(src, src.length - 1)) {
    anchoredEnd = true;
    src = src.slice(0, -1);
  }

  const p = new Parser(src, { ignoreCase, dotAll });
  const ast = p.parseTop();
  if (!p.atEnd()) throw new UnsupportedError('trailing-input');
  // 只有**未加括号的顶层交替**才会让首尾锚点只作用于部分分支（^a|b$ ≡ (^a)|(b$)）；
  // 分组里的交替（^(?:cat|dog)$）锚点作用于整个分组，照常支持。
  if ((anchoredStart || anchoredEnd) && p.topLevelAlt) throw new UnsupportedError('anchors-with-alternation');
  return { ast, anchoredStart, anchoredEnd, ignoreCase, dotAll };
}

function isEscapedAt(s, idx) {
  let n = 0;
  for (let k = idx - 1; k >= 0 && s[k] === '\\'; k -= 1) n += 1;
  return n % 2 === 1;
}

class Parser {
  constructor(src, opts) {
    this.s = src;
    this.i = 0;
    this.ignoreCase = opts.ignoreCase;
    this.dotAll = opts.dotAll;
  }

  atEnd() {
    return this.i >= this.s.length;
  }

  peek() {
    return this.s[this.i];
  }

  foldSet(set) {
    return this.ignoreCase ? CS.csFold(set) : set;
  }

  literalSet(code) {
    return this.foldSet(CS.csSingleton(code));
  }

  parseAlt() {
    const options = [this.parseSeq()];
    while (this.peek() === '|') {
      this.i += 1;
      options.push(this.parseSeq());
    }
    if (options.length === 1) return options[0];
    return { type: 'alt', options };
  }

  // 只有顶层调用才记录 topLevelAlt（分组里的交替不影响锚点作用域）。
  parseTop() {
    const options = [this.parseSeq()];
    while (this.peek() === '|') {
      this.i += 1;
      options.push(this.parseSeq());
    }
    this.topLevelAlt = options.length > 1;
    if (options.length === 1) return options[0];
    return { type: 'alt', options };
  }

  parseSeq() {
    const items = [];
    while (!this.atEnd() && this.peek() !== '|' && this.peek() !== ')') {
      items.push(this.parseTerm());
    }
    if (items.length === 0) return { type: 'empty' };
    if (items.length === 1) return items[0];
    return { type: 'seq', items };
  }

  parseTerm() {
    const atom = this.parseAtom();
    return this.parseQuantifier(atom);
  }

  parseQuantifier(atom) {
    const c = this.peek();
    let min;
    let max;
    if (c === '*') { min = 0; max = null; this.i += 1; }
    else if (c === '+') { min = 1; max = null; this.i += 1; }
    else if (c === '?') { min = 0; max = 1; this.i += 1; }
    else if (c === '{') {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(this.s.slice(this.i));
      if (!m) return atom; // Annex B：不是合法量词的 `{` 是字面量（a{ / a{x} / a{1,）
      min = Number(m[1]);
      // m[2] === undefined → {n}；'' → {n,}（无上界）；数字串 → {n,m}
      max = m[2] === undefined ? min : (m[2] === '' ? null : Number(m[2]));
      if (max !== null && max < min) throw new PolicyError(`量词上界小于下界：{${min},${max}}`);
      this.i += m[0].length;
    } else {
      return atom;
    }
    if (this.peek() === '?') this.i += 1; // 惰性后缀：匹配语言与贪婪相同
    if (min > MAX_REPEAT || (max !== null && max > MAX_REPEAT)) throw new UnsupportedError('repeat-bound');
    if (min === 1 && max === 1) return atom;
    return { type: 'repeat', node: atom, min, max };
  }

  parseAtom() {
    const c = this.peek();
    if (c === '(') return this.parseGroup();
    if (c === '[') return { type: 'char', set: this.parseClass() };
    if (c === '.') {
      this.i += 1;
      return { type: 'char', set: this.dotAll ? CS.CS_ALL : CS.CS_DOT };
    }
    if (c === '\\') {
      this.i += 1;
      const esc = this.parseEscape(false);
      return { type: 'char', set: this.foldSet(esc.set) };
    }
    if (c === '^' || c === '$') throw new UnsupportedError('anchor-in-middle');
    if (c === '*' || c === '+' || c === '?') throw new UnsupportedError('quantifier-without-atom');
    if (c === ')') throw new UnsupportedError('unbalanced-group');
    this.i += 1;
    return { type: 'char', set: this.literalSet(c.charCodeAt(0)) };
  }

  parseGroup() {
    if (this.s.startsWith('(?:', this.i)) {
      this.i += 3;
      return this.finishGroup();
    }
    if (this.s.startsWith('(?<', this.i) && this.s[this.i + 3] !== '=' && this.s[this.i + 3] !== '!') {
      const close = this.s.indexOf('>', this.i + 3);
      if (close < 0) throw new UnsupportedError('named-group');
      this.i = close + 1;
      return this.finishGroup();
    }
    if (this.s.startsWith('(?', this.i)) throw new UnsupportedError('lookaround-or-modifier');
    this.i += 1;
    return this.finishGroup();
  }

  finishGroup() {
    const inner = this.parseAlt();
    if (this.peek() !== ')') throw new UnsupportedError('unbalanced-group');
    this.i += 1;
    return inner;
  }

  // 返回 { set, single }：single 是该原子为「单个码元」时的码元值，否则 null（类转义 / 多码元集合）。
  parseEscape(inClass) {
    if (this.atEnd()) throw new PolicyError('模式以孤立反斜杠结尾');
    const ch = this.s[this.i];
    this.i += 1;
    const raw = (code) => ({ set: CS.csSingleton(code), single: code });
    switch (ch) {
      case 'd': return { set: CS.CS_DIGIT, single: null };
      case 'D': return { set: CS.csComplement(CS.CS_DIGIT), single: null };
      case 'w': return { set: CS.CS_WORD, single: null };
      case 'W': return { set: CS.csComplement(CS.CS_WORD), single: null };
      case 's': return { set: CS.CS_SPACE, single: null };
      case 'S': return { set: CS.csComplement(CS.CS_SPACE), single: null };
      case 'n': return raw(0x0A);
      case 'r': return raw(0x0D);
      case 't': return raw(0x09);
      case 'f': return raw(0x0C);
      case 'v': return raw(0x0B);
      case '0': {
        const nx = this.s[this.i];
        if (nx !== undefined && nx >= '0' && nx <= '9') throw new UnsupportedError('legacy-octal');
        return raw(0x00);
      }
      case 'x': {
        const h = this.s.slice(this.i, this.i + 2);
        if (!/^[0-9a-fA-F]{2}$/.test(h)) throw new UnsupportedError('bad-hex-escape');
        this.i += 2;
        return raw(parseInt(h, 16));
      }
      case 'u': {
        if (this.s[this.i] === '{') throw new UnsupportedError('unicode-code-point-escape');
        const h = this.s.slice(this.i, this.i + 4);
        if (!/^[0-9a-fA-F]{4}$/.test(h)) throw new UnsupportedError('bad-unicode-escape');
        this.i += 4;
        return raw(parseInt(h, 16));
      }
      case 'b':
        if (inClass) return raw(0x08);
        throw new UnsupportedError('word-boundary');
      case 'B':
        throw new UnsupportedError('word-boundary');
      case 'c':
        throw new UnsupportedError('control-escape');
      case 'p':
      case 'P':
        throw new UnsupportedError('unicode-property');
      case 'k':
        throw new UnsupportedError('named-backreference');
      default:
        break;
    }
    if (ch >= '1' && ch <= '9') throw new UnsupportedError('backreference-or-octal');
    if (/[A-Za-z]/.test(ch)) throw new UnsupportedError(`identity-escape:\\${ch}`);
    return raw(ch.charCodeAt(0));
  }

  parseClassAtom() {
    const c = this.peek();
    if (c === '\\') {
      this.i += 1;
      return this.parseEscape(true);
    }
    this.i += 1;
    const code = c.charCodeAt(0);
    return { set: CS.csSingleton(code), single: code };
  }

  parseClass() {
    this.i += 1; // '['
    let negate = false;
    if (this.peek() === '^') {
      negate = true;
      this.i += 1;
    }
    let set = CS.csEmpty();
    for (;;) {
      if (this.atEnd()) throw new PolicyError('字符类未闭合');
      if (this.peek() === ']') {
        this.i += 1;
        break;
      }
      const atom = this.parseClassAtom();
      const next = this.s[this.i + 1];
      if (this.peek() === '-' && next !== undefined && next !== ']') {
        if (atom.single !== null) {
          this.i += 1; // '-'
          const hi = this.parseClassAtom();
          if (hi.single !== null) {
            if (atom.single > hi.single) throw new PolicyError(`字符类区间倒置：${atom.single}-${hi.single}`);
            set = CS.csUnion(set, CS.csRange(atom.single, hi.single));
          } else {
            // Annex B：`[a-\d]` 实测解析为 'a'、'-'、\d
            set = CS.csUnion(set, atom.set);
            set = CS.csUnion(set, CS.csSingleton(0x2D));
            set = CS.csUnion(set, hi.set);
          }
        } else {
          // Annex B：`[\d-a]` 实测解析为 \d、'-'、'a'
          set = CS.csUnion(set, atom.set);
          set = CS.csUnion(set, CS.csSingleton(0x2D));
          this.i += 1; // '-'
        }
      } else {
        set = CS.csUnion(set, atom.set);
      }
    }
    if (negate) set = CS.csComplement(set);
    return this.foldSet(set);
  }
}
