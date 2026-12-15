// L2：自动机 —— 字符类字母表划分、Thompson NFA、惰性子集构造 DFA、乘积 BFS 最短反例串。
//
// ── 字母表划分（alphabet partition）──────────────────────────────
// 所有模式里出现过的字符集边界把 [0, 0xFFFF] 切成互不相交的类；同一类里的任意码元对策略里
// 每个模式的行为完全一致（构造保证）。于是 NFA/DFA 只需在「类」上走，最短反例串按类序 BFS
// 逐层展开，第一次命中的目标状态就是**最短**反例（长度 = 字符数），代表字符只用于展示与复现。
//
// ── 这里不调用 RegExp ─────────────────────────────────────────────
// 本模块（以及 proof.mjs）是纯结构层：只读 AST 与字符集代数。真实引擎的复现在 witness.mjs（L3），
// 两者独立，由 audit.mjs 交叉核对。

import { BudgetExceeded } from './errors.mjs';
import { CS_ALL, csContains, representative } from './charset.mjs';

export const MAX_NFA_STATES = 4096;
export const MAX_PRODUCT_STATES = 20000;

// 把「模式语言」（re.test 的语义：不加锚点时是 Σ*·L·Σ*）展开成完整 AST。
export function fullAst(parsed) {
  const anyStar = { type: 'repeat', node: { type: 'char', set: CS_ALL }, min: 0, max: null };
  const items = [];
  if (!parsed.anchoredStart) items.push(anyStar);
  items.push(parsed.ast);
  if (!parsed.anchoredEnd) items.push(anyStar);
  if (items.length === 1) return items[0];
  return { type: 'seq', items };
}

export function buildAlphabet(asts) {
  const bounds = new Set([0, 0x10000]);
  const sets = [];
  const seen = new Set();
  const visit = (node) => {
    if (!node) return;
    if (node.type === 'char') {
      if (!seen.has(node.set)) {
        seen.add(node.set);
        sets.push(node.set);
        for (const [lo, hi] of node.set) {
          bounds.add(lo);
          bounds.add(hi + 1);
        }
      }
    } else if (node.type === 'seq') {
      for (const item of node.items) visit(item);
    } else if (node.type === 'alt') {
      for (const opt of node.options) visit(opt);
    } else if (node.type === 'repeat') {
      visit(node.node);
    }
  };
  if (!seen.has(CS_ALL)) {
    seen.add(CS_ALL);
    sets.push(CS_ALL);
  }
  for (const ast of asts) visit(ast);
  const sorted = [...bounds].sort((a, b) => a - b);
  const classes = [];
  for (let k = 0; k + 1 < sorted.length; k += 1) {
    const lo = sorted[k];
    const hi = sorted[k + 1] - 1;
    if (lo <= hi) classes.push({ lo, hi, rep: representative([[lo, hi]]) });
  }
  const membership = new Map();
  for (const set of sets) {
    const arr = new Uint8Array(classes.length);
    for (let k = 0; k < classes.length; k += 1) if (csContains(set, classes[k].lo)) arr[k] = 1;
    membership.set(set, arr);
  }
  return { classes, count: classes.length, membership };
}

class NfaBuilder {
  constructor(alphabet, maxStates = MAX_NFA_STATES) {
    this.alphabet = alphabet;
    this.max = maxStates;
    this.eps = [];
    this.trans = [];
    this.n = 0;
  }

  newState() {
    if (this.n >= this.max) throw new BudgetExceeded(`NFA 状态数超过上限 ${this.max}`);
    this.eps.push([]);
    this.trans.push([]);
    return this.n++;
  }

  buildEmpty() {
    const s = this.newState();
    const e = this.newState();
    this.eps[s].push(e);
    return { s, e };
  }

  buildStar(inner) {
    const s = this.newState();
    const e = this.newState();
    const f = this.build(inner);
    this.eps[s].push(f.s);
    this.eps[s].push(e);
    this.eps[f.e].push(f.s);
    this.eps[f.e].push(e);
    return { s, e };
  }

  buildRepeat(node) {
    const { node: inner, min, max } = node;
    let start = null;
    let end = null;
    const link = (f) => {
      if (start === null) { start = f.s; end = f.e; } else { this.eps[end].push(f.s); end = f.e; }
    };
    for (let k = 0; k < min; k += 1) link(this.build(inner));
    if (max === null) {
      link(this.buildStar(inner));
      return { s: start, e: end };
    }
    if (max === min) {
      return start === null ? this.buildEmpty() : { s: start, e: end };
    }
    // min < max：尾部接 (max - min) 个可选副本，每个副本都可以直接跳到汇合点
    const tail = this.newState();
    if (start === null) start = this.newState();
    const head = end === null ? start : end;
    this.eps[head].push(tail);
    let cur = head;
    for (let k = min; k < max; k += 1) {
      const f = this.build(inner);
      this.eps[cur].push(f.s);
      this.eps[f.e].push(tail);
      cur = f.e;
    }
    return { s: start, e: tail };
  }

  build(node) {
    switch (node.type) {
      case 'empty':
        return this.buildEmpty();
      case 'char': {
        const mask = this.alphabet.membership.get(node.set);
        if (!mask) throw new Error('内部错误：字符集没有进入字母表划分');
        const s = this.newState();
        const e = this.newState();
        this.trans[s].push({ to: e, mask });
        return { s, e };
      }
      case 'seq': {
        let frag = null;
        for (const item of node.items) {
          const f = this.build(item);
          if (frag === null) frag = f;
          else { this.eps[frag.e].push(f.s); frag = { s: frag.s, e: f.e }; }
        }
        return frag === null ? this.buildEmpty() : frag;
      }
      case 'alt': {
        const s = this.newState();
        const e = this.newState();
        for (const opt of node.options) {
          const f = this.build(opt);
          this.eps[s].push(f.s);
          this.eps[f.e].push(e);
        }
        return { s, e };
      }
      case 'repeat':
        return this.buildRepeat(node);
      default:
        throw new Error(`内部错误：未知 AST 节点 ${node.type}`);
    }
  }

  snapshot(frag) {
    return { start: frag.s, accepts: [frag.e], eps: this.eps, trans: this.trans, n: this.n };
  }
}

export function compilePattern(parsed, alphabet) {
  const b = new NfaBuilder(alphabet);
  const frag = b.build(fullAst(parsed));
  return b.snapshot(frag);
}

export function emptyNfa() {
  return { start: 0, accepts: [], eps: [[]], trans: [[]], n: 1 };
}

// 多个 NFA 取并集：复制状态并偏移，加一个新起点 ε 连到各起点。
export function unionNfas(nfas) {
  if (nfas.length === 0) return emptyNfa();
  if (nfas.length === 1) return nfas[0];
  let offset = 0;
  const eps = [];
  const trans = [];
  const accepts = [];
  const starts = [];
  for (const nfa of nfas) {
    for (let s = 0; s < nfa.n; s += 1) {
      eps.push(nfa.eps[s].map((t) => t + offset));
      trans.push(nfa.trans[s].map((e) => ({ to: e.to + offset, mask: e.mask })));
    }
    starts.push(nfa.start + offset);
    for (const a of nfa.accepts) accepts.push(a + offset);
    offset += nfa.n;
  }
  eps.push(starts.slice());
  trans.push([]);
  return { start: offset, accepts, eps, trans, n: offset + 1 };
}

export function makeDfa(nfa, alphabet) {
  const { eps, trans } = nfa;
  const acceptSet = new Set(nfa.accepts);
  const intern = new Map();
  const dead = { key: '', states: [], accept: false };
  intern.set('', dead);

  const closure = (list) => {
    const seen = new Set();
    const stack = [...list];
    while (stack.length > 0) {
      const s = stack.pop();
      if (seen.has(s)) continue;
      seen.add(s);
      for (const t of eps[s]) if (!seen.has(t)) stack.push(t);
    }
    return [...seen].sort((a, b) => a - b);
  };

  const internState = (states) => {
    if (states.length === 0) return dead;
    const key = states.join(',');
    let st = intern.get(key);
    if (!st) {
      st = { key, states, accept: states.some((s) => acceptSet.has(s)) };
      intern.set(key, st);
    }
    return st;
  };

  const start = internState(closure([nfa.start]));
  const moveCache = new Map();

  const move = (state, k) => {
    if (state.key === '') return dead;
    const ck = `${state.key}|${k}`;
    const cached = moveCache.get(ck);
    if (cached !== undefined) return cached;
    const targets = [];
    for (const s of state.states) {
      for (const e of trans[s]) if (e.mask[k]) targets.push(e.to);
    }
    const nxt = internState(targets.length > 0 ? closure(targets) : []);
    moveCache.set(ck, nxt);
    return nxt;
  };

  return { start, move, key: (st) => st.key, stateCount: () => intern.size - 1 };
}

function reconstruct(nodes, idx, alphabet) {
  const classes = [];
  for (let p = idx; p > 0; p = nodes[p].parent) classes.push(nodes[p].cls);
  classes.reverse();
  return { classes, word: classes.map((c) => String.fromCharCode(alphabet.classes[c].rep)).join(''), length: classes.length };
}

// 乘积自动机 BFS：
//   mode='diff'  → 找 A \ B 的最短串（A 接受且 B 不接受）
//   mode='inter' → 找 A ∩ B 的最短串（两者都接受）
// 邻居按字符类编号升序展开，BFS 逐层 → 第一次命中即最短（同长度时按类序取字典序最小）。
export function searchProduct(dfaA, dfaB, mode, alphabet, { maxStates = MAX_PRODUCT_STATES } = {}) {
  const C = alphabet.count;
  const goal = mode === 'inter' ? (a, b) => a.accept && b.accept : (a, b) => a.accept && !b.accept;
  const nodes = [{ a: dfaA.start, b: dfaB.start, parent: -1, cls: -1 }];
  if (goal(dfaA.start, dfaB.start)) return { found: true, word: '', length: 0, classes: [], explored: 1 };
  const visited = new Set([`${dfaA.key(dfaA.start)}#${dfaB.key(dfaB.start)}`]);
  let head = 0;
  while (head < nodes.length) {
    const cur = nodes[head];
    for (let k = 0; k < C; k += 1) {
      const na = dfaA.move(cur.a, k);
      const nb = dfaB.move(cur.b, k);
      const vk = `${dfaA.key(na)}#${dfaB.key(nb)}`;
      if (visited.has(vk)) continue;
      visited.add(vk);
      const idx = nodes.length;
      nodes.push({ a: na, b: nb, parent: head, cls: k });
      if (goal(na, nb)) {
        const r = reconstruct(nodes, idx, alphabet);
        return { found: true, ...r, explored: visited.size };
      }
      if (visited.size > maxStates) throw new BudgetExceeded(`乘积自动机状态数超过上限 ${maxStates}`);
    }
    head += 1;
  }
  return { found: false, word: null, length: -1, classes: null, explored: visited.size };
}

// 单个 DFA：最短接受串（语言是否为空）。语言为空时返回可达状态数作为证明证书。
export function shortestAccepted(dfa, alphabet, { maxStates = MAX_PRODUCT_STATES } = {}) {
  if (dfa.start.accept) return { nonempty: true, word: '', length: 0, classes: [], states: 1 };
  const nodes = [{ st: dfa.start, parent: -1, cls: -1 }];
  const visited = new Set([dfa.key(dfa.start)]);
  let head = 0;
  while (head < nodes.length) {
    const cur = nodes[head];
    for (let k = 0; k < alphabet.count; k += 1) {
      const ns = dfa.move(cur.st, k);
      if (ns.key === '') continue; // 死状态不可能接受
      const vk = dfa.key(ns);
      if (visited.has(vk)) continue;
      visited.add(vk);
      const idx = nodes.length;
      nodes.push({ st: ns, parent: head, cls: k });
      if (ns.accept) {
        const r = reconstruct(nodes, idx, alphabet);
        return { nonempty: true, ...r, states: visited.size };
      }
      if (visited.size > maxStates) throw new BudgetExceeded(`自动机状态数超过上限 ${maxStates}`);
    }
    head += 1;
  }
  return { nonempty: false, word: null, length: -1, classes: null, states: visited.size };
}

// Σ* \ L(B) 的最短串（找第一个「不接受」的可达 DFA 状态）。返回 found=false 表示 B 覆盖 Σ*。
export function shortestUncovered(dfa, alphabet, { maxStates = MAX_PRODUCT_STATES } = {}) {
  if (!dfa.start.accept) return { found: true, word: '', length: 0, classes: [], explored: 1 };
  const nodes = [{ st: dfa.start, parent: -1, cls: -1 }];
  const visited = new Set([dfa.key(dfa.start)]);
  let head = 0;
  while (head < nodes.length) {
    const cur = nodes[head];
    for (let k = 0; k < alphabet.count; k += 1) {
      const ns = dfa.move(cur.st, k);
      const vk = dfa.key(ns);
      if (visited.has(vk)) continue;
      visited.add(vk);
      const idx = nodes.length;
      nodes.push({ st: ns, parent: head, cls: k });
      if (!ns.accept) {
        const r = reconstruct(nodes, idx, alphabet);
        return { found: true, ...r, explored: visited.size };
      }
      if (visited.size > maxStates) throw new BudgetExceeded(`自动机状态数超过上限 ${maxStates}`);
    }
    head += 1;
  }
  return { found: false, word: null, length: -1, classes: null, explored: visited.size };
}

// 按长度从小到大枚举最多 limit 条接受串（最短优先，同长度按类序）。用于「覆盖」见证的抽样复核。
export function sampleAccepted(dfa, alphabet, { limit = 5, maxLen = 8, maxNodes = 2000 } = {}) {
  const out = [];
  let frontier = [{ st: dfa.start, word: '' }];
  let visitedNodes = 0;
  for (let depth = 0; depth <= maxLen && frontier.length > 0 && out.length < limit; depth += 1) {
    const next = [];
    for (const item of frontier) {
      visitedNodes += 1;
      if (visitedNodes > maxNodes) break;
      if (item.st.accept && out.length < limit) out.push(item.word);
      if (depth < maxLen) {
        for (let k = 0; k < alphabet.count; k += 1) {
          const ns = dfa.move(item.st, k);
          if (ns.key === '') continue;
          next.push({ st: ns, word: item.word + String.fromCharCode(alphabet.classes[k].rep) });
        }
      }
    }
    frontier = next;
  }
  return out;
}

// 单个模式自建字母表 + DFA（见证层做「覆盖」抽样时用）。
export function singleDfa(parsed) {
  const alphabet = buildAlphabet([fullAst(parsed)]);
  const nfa = compilePattern(parsed, alphabet);
  return { dfa: makeDfa(nfa, alphabet), alphabet };
}
