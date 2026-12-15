// L3：见证层 —— 用真实 RegExp 引擎复现结构证明给出的最短反例串，并做独立的有界枚举探针。
//
// 与 L3（proof.mjs）的独立性：
//   · proof.mjs 只读 AST / 自动机，从不构造 RegExp；
//   · 本模块对每个反例串调用 new RegExp(pattern, flags).test(str)，期望值与结构证明的声明逐项比对；
//   · 另外用一组从策略字面量派生的小字母表做有界枚举（长度 ≤ 3/4），直接问真实引擎：
//     「结构证明说成立的关系，枚举里有没有反例？」「结构证明说不成立的关系，枚举里有没有反例被推翻？」
//   两边任何一处对不上 → 记矛盾，由 audit.mjs 发 IP151（unproven）弃权，绝不冒充 sound。
//
// 见证形态（witnessKind）与规则码一一对应（KIND_OF_CODE）；sync 门禁核对规则表里的每个
// fixture 规则码都在这里有探针。

import { RULES_BY_CODE, WITNESS_KINDS } from './rules.mjs';
import { patternsOf } from './policy.mjs';
import { displayString } from './charset.mjs';
import { singleDfa, sampleAccepted } from './automaton.mjs';

export { WITNESS_KINDS };

// 规则码 → 见证形态。交叉核对（audit.crossCheck）按这张表验「发现有没有对应形态的见证」。
export const KIND_OF_CODE = {
  IP101: 'in-both',
  IP102: 'in-required-not-allow',
  IP110: 'shadowed',
  IP111: 'partial-shadow',
  IP112: 'uncovered',
  IP120: 'in-before-not-after',
  IP121: 'in-after-not-before',
  IP130: 'empty',
  IP131: 'covered',
};

const DEFAULT_ALPHABET = ['a', 'b', '0', '_', '/', '.', '-', ' '];

function collectLiterals(node, cb) {
  if (!node) return;
  if (node.type === 'char') {
    if (node.set.length === 1 && node.set[0][0] === node.set[0][1]) cb(node.set[0][0]);
  } else if (node.type === 'seq') {
    for (const item of node.items) collectLiterals(item, cb);
  } else if (node.type === 'alt') {
    for (const opt of node.options) collectLiterals(opt, cb);
  } else if (node.type === 'repeat') {
    collectLiterals(node.node, cb);
  }
}

// 独立枚举探针的字母表：优先取策略里真实出现的字面量字符（可打印 ASCII），不足用默认字符补齐，最多 8 个。
export function probeAlphabet(policy) {
  const chars = [];
  const add = (ch) => {
    if (chars.length < 8 && !chars.includes(ch)) chars.push(ch);
  };
  for (const p of patternsOf(policy)) {
    if (p.opaque) continue;
    collectLiterals(p.parsed.ast, (code) => {
      if (code >= 0x21 && code <= 0x7E) add(String.fromCharCode(code));
    });
  }
  for (const ch of DEFAULT_ALPHABET) add(ch);
  return chars;
}

export function enumerateStrings(chars, maxLen) {
  let frontier = [''];
  const all = [''];
  for (let len = 1; len <= maxLen; len += 1) {
    const next = [];
    for (const w of frontier) for (const ch of chars) next.push(w + ch);
    all.push(...next);
    frontier = next;
  }
  return all;
}

function evalProbe(desc, membership) {
  const anyA = desc.a.some((id) => membership.get(id) === true);
  if (desc.kind === 'matches') return anyA;
  if (desc.kind === 'uncovered') return !anyA;
  const anyB = (desc.b ?? []).some((id) => membership.get(id) === true);
  if (desc.kind === 'overlap') return anyA && anyB;
  if (desc.kind === 'subset') return anyA && !anyB;
  throw new Error(`内部错误：未知探针谓词 ${desc.kind}`);
}

export function collectWitnesses(policy, proof) {
  const byId = new Map(patternsOf(policy).map((p) => [p.id, p]));
  const reCache = new Map();
  const engine = (id) => {
    let re = reCache.get(id);
    if (!re) {
      const p = byId.get(id);
      if (!p) throw new Error(`内部错误：未知模式 id ${id}`);
      re = new RegExp(p.pattern, p.flags);
      reCache.set(id, re);
    }
    return re;
  };
  const test = (id, str) => engine(id).test(str);
  const check = (id, expect, str) => {
    const p = byId.get(id);
    return { id, pattern: p.pattern, flags: p.flags, expect, actual: test(id, str) };
  };
  const anyOf = (ids, str) => ids.map((id) => {
    const p = byId.get(id);
    return { id, pattern: p.pattern, flags: p.flags, actual: test(id, str) };
  });

  // 独立探针的字符串集（先算出来：空语言见证的语料复核也要用）。
  // probeAlphabet 恒返回 8 个字符（字面量不足时用默认字符补齐），故枚举长度上限恒为 3：
  // 1 + 8 + 64 + 512 = 585 条探针串。
  const alphabet = probeAlphabet(policy);
  const maxLength = 3;
  const probeStrings = enumerateStrings(alphabet, maxLength);

  const witnesses = [];
  const contradictions = new Map(); // relationId → 矛盾说明
  const addContradiction = (relationId, message) => {
    if (!contradictions.has(relationId)) contradictions.set(relationId, { relationId, code: 'IP151', message });
  };
  const reproduced = new Set();

  // 先把所有反例串收齐，供空语言语料复核使用
  const witnessStrings = proof.relations
    .filter((r) => r.status === 'violated' && r.witnessSpec && typeof r.witnessSpec.string === 'string')
    .map((r) => r.witnessSpec.string);

  for (const rel of proof.relations) {
    if (rel.status !== 'violated') continue;
    const spec = rel.witnessSpec;
    const kind = KIND_OF_CODE[rel.code];
    if (!kind) throw new Error(`内部错误：规则 ${rel.code} 没有对应的见证形态`);

    if (kind === 'empty') {
      const id = spec.patternId;
      const corpus = [...probeStrings, ...witnessStrings];
      const hit = corpus.find((s) => test(id, s));
      if (hit !== undefined) {
        addContradiction(rel.id, `结构证明判定 ${id} 的语言为空，但真实 RegExp 在 ${displayString(hit)} 上匹配为 true`);
        continue;
      }
      witnesses.push({ code: rel.code, relationId: rel.id, kind, subject: rel.subject, probed: corpus.length, reproduced: true });
      reproduced.add(rel.id);
      continue;
    }

    if (kind === 'covered') {
      const id = spec.patternId;
      const p = byId.get(id);
      const { dfa, alphabet: singleAlpha } = singleDfa(p.parsed);
      const words = sampleAccepted(dfa, singleAlpha, { limit: 5, maxLen: 8 });
      let bad = null;
      for (const w of words) {
        if (!test(id, w)) {
          bad = `其自动机给出的接受串 ${displayString(w)} 不被真实 RegExp 命中`;
          break;
        }
        const hits = anyOf(spec.by, w);
        if (!hits.some((h) => h.actual === true)) {
          bad = `抽样串 ${displayString(w)} 只命中 ${id}，不命中任何覆盖规则（${spec.by.join('、')}）`;
          break;
        }
      }
      if (bad) {
        addContradiction(rel.id, `结构证明判定 ${id} 被更早规则完全覆盖，但${bad}`);
        continue;
      }
      witnesses.push({
        code: rel.code, relationId: rel.id, kind, subject: rel.subject, by: spec.by,
        sampled: words.length, sample: words.map((w) => displayString(w)), reproduced: true,
      });
      reproduced.add(rel.id);
      continue;
    }

    // 字符串型见证：逐项用真实引擎复现
    const str = spec.string;
    let checks;
    let any = null;
    if (kind === 'in-both') {
      checks = [check(spec.left, true, str), check(spec.right, true, str)];
    } else if (kind === 'in-required-not-allow') {
      checks = [check(spec.required, true, str), ...spec.allow.map((id) => check(id, false, str))];
    } else if (kind === 'shadowed' || kind === 'partial-shadow') {
      checks = [check(spec.route, true, str)];
      any = anyOf(spec.earlier, str);
    } else if (kind === 'uncovered') {
      checks = spec.routes.map((id) => check(id, false, str));
    } else if (kind === 'in-before-not-after') {
      checks = spec.after.map((id) => check(id, false, str));
      any = anyOf(spec.before, str);
    } else if (kind === 'in-after-not-before') {
      checks = spec.before.map((id) => check(id, false, str));
      any = anyOf(spec.after, str);
    } else {
      throw new Error(`内部错误：未处理的见证形态 ${kind}`);
    }

    const checksOk = checks.every((c) => c.actual === c.expect);
    const anyOk = any === null || any.some((a) => a.actual === true);
    if (!checksOk || !anyOk) {
      const bad = checks.filter((c) => c.actual !== c.expect)
        .map((c) => `${c.id} 期望 ${c.expect} 实际 ${c.actual}`);
      if (!anyOk) bad.push(`任一命中（${any.map((a) => a.id).join('、')}）实际全为 false`);
      addContradiction(rel.id, `结构证明给出反例 ${displayString(str)}（${rel.id}），但真实 RegExp 复现不一致：${bad.join('；')}`);
      continue;
    }
    const witness = {
      code: rel.code, relationId: rel.id, kind, subject: rel.subject,
      string: str, display: displayString(str), length: str.length, checks,
      ...(any ? { anyOf: any, anyOfExpect: true } : {}),
      reproduced: true,
    };
    witnesses.push(witness);
    reproduced.add(rel.id);
  }

  // ── 独立枚举探针：对每条关系问「真实引擎的答案和结构证明的判定一致吗」──────
  const probeDefs = [];
  for (const rel of proof.relations) {
    if (rel.status === 'holds' && rel.probeWhenHolds) probeDefs.push({ rel, desc: rel.probeWhenHolds, mode: 'holds' });
    if (rel.status === 'violated' && rel.probeWhenViolated) probeDefs.push({ rel, desc: rel.probeWhenViolated, mode: 'violated' });
  }
  const patternIds = [...byId.keys()].filter((id) => !byId.get(id).opaque);
  let checksCount = 0;
  for (const s of probeStrings) {
    const membership = new Map();
    for (const id of patternIds) {
      membership.set(id, test(id, s));
      checksCount += 1;
    }
    for (const def of probeDefs) {
      if (contradictions.has(def.rel.id)) continue;
      if (!evalProbe(def.desc, membership)) continue;
      if (def.mode === 'holds') {
        addContradiction(def.rel.id, `独立枚举探针在 ${displayString(s)} 上发现关系 ${def.rel.id}（${def.rel.claim}）不成立，但结构证明判定为成立`);
      } else {
        const shown = def.rel.witnessSpec && typeof def.rel.witnessSpec.string === 'string'
          ? displayString(def.rel.witnessSpec.string) : '（无字符串反例）';
        addContradiction(def.rel.id, `独立枚举探针在 ${displayString(s)} 上发现关系 ${def.rel.id}（${def.rel.claim}）成立，但结构证明判定为不成立（给出的反例是 ${shown}）`);
      }
    }
  }

  return {
    witnesses,
    contradictions: [...contradictions.values()],
    probe: {
      alphabet: alphabet.join(''),
      maxLength,
      strings: probeStrings.length,
      patterns: patternIds.length,
      checks: checksCount,
      relations: probeDefs.length,
    },
  };
}

export { RULES_BY_CODE };
