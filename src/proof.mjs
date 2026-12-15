// L3：结构证明 —— 只看 AST / 自动机，不调用 RegExp 引擎。
//
// 对一份策略生成一张「关系表」：每条关系声明一个应当成立的语言性质（claim），
// 状态只有 holds / violated；violated 时附 witnessSpec（最短反例串）与独立探针描述。
//   · violated 的关系 → 一条发现（规则码由关系给出），由 L3 见证层用真实引擎复现；
//   · 超出可证明片段的模式（opaque）与超出预算的判定（budget）不生成关系，单独登记 → unproven；
//   · 两层证据的交叉核对在 audit.mjs。

import { BudgetExceeded } from './errors.mjs';
import { RULES_BY_CODE } from './rules.mjs';
import { opaquePatterns, patternsOf } from './policy.mjs';
import { displayString } from './charset.mjs';
import {
  buildAlphabet, compilePattern, fullAst, makeDfa, unionNfas, searchProduct,
  shortestAccepted, shortestUncovered,
} from './automaton.mjs';

const WARNING_CODES = new Set([...RULES_BY_CODE.values()].filter((r) => r.severity === 'warning').map((r) => r.code));

export function provePolicy(policy) {
  const opaque = opaquePatterns(policy);
  const opaqueIds = new Set(opaque.map((o) => o.id));
  const all = patternsOf(policy);
  const checkable = all.filter((p) => !p.opaque);
  const alphabet = buildAlphabet(checkable.map((p) => fullAst(p.parsed)));
  const nfaById = new Map();
  const budget = [];
  const budgetIds = new Set();

  for (const p of checkable) {
    try {
      nfaById.set(p.id, compilePattern(p.parsed, alphabet));
    } catch (e) {
      if (e instanceof BudgetExceeded) {
        budgetIds.add(p.id);
        budget.push({ id: p.id, list: p.list, pattern: p.pattern, flags: p.flags, reason: e.message });
      } else {
        throw e;
      }
    }
  }

  const blocked = (id) => opaqueIds.has(id) || budgetIds.has(id);
  const anyBlocked = (ids) => ids.some(blocked);
  const dfaCache = new Map();
  const dfaOf = (ids) => {
    const key = ids.join('|');
    let d = dfaCache.get(key);
    if (!d) {
      const nfas = ids.map((id) => {
        const nfa = nfaById.get(id);
        if (!nfa) throw new Error(`内部错误：模式 ${id} 没有可用的 NFA`);
        return nfa;
      });
      d = makeDfa(unionNfas(nfas), alphabet);
      dfaCache.set(key, d);
    }
    return d;
  };

  const relations = [];
  // 预算超限可能发生在关系计算里（乘积 / 单自动机 BFS）→ 放弃该关系并登记 IP152
  const attempt = (relId, fn) => {
    try {
      fn();
    } catch (e) {
      if (e instanceof BudgetExceeded) {
        budget.push({ id: relId, list: null, pattern: null, flags: '', reason: e.message });
      } else {
        throw e;
      }
    }
  };

  const checkNonEmpty = (p) => {
    if (blocked(p.id)) return;
    const relId = `nonempty:${p.id}`;
    attempt(relId, () => {
      const r = shortestAccepted(dfaOf([p.id]), alphabet);
      if (r.nonempty) {
        relations.push({
          id: relId, code: 'IP130', claim: `L(${p.id}) ≠ ∅`, status: 'holds', subject: p.id,
          detail: `非空：最短接受串 ${displayString(r.word)}（长度 ${r.length}）`,
          witnessSpec: null, probeWhenHolds: null, probeWhenViolated: null,
        });
      } else {
        relations.push({
          id: relId, code: 'IP130', claim: `L(${p.id}) ≠ ∅`, status: 'violated', subject: p.id,
          detail: `规则 ${p.id}（${p.list}）匹配不到任何字符串（可达 ${r.states} 个 DFA 状态，无接受态）`,
          witnessSpec: { kind: 'empty', patternId: p.id },
          probeWhenHolds: null,
          probeWhenViolated: { kind: 'matches', a: [p.id] },
        });
      }
    });
  };

  if (policy.kind === 'whitelist') {
    for (const p of [...policy.allow, ...policy.deny, ...policy.require]) checkNonEmpty(p);

    // allow ∩ deny ≠ ∅ → IP101
    for (const a of policy.allow) {
      for (const d of policy.deny) {
        if (blocked(a.id) || blocked(d.id)) continue;
        const relId = `conflict:${a.id}*${d.id}`;
        attempt(relId, () => {
          const r = searchProduct(dfaOf([a.id]), dfaOf([d.id]), 'inter', alphabet);
          if (r.found) {
            relations.push({
              id: relId, code: 'IP101', claim: `L(${a.id}) ∩ L(${d.id}) = ∅`, status: 'violated', subject: a.id,
              detail: `allow 规则 ${a.id} 与 deny 规则 ${d.id} 存在共同输入：${displayString(r.word)}（长度 ${r.length}）`,
              witnessSpec: { kind: 'in-both', string: r.word, length: r.length, left: a.id, right: d.id },
              probeWhenHolds: null, probeWhenViolated: null,
            });
          } else {
            relations.push({
              id: relId, code: 'IP101', claim: `L(${a.id}) ∩ L(${d.id}) = ∅`, status: 'holds', subject: a.id,
              detail: `交集为空（乘积自动机探索了 ${r.explored} 个状态）`,
              witnessSpec: null,
              probeWhenHolds: { kind: 'overlap', a: [a.id], b: [d.id] },
              probeWhenViolated: null,
            });
          }
        });
      }
    }

    // require ⊆ ⋃ allow → IP102
    const allowIds = policy.allow.map((a) => a.id);
    for (const rq of policy.require) {
      if (blocked(rq.id) || anyBlocked(allowIds)) continue;
      const relId = `cover:${rq.id}`;
      attempt(relId, () => {
        const r = searchProduct(dfaOf([rq.id]), dfaOf(allowIds), 'diff', alphabet);
        if (r.found) {
          relations.push({
            id: relId, code: 'IP102', claim: `L(${rq.id}) ⊆ ⋃ allow`, status: 'violated', subject: rq.id,
            detail: `require 规则 ${rq.id} 的输入 ${displayString(r.word)}（长度 ${r.length}）不被任何 allow 规则覆盖`,
            witnessSpec: { kind: 'in-required-not-allow', string: r.word, length: r.length, required: rq.id, allow: allowIds },
            probeWhenHolds: null, probeWhenViolated: null,
          });
        } else {
          relations.push({
            id: relId, code: 'IP102', claim: `L(${rq.id}) ⊆ ⋃ allow`, status: 'holds', subject: rq.id,
            detail: `被 allow 并集覆盖（乘积自动机探索了 ${r.explored} 个状态）`,
            witnessSpec: null,
            probeWhenHolds: { kind: 'subset', a: [rq.id], b: allowIds },
            probeWhenViolated: null,
          });
        }
      });
    }

    // 冗余 allow：L(allow_i) ⊆ ⋃ 更早的 allow → IP131（提示）
    for (let i = 1; i < policy.allow.length; i += 1) {
      const a = policy.allow[i];
      const earlierIds = policy.allow.slice(0, i).map((x) => x.id);
      if (blocked(a.id) || anyBlocked(earlierIds)) continue;
      const relId = `redundant:${a.id}`;
      attempt(relId, () => {
        const r = searchProduct(dfaOf([a.id]), dfaOf(earlierIds), 'diff', alphabet);
        if (!r.found) {
          relations.push({
            id: relId, code: 'IP131', claim: `L(${a.id}) ⊄ ⋃{${earlierIds.join(', ')}}`, status: 'violated', subject: a.id,
            detail: `allow 规则 ${a.id} 被更早的 allow 规则（${earlierIds.join('、')}）完全覆盖：冗余（覆盖检查探索了 ${r.explored} 个状态）`,
            witnessSpec: { kind: 'covered', patternId: a.id, by: earlierIds },
            probeWhenHolds: null,
            probeWhenViolated: { kind: 'subset', a: [a.id], b: earlierIds },
          });
        } else {
          relations.push({
            id: relId, code: 'IP131', claim: `L(${a.id}) ⊄ ⋃{${earlierIds.join(', ')}}`, status: 'holds', subject: a.id,
            detail: `不被更早的 allow 覆盖：存在只命中它的串 ${displayString(r.word)}`,
            witnessSpec: null, probeWhenHolds: null, probeWhenViolated: null,
          });
        }
      });
    }
  } else if (policy.kind === 'routes') {
    for (const p of policy.routes) checkNonEmpty(p);

    for (let i = 1; i < policy.routes.length; i += 1) {
      const r = policy.routes[i];
      const earlierIds = policy.routes.slice(0, i).map((x) => x.id);
      if (blocked(r.id) || anyBlocked(earlierIds)) continue;
      const relId = `shadow:${r.id}`;
      attempt(relId, () => {
        const claim = `L(${r.id}) ∩ ⋃{${earlierIds.join(', ')}} = ∅`;
        const inter = searchProduct(dfaOf([r.id]), dfaOf(earlierIds), 'inter', alphabet);
        if (!inter.found) {
          relations.push({
            id: relId, code: 'IP110', claim, status: 'holds', subject: r.id,
            detail: `与更早路由无重叠（乘积自动机探索了 ${inter.explored} 个状态）`,
            witnessSpec: null,
            probeWhenHolds: { kind: 'overlap', a: [r.id], b: earlierIds },
            probeWhenViolated: null,
          });
          return;
        }
        const diff = searchProduct(dfaOf([r.id]), dfaOf(earlierIds), 'diff', alphabet);
        if (!diff.found) {
          relations.push({
            id: relId, code: 'IP110', claim, status: 'violated', subject: r.id,
            detail: `路由 ${r.id} 被更早的路由（${earlierIds.join('、')}）完全遮蔽：${displayString(inter.word)}（长度 ${inter.length}）本应命中它，却被更早规则截走`,
            witnessSpec: { kind: 'shadowed', string: inter.word, length: inter.length, route: r.id, earlier: earlierIds },
            probeWhenHolds: null,
            probeWhenViolated: { kind: 'subset', a: [r.id], b: earlierIds },
          });
        } else {
          relations.push({
            id: relId, code: 'IP111', claim, status: 'violated', subject: r.id,
            detail: `路由 ${r.id} 与更早的路由部分重叠：${displayString(inter.word)}（长度 ${inter.length}）被更早规则截走；仍有 ${displayString(diff.word)} 只命中它`,
            witnessSpec: { kind: 'partial-shadow', string: inter.word, length: inter.length, route: r.id, earlier: earlierIds, kept: diff.word },
            probeWhenHolds: null, probeWhenViolated: null,
          });
        }
      });
    }

    if (policy.expectComplete) {
      const routeIds = policy.routes.map((r) => r.id);
      if (!anyBlocked(routeIds)) {
        attempt('complete', () => {
          const claim = 'Σ* ⊆ ⋃ routes';
          const r = shortestUncovered(dfaOf(routeIds), alphabet);
          if (r.found) {
            relations.push({
              id: 'complete', code: 'IP112', claim, status: 'violated', subject: 'routes',
              detail: `expectComplete=true，但存在不匹配任何路由的输入 ${displayString(r.word)}（长度 ${r.length}）`,
              witnessSpec: { kind: 'uncovered', string: r.word, length: r.length, routes: routeIds },
              probeWhenHolds: null, probeWhenViolated: null,
            });
          } else {
            relations.push({
              id: 'complete', code: 'IP112', claim, status: 'holds', subject: 'routes',
              detail: `路由并集覆盖 Σ*（自动机探索了 ${r.explored} 个状态）`,
              witnessSpec: null,
              probeWhenHolds: { kind: 'uncovered', a: routeIds },
              probeWhenViolated: null,
            });
          }
        });
      }
    }
  } else if (policy.kind === 'migration') {
    for (const p of [...policy.before, ...policy.after]) checkNonEmpty(p);
    const beforeIds = policy.before.map((p) => p.id);
    const afterIds = policy.after.map((p) => p.id);
    if (anyBlocked(beforeIds) || anyBlocked(afterIds)) {
      // 有一侧含 opaque / 超预算模式：两个方向都无法判定
    } else {
      if (policy.expect === 'equivalent' || policy.expect === 'superset') {
        attempt('migration:dropped', () => {
          const claim = `L(before 并集) ⊆ L(after 并集)`;
          const r = searchProduct(dfaOf(beforeIds), dfaOf(afterIds), 'diff', alphabet);
          if (r.found) {
            relations.push({
              id: 'migration:dropped', code: 'IP120', claim, status: 'violated', subject: 'before',
              detail: `迁移后丢失：${displayString(r.word)}（长度 ${r.length}）在迁移前可匹配、迁移后不再匹配`,
              witnessSpec: { kind: 'in-before-not-after', string: r.word, length: r.length, before: beforeIds, after: afterIds },
              probeWhenHolds: null, probeWhenViolated: null,
            });
          } else {
            relations.push({
              id: 'migration:dropped', code: 'IP120', claim, status: 'holds', subject: 'before',
              detail: `迁移后未丢失任何可匹配输入（乘积自动机探索了 ${r.explored} 个状态）`,
              witnessSpec: null,
              probeWhenHolds: { kind: 'subset', a: beforeIds, b: afterIds },
              probeWhenViolated: null,
            });
          }
        });
      }
      if (policy.expect === 'equivalent' || policy.expect === 'subset') {
        attempt('migration:added', () => {
          const claim = `L(after 并集) ⊆ L(before 并集)`;
          const r = searchProduct(dfaOf(afterIds), dfaOf(beforeIds), 'diff', alphabet);
          if (r.found) {
            relations.push({
              id: 'migration:added', code: 'IP121', claim, status: 'violated', subject: 'after',
              detail: `迁移后新增匹配：${displayString(r.word)}（长度 ${r.length}）在迁移前不匹配、迁移后匹配`,
              witnessSpec: { kind: 'in-after-not-before', string: r.word, length: r.length, before: beforeIds, after: afterIds },
              probeWhenHolds: null, probeWhenViolated: null,
            });
          } else {
            relations.push({
              id: 'migration:added', code: 'IP121', claim, status: 'holds', subject: 'after',
              detail: `迁移后没有新增匹配（乘积自动机探索了 ${r.explored} 个状态）`,
              witnessSpec: null,
              probeWhenHolds: { kind: 'subset', a: afterIds, b: beforeIds },
              probeWhenViolated: null,
            });
          }
        });
      }
    }
  }

  const deciding = relations.filter((r) => r.status === 'violated' && !WARNING_CODES.has(r.code));
  let status;
  if (deciding.length > 0) status = 'violated';
  else if (opaque.length > 0 || budget.length > 0) status = 'unproven';
  else status = 'holds';

  return { status, relations, opaque, budget };
}

export { RULES_BY_CODE };
