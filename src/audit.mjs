// L4：审计编排 —— 把「结构证明」与「见证层（真实 RegExp 引擎）」两层独立证据合成一份发现清单。
//
// ── 两层证据为什么必须独立 ────────────────────────────────────
//   结构证明（proof.mjs + automaton.mjs）只看 AST / 自动机，从不构造 RegExp；
//   见证层（witness.mjs）用真实引擎复现每条反例串，并做独立的有界枚举探针。
//   两者同向 → 结论可信；两者矛盾 → IP151 弃权（unproven），绝不冒充 sound。
//   这是本项目相对「一个布尔开关」式工具的核心差异：证据无效与策略有问题分开报告。

import { provePolicy } from './proof.mjs';
import { collectWitnesses, KIND_OF_CODE } from './witness.mjs';
import { finding, BREACH_CODES, RULE_ORDER, RULES_BY_CODE } from './rules.mjs';
import { verdictFromFindings, VERDICTS } from './verdict.mjs';

export function auditPolicy(policy) {
  const proof = provePolicy(policy);
  const wit = collectWitnesses(policy, proof);
  const findings = [];
  const contradictionByRel = new Map(wit.contradictions.map((c) => [c.relationId, c]));
  const witnessByRel = new Map(wit.witnesses.map((w) => [w.relationId, w]));

  // ── 1. 被判定不成立的关系 → 发现（带已复现的见证）；两层矛盾的关系交给 IP151 ──
  for (const rel of proof.relations) {
    if (rel.status !== 'violated') continue;
    if (contradictionByRel.has(rel.id)) continue;
    const w = witnessByRel.get(rel.id) ?? null;
    findings.push(finding(rel.code, rel.subject, rel.detail, w));
  }

  // ── 2. opaque 模式 → IP150；超预算判定 → IP152 ─────────────────
  // 模式以转义斜杠的 /…/flags 形态显示（/^\/api\/$/m），避免 /^/api/$/m 这种歧义写法。
  const reText = (pattern, flags) => `/${pattern.replace(/\//g, '\\/')}/${flags}`;
  for (const o of proof.opaque) {
    findings.push(finding('IP150', o.id, `模式 ${o.id}（${o.list}，${reText(o.pattern, o.flags)}）超出可证明片段：${o.reason}。它参与的包含 / 重叠关系无法判定`));
  }
  for (const b of proof.budget) {
    const msg = b.pattern === null
      ? `关系 ${b.id} 的分析超出预算：${b.reason}。判定被放弃 —— 不冒充 sound`
      : `模式 ${b.id}（${b.list}，${reText(b.pattern, b.flags)}）分析超出预算：${b.reason}。判定被放弃 —— 不冒充 sound`;
    findings.push(finding('IP152', b.id, msg));
  }

  // ── 3. 见证层登记的矛盾 → IP151 ───────────────────────────────
  for (const c of wit.contradictions) {
    findings.push(finding('IP151', c.relationId, c.message));
  }

  // ── 4. 交叉核对：两层证据必须同向 ─────────────────────────────
  const extra = crossCheck(proof, wit, findings);
  if (extra) findings.push(finding('IP151', 'crosscheck', extra));

  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));

  return {
    policy: policy.name,
    kind: policy.kind,
    proof: { status: proof.status, relations: proof.relations, opaque: proof.opaque, budget: proof.budget },
    witnesses: wit.witnesses,
    probe: wit.probe,
    contradictions: wit.contradictions,
    findings,
    verdict: verdictFromFindings(findings),
  };
}

// 两层证据的一致性检查。返回矛盾说明字符串，或 null。
export function crossCheck(proof, wit, findings) {
  const witnessByRel = new Map(wit.witnesses.map((w) => [w.relationId, w]));
  const contradictionRels = new Set(wit.contradictions.map((c) => c.relationId));
  const relById = new Map(proof.relations.map((r) => [r.id, r]));

  // ① 每条被判定不成立的关系，必须有一条已复现的见证，或者已登记矛盾。
  for (const rel of proof.relations) {
    if (rel.status !== 'violated') continue;
    if (!witnessByRel.has(rel.id) && !contradictionRels.has(rel.id)) {
      return `关系 ${rel.id}（${rel.code}）被判为不成立，但见证层既没有复现、也没有登记矛盾`;
    }
  }

  // ② 每条带 witnessKind 的规则码发现，必须有一条该形态的已复现见证。
  for (const f of findings) {
    const rule = RULES_BY_CODE.get(f.code);
    if (!rule || !rule.witnessKind) continue;
    const ws = wit.witnesses.filter((w) => w.code === f.code && w.kind === rule.witnessKind && w.reproduced === true);
    if (ws.length === 0) {
      const got = [...new Set(wit.witnesses.filter((w) => w.code === f.code).map((w) => w.kind))];
      return `${f.code}（${rule.title}）要求 ${rule.witnessKind} 形态的见证，见证层没有提供${got.length > 0 ? `（实际只有 ${got.join('、')}）` : ''}：两层证据形态不一致`;
    }
  }

  // ③ 见证只能为「被判定不成立」的关系作证，且规则码 / 形态必须对得上。
  for (const w of wit.witnesses) {
    const rel = relById.get(w.relationId);
    if (!rel) return `见证 ${w.relationId} 没有对应的结构证明关系`;
    if (rel.status !== 'violated') return `见证层复现了 ${w.relationId} 的反例，但结构证明判定它成立：两层证据矛盾`;
    if (w.code !== rel.code) return `见证 ${w.relationId} 的规则码 ${w.code} 与结构证明的 ${rel.code} 不一致`;
    if (KIND_OF_CODE[rel.code] !== w.kind) return `见证 ${w.relationId} 的形态 ${w.kind} 与规则 ${rel.code} 要求的 ${KIND_OF_CODE[rel.code]} 不一致`;
  }

  // ④ 结论与结构证明必须同向。
  const breachCodes = findings.filter((f) => BREACH_CODES.has(f.code)).map((f) => f.code);
  if (breachCodes.length > 0 && proof.status === 'holds') {
    return `发现里含 breach 规则码（${breachCodes.join('、')}），但结构证明判定 holds：两层证据矛盾`;
  }
  if (breachCodes.length === 0 && proof.status === 'violated' && wit.contradictions.length === 0) {
    return '结构证明判定 violated，但发现里没有任何 breach 规则码：两层证据矛盾';
  }
  return null;
}

export { VERDICTS };
