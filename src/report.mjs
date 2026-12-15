// L5：报告渲染 —— 把审计结果变成屏幕文本 / JSON / Markdown。
// 与生产者（audit.mjs）之间靠**字段名契约**连接，测试里有渲染级断言（铁律 25/84）。
//
// 三态折叠（铁律 107/108）：
//   · 结论行永远第一屏可见；
//   · findings 按严重度分组：会改变结论的（error / critical / unproven）与提示（warning，明确标注不改变结论）；
//   · 见证的复现细节在 --verbose 时多打一行形态说明；复现命令（真实 RegExp 的逐项结果）**始终**打印。
// 退出码行由本模块 / CLI 统一追加为最后一行（--quiet 也保留）。

import { LAYER_LABELS } from './rules.mjs';
import { VERDICTS, exitCodeForVerdict } from './verdict.mjs';

const VERDICT_MARK = { sound: '✔', violation: '✘', unproven: '？' };

function severityTag(sev) {
  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;
}

function layerTag(layer) {
  return `${LAYER_LABELS[layer]?.split(' ')[0] ?? `${layer}层`}`;
}

// 把 /…/flags 写成转义斜杠的字面量形态（/^\/api\//），避免 /^/api// 这种歧义显示。
function reText(pattern, flags) {
  return `/${pattern.replace(/\//g, '\\/')}/${flags}`;
}

function renderWitnessLines(w, verbose) {
  const out = [];
  if (typeof w.string === 'string') {
    const parts = w.checks.map((c) => `${c.id} ${reText(c.pattern, c.flags)} → ${c.actual}（期望 ${c.expect}）`);
    out.push(`      复现：${parts.join('；')}`);
    if (w.anyOf) {
      const any = w.anyOf.map((a) => `${a.id} ${reText(a.pattern, a.flags)} → ${a.actual}`).join('、');
      out.push(`      任一命中：${any}（期望至少一个 true）`);
    }
  } else if (w.kind === 'empty') {
    out.push(`      见证：真实 RegExp 在 ${w.probed} 条探针串上均未命中（空语言）；自动机可达状态无接受态`);
  } else if (w.kind === 'covered') {
    out.push(`      见证：抽样 ${w.sampled} 条最短接受串（${w.sample.length > 0 ? w.sample.join('、') : '无'}），每条都命中覆盖规则（${w.by.join('、')}）`);
  }
  if (verbose) out.push(`      见证形态：${w.kind}｜复现引擎：真实 RegExp.prototype.test｜已复现：${w.reproduced}`);
  return out;
}

function renderFinding(f, verbose) {
  const out = [];
  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerTag(f.layer)}）`);
  out.push(`      ${f.message}`);
  if (f.witness) out.push(...renderWitnessLines(f.witness, verbose));
  return out;
}

export function renderText(result, options = {}) {
  const { verbose = false } = options;
  const L = [];
  const mark = VERDICT_MARK[result.verdict] ?? '?';
  const exit = exitCodeForVerdict(result.verdict);

  L.push(`策略：${result.policy}（${result.kind}）`);
  L.push(`结论：${mark} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');

  if (result.findings.length === 0) {
    L.push('未发现不成立的声明关系。');
    L.push('结构证明的每条关系都成立，真实引擎复现与独立枚举探针也未能构造出反例。');
  } else {
    const deciding = result.findings.filter((f) => f.severity !== 'warning');
    const hints = result.findings.filter((f) => f.severity === 'warning');
    if (deciding.length > 0) {
      L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);
      for (const f of deciding) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (hints.length > 0) {
      L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);
      for (const f of hints) L.push(...renderFinding(f, verbose));
      L.push('');
    }
  }

  const abstain = [];
  for (const o of result.proof.opaque) {
    abstain.push(`  opaque：${o.id}（${o.list}）${reText(o.pattern, o.flags)} 超出可证明片段：${o.reason}`);
  }
  for (const b of result.proof.budget) {
    abstain.push(`  budget：${b.pattern === null ? `关系 ${b.id}` : `模式 ${b.id}（${b.list}）${reText(b.pattern, b.flags)}`} 超出预算：${b.reason}`);
  }
  for (const c of result.contradictions) {
    abstain.push(`  矛盾：${c.relationId} —— ${c.message}`);
  }
  if (abstain.length > 0) {
    L.push(`── 模型外行为与弃权（${abstain.length}）${'─'.repeat(28)}`);
    L.push(...abstain);
    L.push('  结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
    L.push('');
  }

  L.push(`退出码：${exit}`);
  return L.join('\n');
}

export function renderJson(result) {
  return JSON.stringify({
    schema: 'inclproof.report.v1',
    policy: result.policy,
    kind: result.kind,
    verdict: result.verdict,
    exitCode: exitCodeForVerdict(result.verdict),
    proof: {
      status: result.proof.status,
      relations: result.proof.relations,
      opaque: result.proof.opaque,
      budget: result.proof.budget,
    },
    witnessCount: result.witnesses.length,
    witnesses: result.witnesses,
    probe: result.probe,
    contradictions: result.contradictions,
    findings: result.findings.map((f) => ({
      code: f.code, layer: f.layer, severity: f.severity, title: f.title,
      subject: f.subject, message: f.message,
      ...(f.witness ? { witness: f.witness } : {}),
    })),
  }, null, 2);
}

export function renderMarkdown(result) {
  const L = [];
  L.push(`# 正则模式策略语言关系审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${result.verdict}**（${result.kind}；结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 语言关系');
  L.push('');
  L.push('| 关系 | 规则 | 主张 | 状态 | 说明 |');
  L.push('|---|---|---|---|---|');
  for (const r of result.proof.relations) {
    L.push(`| \`${r.id}\` | \`${r.code}\` | ${r.claim.replace(/\|/g, '\\|')} | ${r.status} | ${r.detail.replace(/\|/g, '\\|')} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('无。');
  } else {
    L.push('| 规则 | 严重度 | 层级 | 标题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message.replace(/\|/g, '\\|')} |`);
    }
  }
  L.push('');
  if (result.witnesses.length > 0) {
    L.push('## 已复现的见证');
    L.push('');
    for (const w of result.witnesses) {
      if (typeof w.string === 'string') L.push(`- \`${w.code}\` ${w.display}（长度 ${w.length}）— ${w.kind}`);
      else if (w.kind === 'empty') L.push(`- \`${w.code}\` ${w.subject} — 空语言（真实引擎 ${w.probed} 条探针串均未命中）`);
      else L.push(`- \`${w.code}\` ${w.subject} — 被更早规则覆盖（抽样 ${w.sampled} 条）`);
    }
    L.push('');
  }
  return L.join('\n');
}

export function render(result, format, options = {}) {
  if (format === 'json') return renderJson(result);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}

export { VERDICT_MARK, severityTag };
