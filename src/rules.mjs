// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// ── 收录纪律（铁律 24/83/160/161）──────────────────────────────
//   ① 每条规则码必须配一个**能把它单独隔离出来**的夹具（examples/fixtures 里各有一条），
//      且该夹具的发现集合里只有这一条（或只有同源的提示），能写出一条 expect 断言。
//   ② 严重度只有两档会改变结论：`critical` / `error`。`warning` 是**提示**，
//      不改变结论（否则空语言 / 冗余这类卫生问题会把 sound 的策略误判成 violation，铁律 28/91）。
//   ③ 故意**不收**的观察（无法隔离或无法给出最短反例）：
//      · 迁移对照里「同一侧两条规则重叠」：不构成迁移前后差异，交给 whitelist 的 allow-deny 检查；
//      · 路由表里「不相邻路由重叠」：首匹配语义下只有「与更早的并集」才决定可达性，单独看不构成缺陷；
//      · 字符类里的 `[\d-a]` 形态：实测 JS（非 u 模式）把它解析为 `\d`、`-`、`a`，本工具按同一口径解析，
//        不作为 opaque —— 这是刻意对齐 Annex B，而不是「猜」。

export const LAYERS = ['conflict', 'coverage', 'routing', 'hygiene', 'meta'];

export const LAYER_LABELS = {
  conflict: '冲突层 —— 两个本应互斥的匹配集是否重叠',
  coverage: '覆盖层 —— 必须被覆盖的输入是否真的落在规则里（require / 完整性 / 迁移差异）',
  routing: '遮蔽层 —— 首匹配表里后面的规则是否被前面的规则截走',
  hygiene: '卫生层 —— 空语言与冗余规则（只提示，不改变结论）',
  meta: '元层 —— 超出可证明片段、超出预算或两层证据矛盾时弃权',
};

// 全部合法严重度（含不改变结论的 warning）。index.mjs 对外导出这个表，测试里逐项断言。
export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];

// 会改变结论的严重度。warning 只进报告、不进结论。
export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];

// witness: 'fixture' = 必须被夹具矩阵真实触发；'mutation' = 只在变异 / 注入测试里触发。
// breach: true 表示这条规则本身说明「被声明的语言关系不成立」（结论 violation）。
// witnessKind: 该规则码的发现必须伴随的见证形态（交叉核对会验形态）。
export const RULES = [
  // ── 冲突层 ────────────────────────────────────────────────────
  { code: 'IP101', layer: 'conflict', severity: 'error', title: 'allow-deny-overlap', summary: 'allow 与 deny 的匹配集有交集：存在一条串同时命中白名单与黑名单（给出最短反例串，真实 RegExp 双重复现）', witness: 'fixture', breach: true, witnessKind: 'in-both' },

  // ── 覆盖层 ────────────────────────────────────────────────────
  { code: 'IP102', layer: 'coverage', severity: 'error', title: 'required-not-allowed', summary: 'require 声明的必保输入不被任何 allow 规则覆盖：给出最短的「必须放行却没放行」反例串', witness: 'fixture', breach: true, witnessKind: 'in-required-not-allow' },
  { code: 'IP112', layer: 'coverage', severity: 'error', title: 'uncovered-input', summary: 'expectComplete=true 但存在不匹配任何路由的输入：给出最短的「无路由可走」反例串（空串也算）', witness: 'fixture', breach: true, witnessKind: 'uncovered' },
  { code: 'IP120', layer: 'coverage', severity: 'error', title: 'dropped-match', summary: '迁移对照：存在迁移前可匹配、迁移后不再匹配的串（回归）', witness: 'fixture', breach: true, witnessKind: 'in-before-not-after' },
  { code: 'IP121', layer: 'coverage', severity: 'error', title: 'added-match', summary: '迁移对照：存在迁移后新增匹配、迁移前不匹配的串（范围扩大）', witness: 'fixture', breach: true, witnessKind: 'in-after-not-before' },

  // ── 遮蔽层 ────────────────────────────────────────────────────
  { code: 'IP110', layer: 'routing', severity: 'error', title: 'shadowed-route', summary: '首匹配路由表：某条路由的语言被更早路由的并集完全覆盖，永远轮不到它命中', witness: 'fixture', breach: true, witnessKind: 'shadowed' },
  { code: 'IP111', layer: 'routing', severity: 'warning', title: 'partial-shadow', summary: '首匹配路由表：某条路由与更早路由部分重叠 —— 一部分输入被更早规则截走，另一部分仍可达（可能是有意为之，故只作提示）', witness: 'fixture', breach: false, witnessKind: 'partial-shadow' },

  // ── 卫生层 ────────────────────────────────────────────────────
  { code: 'IP130', layer: 'hygiene', severity: 'warning', title: 'empty-language', summary: '模式匹配不到任何字符串（空语言）：允许 / 拒绝 / 必保规则里出现死规则，多半是写错了', witness: 'fixture', breach: false, witnessKind: 'empty' },
  { code: 'IP131', layer: 'hygiene', severity: 'warning', title: 'redundant-allow', summary: '某条 allow 规则的语言被更早的 allow 规则并集完全覆盖：冗余规则，删掉不影响白名单语义', witness: 'fixture', breach: false, witnessKind: 'covered' },

  // ── 元层 ──────────────────────────────────────────────────────
  { code: 'IP150', layer: 'meta', severity: 'unproven', title: 'opaque-pattern', summary: '模式语法合法但超出可证明片段（反向引用 / 前后瞻 / 不支持的标志 / 锚点位置 / 量词上界）：该模式参与的判定弃权', witness: 'fixture', breach: false, witnessKind: null },
  { code: 'IP151', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', summary: '结构证明与真实 RegExp 复现互相矛盾（证明说成立但引擎找到反例 / 证明说不成立但引擎不复现 / 发现缺少对应形态的见证）', witness: 'mutation', breach: false, witnessKind: null },
  { code: 'IP152', layer: 'meta', severity: 'unproven', title: 'analysis-budget-exceeded', summary: '自动机状态数超过上限，判定被放弃（不冒充 sound，也不猜）', witness: 'fixture', breach: false, witnessKind: null },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

// 说明「被声明的语言关系不成立」的规则码。
// 只含**会改变结论**且 breach=true 的码：这些码出现时必须伴随一条已复现的见证，否则两层证据矛盾（IP151）。
export const BREACH_CODES = new Set(
  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),
);

// 全部见证形态。witness.mjs 的 WITNESS_KINDS 必须与此一致（sync 门禁核对）。
export const WITNESS_KINDS = ['in-both', 'in-required-not-allow', 'shadowed', 'partial-shadow', 'uncovered', 'in-before-not-after', 'in-after-not-before', 'empty', 'covered'];

export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
