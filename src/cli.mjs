// L6：CLI —— 参数解析、策略载入、审计、渲染、退出码。
//
// 退出码语义（铁律 12/58/128/132/140）：
//   0  sound      —— 策略声明的语言关系全部成立
//   1  violation  —— 至少一条关系被最短反例串与真实 RegExp 引擎证实不成立
//   3  unproven   —— 存在超出可证明片段的模式、超出预算的判定或两层证据矛盾（**不冒充 sound**）
//   2  用法错误   —— 参数 / 策略结构不合法（绝不静默回落）
//   退出码行由 report.mjs 统一追加到最后一行，且必须在屏幕上可见（--quiet 也保留）。

import { readFileSync } from 'node:fs';
import { validatePolicy, SCHEMA } from './policy.mjs';
import { auditPolicy } from './audit.mjs';
import { render } from './report.mjs';
import { EXIT_CODES, exitCodeForVerdict } from './verdict.mjs';
import { UsageError, PolicyError } from './errors.mjs';
import { VERSION } from './version.mjs';
import { RULES, RULES_BY_CODE } from './rules.mjs';

const USAGE = `inclproof — 审一组正则模式策略的语言关系（包含 / 重叠 / 遮蔽 / 空语言），每条发现给最短反例串并用真实 RegExp 复现

用法：
  inclproof audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
  inclproof explain <规则码>          # 解释某条规则码的含义与判据
  inclproof rules [--format text|json|markdown]
  inclproof --version | --help

退出码：
  0  成立（sound）      策略声明的语言关系全部成立
  1  不成立（violation）至少一条关系被最短反例串与真实引擎证实不成立
  3  未决（unproven）   存在超出可证明片段的模式、超出预算的判定或两层证据矛盾
  2  用法错误           参数 / 策略结构不合法

策略 schema（${SCHEMA}）—— 三种 kind：
  whitelist：
    { "schema": "${SCHEMA}", "kind": "whitelist", "name": "API 白名单",
      "allow": ["^/api/", { "id": "health", "pattern": "^/health$", "flags": "" }],
      "deny": ["^/api/admin"], "require": ["^/api/v1/"] }
      allow 必填非空；deny / require 可选。检查：allow∩deny、require⊆allow、空语言、冗余 allow。
  routes（首匹配路由表）：
    { "schema": "${SCHEMA}", "kind": "routes", "name": "网关路由表",
      "routes": ["^/admin/", "^/api/"], "expectComplete": false }
      routes 必填非空；expectComplete 可选（默认 false，为 true 时要求并集覆盖 Σ*）。
      检查：完全遮蔽、部分遮蔽（提示）、空语言、未覆盖输入。
  migration（迁移前后对照）：
    { "schema": "${SCHEMA}", "kind": "migration", "name": "v1 → v2",
      "before": ["^/v1/users/\\\\d+$"], "after": ["^/v1/users/[0-9]+$"], "expect": "equivalent" }
      before / after 必填非空；expect 可选：equivalent（默认）/ superset / subset。

模式条目：字符串，或 { "id": "唯一 id", "pattern": "…", "flags": "i|s" }。
可证明片段（非 unicode 模式）：字面量 / . / \\d \\D \\w \\W \\s \\S / \\n \\r \\t \\f \\v \\0 \\xHH \\uHHHH /
  标点恒等转义 / 字符类 [...] / 分组 (...) (?:...) (?<name>...) / 交替 | / 量词 * + ? {n,m}（上界 ≤ 32）/
  标志 i、s / 整个模式首尾的锚点 ^ $（顶层不能是交替）。
片段外的模式（反向引用、前后瞻、词边界、不支持的标志 m u y g d v …）记 opaque → unproven（IP150）。`;

export function parseArgs(argv) {
  const out = { command: null, file: null, format: 'text', verbose: false, quiet: false, code: null, help: false, version: false };
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') out.help = true;
    else if (a === '--version') out.version = true;
    else if (a === '--verbose') out.verbose = true;
    else if (a === '--quiet' || a === '-q') out.quiet = true;
    else if (a === '--format' || a.startsWith('--format=')) {
      const v = a === '--format' ? argv[i + 1] : a.slice('--format='.length);
      if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');
      if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);
      out.format = v;
      if (a === '--format') i += 1;
    } else if (a.startsWith('-')) {
      throw new UsageError(`不认识的选项：${a}`);
    } else {
      rest.push(a);
    }
  }
  out.command = rest[0] ?? null;
  if (out.command === 'audit') out.file = rest[1] ?? null;
  if (out.command === 'explain') out.code = rest[1] ?? null;
  return out;
}

export function loadPolicy(path) {
  if (!path) throw new UsageError('缺少策略文件路径：inclproof audit <policy.json>');
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (e) {
    throw new UsageError(`读不到策略文件 ${path}：${e.message}`);
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);
  }
  return validatePolicy(raw);
}

// 返回 { stdout, exitCode }，不直接打印 —— 便于测试断言（铁律 133：结论逻辑必须在可 import 的模块里）。
export function run(argv) {
  const args = parseArgs(argv);

  if (args.version) return { stdout: `inclproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };
  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };
  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };

  if (args.command === 'audit') {
    const policy = loadPolicy(args.file);
    const result = auditPolicy(policy);
    if (args.quiet) {
      // 退出码行必须在屏幕上可见（铁律 128）：--quiet 只折叠发现列表，不折叠退出码。
      const code = exitCodeForVerdict(result.verdict);
      return { stdout: `结论：${result.verdict}\n退出码：${code}`, exitCode: code };
    }
    return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };
  }

  if (args.command === 'rules') {
    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };
  }

  if (args.command === 'explain') {
    if (!args.code) throw new UsageError('缺少规则码：inclproof explain IP101');
    const rule = RULES_BY_CODE.get(args.code.toUpperCase());
    if (!rule) throw new UsageError(`未登记的规则码：${args.code}（可用 inclproof rules 查看全部）`);
    return { stdout: renderExplain(rule), exitCode: EXIT_CODES.SOUND };
  }

  throw new UsageError(`不认识的子命令：${args.command}`);
}

export function renderRules(rules, format) {
  if (format === 'json' || format === 'markdown' || format === 'md') {
    return JSON.stringify(rules.map((r) => ({
      code: r.code, layer: r.layer, severity: r.severity, title: r.title, summary: r.summary, breach: r.breach, witnessKind: r.witnessKind,
    })), null, 2);
  }
  const L = ['规则码总表（按层级）', ''];
  const byLayer = new Map();
  for (const r of rules) {
    if (!byLayer.has(r.layer)) byLayer.set(r.layer, []);
    byLayer.get(r.layer).push(r);
  }
  for (const [layer, list] of byLayer) {
    L.push(`── ${layer} ──`);
    for (const r of list) {
      L.push(`  ${r.code} [${r.severity}] ${r.title}`);
      L.push(`      ${r.summary}`);
    }
    L.push('');
  }
  L.push(`共 ${rules.length} 条规则码。`);
  return L.join('\n');
}

export function renderExplain(rule) {
  return [
    `${rule.code} — ${rule.title}`,
    '',
    `层级：${rule.layer}`,
    `严重度：${rule.severity}${rule.severity === 'warning' ? '（提示，不改变结论）' : ''}`,
    `是否说明「声明的语言关系不成立」：${rule.breach ? '是' : '否'}`,
    '',
    '含义：',
    `  ${rule.summary}`,
    '',
    '判据：',
    rule.witnessKind
      ? `  必须给出一条 ${rule.witnessKind} 形态的见证：结构证明（自动机）给出最短反例，见证层用真实 RegExp 引擎逐项复现；两层不一致则弃权（IP151）。`
      : rule.code === 'IP151'
        ? '  该规则码由结构证明与见证层的交叉核对触发，不需要单独的反例串。'
        : rule.code === 'IP152'
          ? '  自动机状态数超过上限时触发：判定被放弃，结论 unproven，不冒充 sound。'
          : '  策略里有模式超出可证明片段时触发：该模式参与的判定被放弃，结论 unproven。',
  ].join('\n');
}

export { USAGE };
