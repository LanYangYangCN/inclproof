// 演示：一条命令看完 inclproof 能回答的七个问题。node examples/demo.mjs
//   1. sound-whitelist.json      —— 允许与拒绝不相交、require 被覆盖 → sound
//   2. allow-deny-overlap.json   —— allow 与 deny 在 "/api/admin" 上重叠 → violation（最短反例串 + 真实引擎复现）
//   3. routes-shadowed.json      —— 第二条路由被更早路由完全遮蔽 → violation
//   4. routes-partial.json       —— 部分遮蔽只有提示（IP111），不改变结论 → sound
//   5. migration-dropped.json    —— 迁移后丢失单数字 id → violation（最短反例串 "/v1/users/0"）
//   6. opaque-backref.json       —— 反向引用超出可证明片段 → unproven，不冒充 sound
//   7. budget-exceeded.json      —— 嵌套量词超过 NFA 状态上限 → unproven（IP152）
//
// 每个场景都断言「结论 + 退出码」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SCENARIOS = [
  { file: 'sound-whitelist.json', verdict: 'sound', exit: EXIT_CODES.SOUND, note: '允许与拒绝不相交，require 被 allow 覆盖' },
  { file: 'allow-deny-overlap.json', verdict: 'violation', exit: EXIT_CODES.VIOLATION, note: 'allow 与 deny 在 "/api/admin" 上重叠' },
  { file: 'routes-shadowed.json', verdict: 'violation', exit: EXIT_CODES.VIOLATION, note: '第二条路由被更早路由完全遮蔽' },
  { file: 'routes-partial.json', verdict: 'sound', exit: EXIT_CODES.SOUND, note: '部分遮蔽只有提示（IP111），不改变结论' },
  { file: 'migration-dropped.json', verdict: 'violation', exit: EXIT_CODES.VIOLATION, note: '迁移后丢失单数字 id，最短反例 "/v1/users/0"' },
  { file: 'opaque-backref.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, note: '反向引用超出可证明片段：不知道就是不知道' },
  { file: 'budget-exceeded.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, note: '嵌套量词超过 NFA 状态上限（IP152）' },
];

const out = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const ok = result.verdict === sc.verdict && code === sc.exit;
  if (!ok) failures += 1;
  rows.push({ file: sc.file, verdict: result.verdict, exit: code, expectVerdict: sc.verdict, expectExit: sc.exit, ok, note: sc.note });
  out.push(render(result, 'text'));
}

const lines = [];
lines.push('inclproof 演示：七个策略，三种结论（全部离线，零网络）');
lines.push('');
lines.push(out.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit}）`;
  lines.push(`  ${mark} ${r.file.padEnd(28)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
