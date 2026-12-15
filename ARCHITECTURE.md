# inclproof 架构说明

inclproof 审一组**正则模式策略**（白名单 / 首匹配路由表 / 迁移前后对照）声明的语言关系：
包含、重叠、遮蔽、空语言。每条「不成立」的结论都必须给出**最短反例串**，并由**真实 `RegExp` 引擎**复现；
超出可证明片段或超出预算的判定**弃权（unproven）**，绝不冒充 `sound`。零运行时依赖，离线。

## 1. 分层与依赖方向

依赖只能向下，且必须落在「允许 import」列内 —— 这张表由 `npm run sync` 解析 `src/` 的实际
`import` 方向逐条核对（铁律 164：分层必须由门禁解析断言，否则只是文字）。

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | charset, errors, rules, verdict, version | （无内部依赖） |
| L1 | parse | L0 |
| L2 | policy, automaton | L0, L1 |
| L3 | proof, witness | L0–L2 |
| L4 | audit | L0–L3 |
| L5 | report | L0 |
| L6 | cli | L0–L5 |
| L7 | index | L0–L6 |

实际 import 关系（由门禁核对）：

- `parse` → `errors`, `charset`
- `policy` → `errors`, `parse`
- `automaton` → `errors`, `charset`
- `proof` → `errors`, `rules`, `policy`, `charset`, `automaton`
- `witness` → `rules`, `policy`, `charset`, `automaton`
- `audit` → `proof`, `witness`, `rules`, `verdict`
- `report` → `rules`, `verdict`
- `cli` → `policy`, `audit`, `report`, `verdict`, `errors`, `version`, `rules`
- `index` → 其余全部模块

## 2. 两层独立证据

| 层 | 模块 | 看什么 | 绝不做什么 |
|---|---|---|---|
| 结构证明 | `automaton.mjs` + `proof.mjs` | AST → 字符集代数 → NFA → DFA → 乘积自动机 / 最短路径 | 不构造 `RegExp`、不调用引擎 |
| 见证层 | `witness.mjs` | 真实 `new RegExp(pattern, flags).test(str)` 复现反例；独立的 585 条有界枚举探针 | 不做自动机推导，只信引擎 |

`audit.mjs` 的 `crossCheck()` 做四段核对，任一段不一致就发 `IP151` 并弃权（`unproven`）：

1. 每条被判 `violated` 的关系必须有一条已复现的见证，或已登记矛盾；
2. 每条带 `witnessKind` 的规则码发现必须有一条**同形态**且 `reproduced === true` 的见证；
3. 见证只能为被判 `violated` 的关系作证，且规则码 / 形态必须对得上；
4. 发现里的 breach 规则码与结构证明的 `holds / violated` 必须同向。

「策略有问题（violation）」与「证据无效（unproven）」因此是两种分开报告的结论。

## 3. 关系表（结构证明产出什么）

每条关系 `{ id, code, claim, status, subject, detail, witnessSpec, probeWhenHolds, probeWhenViolated }`，
`status` 只有 `holds / violated`；`violated` 时附 `witnessSpec`（最短反例串与长度）。

| kind | 关系 id | claim | 规则码 | 形态 | 严重度 |
|---|---|---|---|---|---|
| whitelist | `nonempty:<id>` | L(id) ≠ ∅ | IP130 | empty | warning |
| whitelist | `conflict:<a>*<d>` | L(a) ∩ L(d) = ∅ | IP101 | in-both | error |
| whitelist | `cover:<rq>` | L(rq) ⊆ ⋃ allow | IP102 | in-required-not-allow | error |
| whitelist | `redundant:<a>` | L(a) ⊄ ⋃ 更早 allow | IP131 | covered | warning |
| routes | `nonempty:<id>` | L(id) ≠ ∅ | IP130 | empty | warning |
| routes | `shadow:<r>` | L(r) ∩ ⋃ 更早 routes = ∅ | IP110 / IP111 | shadowed / partial-shadow | error / warning |
| routes | `complete` | Σ* ⊆ ⋃ routes（仅 `expectComplete:true`） | IP112 | uncovered | error |
| migration | `nonempty:<id>` | L(id) ≠ ∅ | IP130 | empty | warning |
| migration | `migration:dropped` | L(before) ⊆ L(after)（equivalent / superset） | IP120 | in-before-not-after | error |
| migration | `migration:added` | L(after) ⊆ L(before)（equivalent / subset） | IP121 | in-after-not-before | error |

不生成关系、单独登记为弃权的情况：

- **opaque**（IP150）：语法合法但超出可证明片段的模式（反向引用、前后瞻、词边界、`m u y g d v` 等标志、
  中间锚点、量词上界 > 32、顶层交替带锚点）—— 它参与的判定全部放弃；
- **budget**（IP152）：NFA 状态数 > 4096 或乘积状态数 > 20000 —— 该关系判定放弃。

元层规则码：`IP150 opaque-pattern`（unproven）、`IP151 proof-witness-contradiction`（unproven，仅变异 /
注入测试触发）、`IP152 analysis-budget-exceeded`（unproven）。

## 4. 结论与退出码

`verdict.mjs` 是唯一的结论来源（铁律 133：结论逻辑在可 import 的模块里）：

- `DECIDING_SEVERITIES = ['critical', 'error', 'unproven']` 才改变结论；`warning` 只进报告「提示」分栏；
- 有 `violation` → 退出码 1；否则有 `unproven` → 退出码 3；否则 `sound` → 退出码 0；
- 用法 / 策略结构错误 → 退出码 2（`UsageError` / `PolicyError`，绝不静默回落）。

退出码行由 `report.mjs` 统一追加为输出的最后一行，`--quiet` 也保留（铁律 128 / 165）。

## 5. 数据流

```
policy.json
  │  validatePolicy()            L2 policy.mjs：schema / kind / 字段 / 唯一 id / 空数组 / 语法
  ▼
policy { kind, allow?, deny?, require?, routes?, before?, after?, expectComplete?, expect? }
  │
  ├─► provePolicy()              L3 proof.mjs
  │     ├─ opaquePatterns()      超出片段 → opaque[]
  │     ├─ buildAlphabet()       每个 AST 的字符集代表字符 + 边界字符 → 有限字母表
  │     ├─ compilePattern()      AST → NFA（Glushkov / Thompson 式，状态预算 4096）
  │     ├─ makeDfa()             NFA → DFA（子集构造）
  │     └─ searchProduct() / shortestAccepted() / shortestUncovered()
  │                              BFS 最短反例（乘积预算 20000）
  ▼
proof { status, relations[], opaque[], budget[] }
  │
  ├─► collectWitnesses()         L3 witness.mjs
  │     ├─ 对每条 violated 关系：真实 RegExp.prototype.test 逐项复现（reproduced）
  │     ├─ 独立有界枚举探针：probeAlphabet 恒 8 字符 × 长度 ≤ 3 = 585 条串
  │     └─ 对每条 holds 关系：585 条串上重跑引擎，若发现反例 → contradiction
  ▼
witnesses[], contradictions[], probe
  │
  ├─► auditPolicy()              L4 audit.mjs：发现合成 + crossCheck() 四段核对 → findings[] + verdict
  ▼
result { policy, kind, proof, witnesses, probe, contradictions, findings, verdict }
  │
  ├─► render()                   L5 report.mjs：text / json / markdown / md
  └─► run()                      L6 cli.mjs：参数、文件载入、退出码
```

## 6. 各模块职责

| 模块 | 层 | 职责 |
|---|---|---|
| `charset.mjs` | L0 | 码元区间集合代数（并 / 交 / 补 / 包含 / 大小）、`csFold`（`i` 标志的规范像）、常量字符集 `CS_ALL / CS_DIGIT / CS_WORD / CS_SPACE / CS_DOT`、代表字符与可读显示 |
| `errors.mjs` | L0 | 四类错误：`UsageError`、`PolicyError`、`UnsupportedError`（opaque 原因）、`BudgetExceeded` |
| `rules.mjs` | L0 | 12 条规则码、5 层、严重度表、`BREACH_CODES`、`WITNESS_KINDS`、`finding()`（未登记规则码直接抛错） |
| `verdict.mjs` | L0 | 三值结论、退出码表、`effectOfSeverity`、`verdictFromFindings`、`exitCodeForVerdict`、`combineProofStatuses` |
| `version.mjs` | L0 | `VERSION` |
| `parse.mjs` | L1 | 正则片段解析：剥首尾锚点、顶层交替、量词 `{n,m}`（上界 32）、字符类（含 Annex B `[\d-a]` 口径）、转义、`i` / `s` 标志；片段外抛 `UnsupportedError(reason)` |
| `policy.mjs` | L2 | 策略校验与规范化：`schema`、`kind`、字段白名单、空数组拒绝、id 唯一、条目编译（parsed / opaque） |
| `automaton.mjs` | L2 | `fullAst`（无锚点侧补 `Σ*`）、`buildAlphabet`、NFA 编译、并集、子集构造、乘积搜索 `inter / diff`、最短接受串 / 最短未覆盖串、接受串抽样 |
| `proof.mjs` | L3 | 按 `kind` 生成关系表，登记 opaque 与 budget，给出 `proof.status`（`holds / violated / unproven`） |
| `witness.mjs` | L3 | `KIND_OF_CODE`、`probeAlphabet`（恒 8 字符）、`enumerateStrings`（长度 ≤ 3）、真实引擎复现、独立探针、矛盾登记 |
| `audit.mjs` | L4 | `auditPolicy()` 合成发现与结论；`crossCheck()` 四段一致性核对 |
| `report.mjs` | L5 | 四种输出：`text`（分栏 + 退出码行）、`json`（固定键序）、`markdown` / `md`；`--verbose` 追加见证形态 |
| `cli.mjs` | L6 | `parseArgs`、`loadPolicy`、`run`（返回 `{stdout, exitCode}`，不直接打印）、`rules` / `explain` 渲染、`USAGE` |
| `index.mjs` | L7 | 公开 API 入口（88 个导出） |

## 7. 确定性约定

- **有限字母表**：每个 AST 的字符集各取一个代表字符，加上边界字符，组成排序后的有限字母表；
  DFA 转移只依赖「代表字符属于哪个集合」，因此最短反例串在给定字母表顺序下唯一。
- **BFS 最短**：`searchProduct` / `shortestAccepted` / `shortestUncovered` 按长度逐层扩展，先到先得；
  同一层内按字母表顺序入队，结果可复现。
- **探针恒 8 字符、长度 ≤ 3**：`probeAlphabet` 不足 8 个时用默认字符补齐，`enumerateStrings` 枚举
  `1 + 8 + 64 + 512 = 585` 条串，不依赖策略规模。
- **见证只信真实引擎**：`reproduced` 由 `new RegExp(pattern, flags).test(str)` 的实际返回值决定。
- **输出逐字节稳定**：`npm run stress` 对 123 条命令 × 3 轮逐字节比对，并换 `cwd` / `TMPDIR` 重跑验证不变。

## 8. 门禁

| 脚本 | 看什么 |
|---|---|
| `npm test` | 225 个用例（`node:test`，零依赖） |
| `npm run sync` | 规则码在 rules / witness / audit / README 四处一致；`src/` 实际 import 与本文第 1 节分层表一致 |
| `npm run check:readme` | README 每个 ```console 块真跑、逐字节一致、末行退出码一致；用例数三向对齐（文档 = 静态 `test(` = 实跑 `# tests`）；项目树 sha256 前后一致 |
| `npm run mutate` | 92 条源码变异必须全部被指定用例杀死；10 条对账脚本受控实验必须全部被抓 |
| `npm run stress` | 123 条命令 × 3 轮逐字节相同；库级重跑 33 项一致；受控实验 5 项 |
| `npm run crosscheck` | 字符集常量 / `csFold` 与真实引擎逐码元对账；47 个模式 × 585 条串对账；见证复核与 holds 探针；受控实验 4 项 |
| `npm run demo` | 7 个场景（三种结论）端到端断言 |
| `npm run gates` | 依次跑完以上全部门禁 |
