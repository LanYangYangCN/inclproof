# inclproof

**审一组正则模式策略的语言关系** —— 包含、重叠、遮蔽、空语言。

给它一份白名单 / 首匹配路由表 / 迁移前后对照（`inclproof.policy.v1`），它回答：

- 声明的语言关系**全部成立**（`sound`，退出码 0）？
- 哪条关系**不成立**（`violation`，退出码 1）—— 给出一条**最短反例串**，并用**真实 `RegExp` 引擎**逐项复现；
- 还是**判不了**（`unproven`，退出码 3）—— 模式超出可证明片段、自动机超出预算、或两层证据互相矛盾。
  **不把「不知道」当成「没问题」**。

零运行时依赖 · 纯 ESM · Node ≥ 20.6 · 离线 · MIT。

---

## 1. 解决什么痛点

白名单、网关路由表、迁移前后对照几乎都用正则表达，但配置评审通常靠人眼加几条手写用例：

| 常见场景 | 手写用例漏掉的东西 |
|---|---|
| `allow: ["^/api/"]` 与 `deny: ["^/api/admin"]` 同时存在 | `/api/admin` 同时命中两边 —— 到底是放行还是拒绝？ |
| 首匹配路由表 `["^/admin/", "^/admin/export"]` | 第二条永远轮不到命中（完全遮蔽）；或只被截走一部分（部分遮蔽） |
| 迁移 `\d+` → `\d{2,}` | 单数字 id（`/v1/users/0`）在迁移后不再匹配 —— 回归 |
| `require: ["^/v2/"]` 但没有任何 `allow` 覆盖它 | 必保输入没放行 |
| 某条规则写了却匹配不到任何串（空语言） | 死规则，多半是写错了 |

现有工具大致两类，各有缺口：

- **引擎枚举 / 模糊测试**：跑一批候选串，没找到反例 ≠ 不存在反例；
- **自动机 / SMT 判定**：能回答「包含 / 不包含」，但通常面向 Python / POSIX 方言或只给布尔结论，
  不保证反例串能被 **JavaScript 的真实引擎**复现，遇到反向引用 / 前后瞻等片段外特性也容易直接报错或静默给出错误答案。

**inclproof 的取舍**：

1. **对齐 JavaScript 非 unicode 方言**：字面量、`.`（`s` 标志）、`\d \D \w \W \s \S`、转义、字符类
   （按 Annex B 口径解析 `[\d-a]`）、分组、交替、量词 `{n,m}`（上界 ≤ 32）、`i` / `s` 标志、
   整个模式首尾的锚点；
2. **两层独立证据**：结构证明（AST → 字符集代数 → NFA → DFA → 乘积 BFS 最短反例，**从不构造 `RegExp`**）
   ＋ 见证层（真实 `RegExp.prototype.test` 复现 ＋ 独立 585 条有界枚举探针）。两层不一致 → 弃权（`unproven`）；
3. **每条「不成立」都给最短反例串并逐项复现**（期望值 vs 实际值都打印）；
4. **「策略有问题」与「工具看不懂」分开报告**：`violation` / `unproven` 是两种结论、两个退出码；
5. **三种策略直接建模**：`whitelist`、`routes`（首匹配）、`migration`（`equivalent / superset / subset`）；
6. **零依赖、离线、纯 Node**：`node:test` 测试、无网络、无原生扩展。

### 与同类项目的差异

| 项目 | 侧重 | inclproof 的差异 |
|---|---|---|
| [interegular](https://github.com/MegaIng/interegular) / [greenery](https://github.com/qntm/greenery) | Python 正则的 FSM 交集 / 包含运算 | 面向 JS 方言与三种策略 schema；结构证明 + 真实引擎见证两层证据 |
| [crossfire](https://github.com/lumen-argus/crossfire) | 检测规则（secret scanning / DLP / SAST / YARA / IDS）的重复与重叠 | 额外覆盖首匹配路由遮蔽、迁移回归、必保输入；两层证据与弃权语义 |
| [regexproof](https://github.com/lucas-albers-lz4/regexproof) | 用 Z3 证明正则安全性质（Python + `z3-solver`） | 零依赖纯 JS、离线；可证明片段内用自动机，片段外显式 `opaque` 弃权 |
| [halotukozak/regex](https://github.com/halotukozak-com/regex) | Scala 符号正则代数，精确语言包含 | 直接面向「策略文件」而非库 API；CLI / JSON / Markdown 输出 |

---

## 2. 安装与运行

要求 Node ≥ 20.6，**零运行时依赖**，不需要 `npm install`。

```bash
# 直接跑
node bin/inclproof.mjs audit examples/fixtures/allow-deny-overlap.json

# 或作为本地依赖的命令行（package.json 声明了 bin.inclproof）
npx inclproof audit policy.json --format text
```

命令：

| 命令 | 说明 |
|---|---|
| `inclproof audit <policy.json> [--format text\|json\|markdown\|md] [--verbose] [--quiet]` | 审计一份策略 |
| `inclproof rules [--format …]` | 列出 12 条规则码（按层级） |
| `inclproof explain <规则码>` | 解释某条规则码的含义与判据 |
| `inclproof --version` / `--help` | 版本 / 用法 |

退出码（屏幕最后一行恒为 `退出码：N`，`--quiet` 也保留）：

| 退出码 | 结论 | 含义 |
|---|---|---|
| 0 | `sound` | 策略声明的语言关系全部成立 |
| 1 | `violation` | 至少一条关系被最短反例串与真实引擎证实不成立 |
| 3 | `unproven` | 存在超出可证明片段的模式、超出预算的判定或两层证据矛盾 —— 不冒充 `sound` |
| 2 | 用法错误 | 参数 / 策略结构不合法（`PolicyError` / `UsageError`，绝不静默回落） |

---

## 3. 策略 schema（`inclproof.policy.v1`）

模式条目可以写成字符串，或 `{ "id": "唯一 id", "pattern": "…", "flags": "i|s" }`（默认 id 为 `<列表>-<序号>`，如 `allow-1`）。
`id` 全局唯一；空数组与未知字段都是 `PolicyError`（空输入 = 真空通过，拒绝判定）。

### whitelist —— 白名单

```json
{
  "schema": "inclproof.policy.v1",
  "kind": "whitelist",
  "name": "API 白名单",
  "allow": ["^/api/", { "id": "health", "pattern": "^/health$" }],
  "deny": ["^/api/admin"],
  "require": ["^/api/v1/"]
}
```

`allow` 必填非空；`deny` / `require` 可选。检查：`allow ∩ deny = ∅`、`require ⊆ ⋃ allow`、
每条规则非空语言、后面的 `allow` 是否被更早的 `allow` 完全覆盖。

### routes —— 首匹配路由表

```json
{
  "schema": "inclproof.policy.v1",
  "kind": "routes",
  "name": "网关路由表",
  "routes": ["^/admin/", "^/api/"],
  "expectComplete": false
}
```

`routes` 必填非空；`expectComplete` 可选（默认 `false`，为 `true` 时要求并集覆盖 Σ*）。
检查：完全遮蔽、部分遮蔽（只提示）、空语言、未覆盖输入。

### migration —— 迁移前后对照

```json
{
  "schema": "inclproof.policy.v1",
  "kind": "migration",
  "name": "v1 → v2",
  "before": ["^/v1/users/\\d+$"],
  "after": ["^/v1/users/[0-9]+$"],
  "expect": "equivalent"
}
```

`before` / `after` 必填非空；`expect` 可选：`equivalent`（默认）/ `superset` / `subset`。

### 可证明片段

字面量 / `.` / `\d \D \w \W \s \S` / `\n \r \t \f \v \0 \xHH \uHHHH` / 标点恒等转义 /
字符类 `[...]` / 分组 `(...)` `(?:...)` `(?<name>...)` / 交替 `|` / 量词 `* + ? {n,m}`（上界 ≤ 32）/
标志 `i`、`s` / 整个模式首尾的锚点 `^` `$`（顶层不能是交替）。

片段外的模式（反向引用、前后瞻、词边界 `\b`、标志 `m u y g d v` 等、中间锚点、量词上界 > 32）
记 `opaque`，它参与的判定全部弃权（`IP150`，结论 `unproven`）。

---

## 4. 规则码（12 条 / 5 层）

| 规则码 | 层 | 严重度 | 标题 | 判什么 |
|---|---|---|---|---|
| IP101 | conflict | error | allow-deny-overlap | `allow` 与 `deny` 有交集（最短反例串，双重复现） |
| IP102 | coverage | error | required-not-allowed | `require` 的输入不被任何 `allow` 覆盖 |
| IP112 | coverage | error | uncovered-input | `expectComplete=true` 但存在不匹配任何路由的输入 |
| IP120 | coverage | error | dropped-match | 迁移后丢失：迁移前可匹配、迁移后不再匹配 |
| IP121 | coverage | error | added-match | 迁移后新增：迁移前不匹配、迁移后匹配 |
| IP110 | routing | error | shadowed-route | 路由被更早路由的并集完全覆盖，永远轮不到 |
| IP111 | routing | warning | partial-shadow | 路由与更早路由部分重叠（只提示，不改变结论） |
| IP130 | hygiene | warning | empty-language | 模式匹配不到任何字符串（空语言，只提示） |
| IP131 | hygiene | warning | redundant-allow | `allow` 被更早的 `allow` 并集完全覆盖（冗余，只提示） |
| IP150 | meta | unproven | opaque-pattern | 模式超出可证明片段，相关判定弃权 |
| IP151 | meta | unproven | proof-witness-contradiction | 结构证明与真实引擎复现互相矛盾（仅变异 / 注入触发） |
| IP152 | meta | unproven | analysis-budget-exceeded | 自动机状态数超过上限（NFA 4096 / 乘积 20000），判定放弃 |

`critical` / `error` / `unproven` 会改变结论；`warning` 只进报告「提示」分栏，**不改变结论**。
用 `inclproof rules` 看总表，`inclproof explain IP111` 看单条含义与判据。

---

## 5. 示例输出

### 成立（`sound`，退出码 0）

```console
$ node bin/inclproof.mjs audit examples/fixtures/sound-whitelist.json
策略：健全白名单：允许与拒绝不相交，require 被覆盖（whitelist）
结论：✔ sound（结构证明 holds｜见证 0 条｜发现 0 条）

未发现不成立的声明关系。
结构证明的每条关系都成立，真实引擎复现与独立枚举探针也未能构造出反例。
退出码：0
```

### 不成立（`violation`，退出码 1）—— 重叠

```console
$ node bin/inclproof.mjs audit examples/fixtures/allow-deny-overlap.json
策略：allow 与 deny 重叠：/api/admin 同时命中两边（whitelist）
结论：✘ violation（结构证明 violated｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [错误] IP101 allow-deny-overlap（冲突层）
      allow 规则 allow-api 与 deny 规则 deny-admin 存在共同输入："/api/admin"（长度 10）
      复现：allow-api /^\/api\// → true（期望 true）；deny-admin /^\/api\/admin/ → true（期望 true）

退出码：1
```

### 路由完全遮蔽

```console
$ node bin/inclproof.mjs audit examples/fixtures/routes-shadowed.json
策略：路由被完全遮蔽：第二条永远轮不到（routes）
结论：✘ violation（结构证明 violated｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [错误] IP110 shadowed-route（遮蔽层）
      路由 route-export 被更早的路由（route-admin）完全遮蔽："/admin/export"（长度 13）本应命中它，却被更早规则截走
      复现：route-export /^\/admin\/export$/ → true（期望 true）
      任一命中：route-admin /^\/admin\/.*/ → true（期望至少一个 true）

退出码：1
```

### 只有提示（`sound`，退出码 0）—— warning 不改变结论

```console
$ node bin/inclproof.mjs audit examples/fixtures/routes-partial.json
策略：路由部分遮蔽：一部分被截走，一部分仍可达（仅提示）（routes）
结论：✔ sound（结构证明 holds｜见证 1 条｜发现 1 条）

── 提示（1）· 不改变结论，仅供排查 ────────────────
  [提示] IP111 partial-shadow（遮蔽层）
      路由 route-admin 与更早的路由部分重叠："/admin/export/"（长度 14）被更早规则截走；仍有 "/admin/" 只命中它
      复现：route-admin /^\/admin\/.*/ → true（期望 true）
      任一命中：route-export /^\/admin\/export\/.*/ → true（期望至少一个 true）

退出码：0
```

### 迁移回归

```console
$ node bin/inclproof.mjs audit examples/fixtures/migration-dropped.json
策略：迁移回归：单位数 id 不再匹配（migration）
结论：✘ violation（结构证明 violated｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [错误] IP120 dropped-match（覆盖层）
      迁移后丢失："/v1/users/0"（长度 11）在迁移前可匹配、迁移后不再匹配
      复现：v2 /^\/v1\/users\/\d{2,}$/ → false（期望 false）
      任一命中：v1 /^\/v1\/users\/\d+$/ → true（期望至少一个 true）

退出码：1
```

### 超出可证明片段（`unproven`，退出码 3 —— 不冒充 `sound`）

```console
$ node bin/inclproof.mjs audit examples/fixtures/opaque-flag.json
策略：m 标志（多行锚点）超出可证明片段 → 弃权（whitelist）
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [未决] IP150 opaque-pattern（元层）
      模式 allow-multiline（allow，/^\/api\/$/m）超出可证明片段：flag:m。它参与的包含 / 重叠关系无法判定

── 模型外行为与弃权（1）────────────────────────────
  opaque：allow-multiline（allow）/^\/api\/$/m 超出可证明片段：flag:m
  结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

### 多处问题叠加（分栏 + 提示）

```console
$ node bin/inclproof.mjs audit examples/fixtures/multi-bug.json
策略：多处问题叠加：重叠 + 必保未覆盖 + 冗余 allow（whitelist）
结论：✘ violation（结构证明 violated｜见证 3 条｜发现 3 条）

── 会改变结论的发现（2）──────────────────────────────
  [错误] IP101 allow-deny-overlap（冲突层）
      allow 规则 allow-api 与 deny 规则 deny-admin 存在共同输入："/api/admin"（长度 10）
      复现：allow-api /^\/api\// → true（期望 true）；deny-admin /^\/api\/admin/ → true（期望 true）
  [错误] IP102 required-not-allowed（覆盖层）
      require 规则 req-v2 的输入 "/v2/"（长度 4）不被任何 allow 规则覆盖
      复现：req-v2 /^\/v2\// → true（期望 true）；allow-api /^\/api\// → false（期望 false）；allow-api-v1 /^\/api\/v1$/ → false（期望 false）

── 提示（1）· 不改变结论，仅供排查 ────────────────
  [提示] IP131 redundant-allow（卫生层）
      allow 规则 allow-api-v1 被更早的 allow 规则（allow-api）完全覆盖：冗余（覆盖检查探索了 10 个状态）
      见证：抽样 1 条最短接受串（"/api/v1"），每条都命中覆盖规则（allow-api）

退出码：1
```

### 只看结论（`--quiet`，退出码行仍保留）

```console
$ node bin/inclproof.mjs audit examples/fixtures/multi-bug.json --quiet
结论：violation
退出码：1
```

### 机器可读输出

`--format json` 返回固定键序 `{ schema, policy, kind, verdict, exitCode, proof, witnessCount, witnesses, probe, contradictions, findings }`；
`--format markdown` / `md` 输出 Markdown 报告；`--verbose` 追加每条见证的形态行
（`见证形态：…｜复现引擎：真实 RegExp.prototype.test｜已复现：true`）。

---

## 6. 依赖清单与部署

| 项 | 值 |
|---|---|
| 运行时依赖 | **无**（`dependencies` 为空） |
| 开发依赖 | **无**（测试用内置 `node:test`） |
| 运行时 | Node.js ≥ 20.6（纯 ESM，`node:` 前缀内置模块） |
| 网络 | 不需要，全部离线 |
| 安装 | 不需要 `npm install`；或 `npm i -g inclproof` / `npx inclproof` |
| 入口 | `bin/inclproof.mjs`（CLI）；`src/index.mjs`（库，88 个导出） |
| 库导出 | `.`（全部）、`./policy`、`./audit`、`./rules` |

部署形态：单目录拷走即可运行；也可作为 npm 包发布或放进 CI 里对策略文件做门禁。

---

## 7. 测试与门禁

**225 个用例**（`node:test`，零依赖）。七道门禁一次跑完：

```bash
npm run gates     # test → sync → check:readme → mutate → stress → crosscheck → demo
```

| 门禁 | 命令 | 检查什么 |
|---|---|---|
| ① 单元测试 | `npm test` | 225 个用例：10 个测试文件覆盖 charset / parse / policy / automaton / proof / witness / audit / verdict / report / cli / index |
| ② 规则同步 + 分层 | `npm run sync` | 12 条规则码在 rules / witness / audit / README 四处一致；`src/` 实际 import 方向与 `ARCHITECTURE.md` 分层表逐条一致 |
| ③ README 对账 | `npm run check:readme` | 每个 ```console 块真跑、输出逐字节一致、末行退出码一致；用例数三向对齐（文档 = 静态 `test(` = 实跑 `# tests`）；项目树 sha256 前后一致 |
| ④ 变异测试 | `npm run mutate` | 92 条源码变异必须全部被指定用例杀死；10 条对账脚本受控实验必须全部被抓（存活 / 指错 / 无效 / 漏检都为 0） |
| ⑤ 确定性压测 | `npm run stress` | 123 条命令 × 3 轮逐字节相同（246 次比对）；库级重跑 33 项一致；受控实验 5 项（比对器会红、换 `cwd`/`TMPDIR` 不变） |
| ⑥ 外部对账 | `npm run crosscheck` | 字符集常量 5 组 × 65536 码元与真实 `RegExp` 逐点一致；`csFold` 全码元候选对与 `/x/i` 一致；47 个模式 × 585 条串解析 + 自动机对账；16 条见证复核（含最短性枚举）；17 条 holds 关系 × 585 条探针无反例；受控实验 4 项 |
| ⑦ 演示 | `npm run demo` | 7 个场景（三种结论）端到端断言，输出「7 个场景全过」 |

---

## 8. 设计取舍与已知边界

- **只证明片段内的事**：片段外的模式不会「猜一个答案」，而是登记 `opaque` → `unproven`（退出码 3）。
- **`i` 标志按 JS 引擎的规范像折叠**（`csFold`），它不满足 `fold(¬S) = ¬fold(S)`，因此取反后再折叠的口径与引擎一致而非想当然。
- **无锚点的模式 = `Σ* · L · Σ*`**：单独的 `^` 剥锚后是空串语言 `{ε}`，`^$` 只接受空串。
- **Annex B 口径**：`[\d-a]` 在非 unicode 模式下被 JS 解析为 `\d`、`-`、`a`，本工具按同一口径解析而不是当成错误。
- **有界探针**：独立枚举探针恒用 8 字符字母表、长度 ≤ 3（585 条串），只用于交叉验证 `holds` 关系；它不是完备性证明，完备性来自自动机。
- **预算**：NFA 状态数 > 4096 或乘积状态数 > 20000 → 放弃该判定（`IP152`，`unproven`），不冒充 `sound`。
- **不检查的东西**：迁移对照中「同一侧两条规则重叠」不构成迁移差异；路由表中「不相邻路由重叠」在首匹配语义下不单独构成缺陷 —— 这两类观察刻意不收录，避免把无害配置报成问题。
- **已知不覆盖**：Unicode 模式（`u` / `v`）及其属性转义、`m` 多行锚点、前后瞻、反向引用 —— 均记为 `opaque`。

---

## 9. 目录结构

```
inclproof/
├── bin/inclproof.mjs          CLI 入口
├── src/
│   ├── charset.mjs            码元区间集合代数、csFold、字符集常量
│   ├── errors.mjs             UsageError / PolicyError / UnsupportedError / BudgetExceeded
│   ├── rules.mjs              12 条规则码、5 层、finding()
│   ├── verdict.mjs            三值结论与退出码
│   ├── version.mjs            版本
│   ├── parse.mjs              片段内正则解析 → AST；片段外 UnsupportedError
│   ├── policy.mjs             inclproof.policy.v1 校验与归一
│   ├── automaton.mjs          字母表划分、NFA/DFA、乘积 BFS 最短反例
│   ├── proof.mjs              结构证明：关系表 + opaque + budget
│   ├── witness.mjs            真实 RegExp 复现 + 585 条独立探针
│   ├── audit.mjs              发现合成 + crossCheck 四段核对
│   ├── report.mjs             text / json / markdown 渲染
│   ├── cli.mjs                参数、载入、run()、rules / explain
│   └── index.mjs              公开 API
├── examples/
│   ├── demo.mjs               7 个场景演示
│   └── fixtures/*.json        38 个夹具（合法 28 + 非法 10）
├── test/*.test.mjs            225 个用例
├── scripts/
│   ├── check-rules-sync.mjs   门禁②
│   ├── check-readme-commands.mjs 门禁③
│   ├── mutate.mjs             门禁④
│   ├── stress.mjs             门禁⑤
│   └── crosscheck.mjs         门禁⑥
├── ARCHITECTURE.md            分层、两层证据、关系表、数据流
├── README.md
└── LICENSE                    MIT
```

## 10. 许可

MIT © 2026 LanYangYangCN
