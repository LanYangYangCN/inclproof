#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试真的会红（而且红在该红的用例上）。
//
// 每条变异都写清楚：
//   file/find/replace  —— 变异点（铁律 159：find 必须在目标文件里**唯一**，否则会落到别的函数上）
//   why                —— 这条变异模拟的是什么缺陷
//   expect             —— 必须由哪一条用例失败来抓（铁律 129/139：断言必须因果上由该变异直接决定）
//
// 状态：
//   被杀   —— 测试失败且失败集合里含 expect 指定的用例
//   存活   —— 全部用例仍绿（说明断言没覆盖到这条缺陷）
//   指错   —— 测试红了，但 expect 指定的用例没红（变异点或 expect 选错了）
//   无效   —— 变异点在文件里找不到，或出现不止一次
//
// 另外对 scripts/check-rules-sync.mjs 做受控实验（铁律 136）：故意把规则表 / 见证形态 /
// README / 分层表改错，确认同步门禁真的会退出非 0，而不是永远打印「通过」。

import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, cpSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');

const MUTATIONS = [
  // ── src/charset.mjs ──────────────────────────────────────────
  {
    id: 'M001',
    file: 'src/charset.mjs',
    find: 'if (last && lo <= last[1] + 1) {',
    replace: 'if (last && lo < last[1]) {',
    why: 'csNormalize 不合并相邻区间（[1,3] 与 [4,4] 被拆成两段）',
    expect: 'csNormalize 合并重叠与相邻区间并排序',
  },
  {
    id: 'M002',
    file: 'src/charset.mjs',
    find: 'if (lo > cur) out.push([cur, lo - 1]);',
    replace: 'if (lo > cur) out.push([cur, lo]);',
    why: 'csComplement 的补集区间多含右边界码元（a 的补集把 a 自己也补进去了）',
    expect: 'csComplement 是相对全码元空间的补集',
  },
  {
    id: 'M003',
    file: 'src/charset.mjs',
    find: 't[c] = c >= 128 && uc < 128 ? c : uc;',
    replace: 't[c] = uc;',
    why: '大小写折叠把非 ASCII 折回 ASCII（Kelvin 符号被当成 K、ſ 被当成 S）',
    expect: 'canonicalCode：ASCII 大写、非 ASCII 折到非 ASCII、不折回 ASCII',
  },
  {
    id: 'M004',
    file: 'src/charset.mjs',
    find: 'const hit = inImage[table[c]] === 1;',
    replace: 'const hit = inImage[c] === 1;',
    why: 'csFold 只看自身是否在集合里（fold({k}) 丢掉小写 k，只剩 K）',
    expect: 'csFold 单例：k 折叠出 K 与 k，不含 Kelvin',
  },
  {
    id: 'M005',
    file: 'src/charset.mjs',
    find: 'export const CS_DOT = Object.freeze([[0x00, 0x09], [0x0B, 0x0C], [0x0E, 0x2027], [0x202A, MAX_CODE]]);',
    replace: 'export const CS_DOT = Object.freeze([[0x00, 0x0A], [0x0B, 0x0C], [0x0E, 0x2027], [0x202A, MAX_CODE]]);',
    why: 'CS_DOT 把换行 \\n 也算进 .（与真实引擎 /./ 不一致）',
    expect: '常量字符集与真实 RegExp 一致：\\d \\w \\s .（全 65536 码元抽样点）',
  },
  {
    id: 'M006',
    file: 'src/charset.mjs',
    find: "if (c === 0x22) return '\\\\\"';",
    replace: "if (c === 0x22) return '\"';",
    why: 'displayChar 不转义双引号（displayString 输出的串无法被安全还原）',
    expect: 'displayChar 与 displayString 转义控制字符与非 ASCII',
  },

  // ── src/parse.mjs ────────────────────────────────────────────
  {
    id: 'M007',
    file: 'src/parse.mjs',
    find: "max = m[2] === undefined ? min : (m[2] === '' ? null : Number(m[2]));",
    replace: 'max = m[2] === undefined ? min : Number(m[2]);',
    why: '量词 {n,} 的上界变成 NaN（回归：曾把 a{3,} 解析成 max:NaN）',
    expect: '量词 * + ? {n} {n,} {n,m} 与惰性后缀',
  },
  {
    id: 'M008',
    file: 'src/parse.mjs',
    find: "if (min > MAX_REPEAT || (max !== null && max > MAX_REPEAT)) throw new UnsupportedError('repeat-bound');",
    replace: "if (min > MAX_REPEAT || (max !== null && max > MAX_REPEAT + 1)) throw new UnsupportedError('repeat-bound');",
    why: '量词上界放宽到 33（a{33} 不再判 opaque，自动机状态可能爆炸）',
    expect: '量词上界 > 32 → opaque：repeat-bound',
  },
  {
    id: 'M009',
    file: 'src/parse.mjs',
    find: "if (src.endsWith('$') && !isEscapedAt(src, src.length - 1)) {",
    replace: "if (src.endsWith('$')) {",
    why: '转义的 \\$ 结尾被误当成结尾锚点',
    expect: '转义的 \\$ 结尾不算锚点',
  },
  {
    id: 'M010',
    file: 'src/parse.mjs',
    find: 'return n % 2 === 1;',
    replace: 'return n > 0;',
    why: 'isEscapedAt 不数奇偶（双反斜杠后的 $ 被误当成转义字面量）',
    expect: '双反斜杠后的 $ 仍是锚点',
  },
  {
    id: 'M011',
    file: 'src/parse.mjs',
    find: "if ((anchoredStart || anchoredEnd) && p.topLevelAlt) throw new UnsupportedError('anchors-with-alternation');",
    replace: "if ((anchoredStart || anchoredEnd) && p.topLevelAlt && false) throw new UnsupportedError('anchors-with-alternation');",
    why: '顶层交替带锚点不再判 opaque（^a|b$ 的锚点只作用于部分分支，语义不同）',
    expect: '顶层交替带锚点 → opaque：anchors-with-alternation',
  },
  {
    id: 'M012',
    file: 'src/parse.mjs',
    find: "return { type: 'char', set: this.dotAll ? CS.CS_ALL : CS.CS_DOT };",
    replace: "return { type: 'char', set: CS.CS_DOT };",
    why: 's 标志被忽略（. 永远不含换行）',
    expect: '. 默认不匹配换行，s 标志下匹配全部码元',
  },
  {
    id: 'M013',
    file: 'src/parse.mjs',
    find: 'return this.ignoreCase ? CS.csFold(set) : set;',
    replace: 'return set;',
    why: 'i 标志被忽略（字面量与字符类不做大小写折叠）',
    expect: 'i 标志折叠字面量与字符类',
  },
  {
    id: 'M014',
    file: 'src/parse.mjs',
    find: "case 'd': return { set: CS.CS_DIGIT, single: null };",
    replace: "case 'd': return { set: CS.CS_WORD, single: null };",
    why: '\\d 被解析成 \\w（数字集合多出字母与下划线）',
    expect: '字符类转义：\\d \\D \\w \\W \\s \\S 与类内 \\b（退格）',
  },
  {
    id: 'M015',
    file: 'src/parse.mjs',
    find: "if (nx !== undefined && nx >= '0' && nx <= '9') throw new UnsupportedError('legacy-octal');",
    replace: "if (false) throw new UnsupportedError('legacy-octal');",
    why: '旧式八进制 \\01 不再判 legacy-octal（被拆成 NUL + 反向引用）',
    expect: '控制转义 / Unicode 属性 / \\u{...} / 旧式八进制 → opaque',
  },
  {
    id: 'M016',
    file: 'src/parse.mjs',
    find: "if (!/^[0-9a-fA-F]{2}$/.test(h)) throw new UnsupportedError('bad-hex-escape');",
    replace: "if (!/^[0-9a-fA-F]{2}$/.test(h) && false) throw new UnsupportedError('bad-hex-escape');",
    why: '不合法的 \\x 转义（\\x4）被当成合法码元而不是 opaque',
    expect: '不合法的 \\x / \\u 转义 → opaque（合法但非本义）',
  },
  {
    id: 'M017',
    file: 'src/parse.mjs',
    find: 'if (/[A-Za-z]/.test(ch)) throw new UnsupportedError(`identity-escape:\\\\${ch}`);',
    replace: 'if (false) throw new UnsupportedError(`identity-escape:\\\\${ch}`);',
    why: '未知字母恒等转义 \\a 不再判 opaque（JS 把它当字面量 a，但这是实现相关的）',
    expect: '未知字母恒等转义 → opaque：identity-escape',
  },
  {
    id: 'M018',
    file: 'src/parse.mjs',
    find: 'if (negate) set = CS.csComplement(set);',
    replace: 'if (negate && false) set = CS.csComplement(set);',
    why: '字符类取反 [^...] 被忽略（取反类变成正类）',
    expect: '字符类区间与取反',
  },
  {
    id: 'M019',
    file: 'src/parse.mjs',
    find: "          // Annex B：`[\\d-a]` 实测解析为 \\d、'-'、'a'\n          set = CS.csUnion(set, atom.set);\n          set = CS.csUnion(set, CS.csSingleton(0x2D));\n          this.i += 1; // '-'",
    replace: "          // Annex B：`[\\d-a]` 实测解析为 \\d、'-'、'a'\n          set = CS.csUnion(set, atom.set);\n          this.i += 1; // '-'",
    why: 'Annex B 的 [\\d-a] 丢掉字面量 -（少了一个码元）',
    expect: 'Annex B：[\\d-a] 与 [a-\\d] 都解析为 数字、-、a',
  },
  {
    id: 'M020',
    file: 'src/parse.mjs',
    find: "if (this.s.startsWith('(?:', this.i)) {",
    replace: "if (this.s.startsWith('(?:', this.i) && false) {",
    why: '非捕获组 (?:...) 不再被识别（落到 (? 分支被判 opaque）',
    expect: '分组：捕获组、非捕获组、命名组都返回内层 AST',
  },
  {
    id: 'M021',
    file: 'src/parse.mjs',
    find: 'this.topLevelAlt = options.length > 1;',
    replace: 'this.topLevelAlt = options.length > 0;',
    why: 'topLevelAlt 对单分支也置真（^a$ 被误判成顶层交替带锚点）',
    expect: '锚点只在首尾被剥掉：^a$',
  },
  {
    id: 'M022',
    file: 'src/parse.mjs',
    find: "if (c === '^' || c === '$') throw new UnsupportedError('anchor-in-middle');",
    replace: "if (false) throw new UnsupportedError('anchor-in-middle');",
    why: '中间锚点不再判 opaque（a^b 被解析成字面量 ^）',
    expect: '中间锚点 → opaque：anchor-in-middle',
  },
  {
    id: 'M023',
    file: 'src/parse.mjs',
    find: 'if (!SUPPORTED_FLAGS.includes(f)) throw new UnsupportedError(`flag:${f}`);',
    replace: 'if (!SUPPORTED_FLAGS.includes(f) && false) throw new UnsupportedError(`flag:${f}`);',
    why: '不支持的标志（m / u / y …）不再判 opaque，被当作普通模式解析',
    expect: '不支持的标志 → opaque：flag:<f>',
  },

  // ── src/policy.mjs ───────────────────────────────────────────
  {
    id: 'M024',
    file: 'src/policy.mjs',
    find: 'if (rawList.length === 0) throw new PolicyError(`${listName} 不能为空数组（空输入 = 真空通过，拒绝判定）`);',
    replace: 'if (rawList.length === 0) return [];',
    why: '空数组被当成空列表接受（空输入 = 真空通过，铁律 5 的反面）',
    expect: '必填列表缺失 / 非数组 / 空数组都是 PolicyError',
  },
  {
    id: 'M025',
    file: 'src/policy.mjs',
    find: 'if (ids.has(id)) throw new PolicyError(`规则 id 重复：${JSON.stringify(id)}（id 必须在整份策略内唯一）`);',
    replace: 'if (ids.has(id) && false) throw new PolicyError(`规则 id 重复：${JSON.stringify(id)}（id 必须在整份策略内唯一）`);',
    why: '重复 id 不再被拒（跨列表重名会静默覆盖关系）',
    expect: 'id 在整份策略内唯一（跨列表也算）',
  },
  {
    id: 'M026',
    file: 'src/policy.mjs',
    find: "let expect = 'equivalent';",
    replace: "let expect = 'superset';",
    why: 'migration 的默认 expect 从 equivalent 变成 superset（默认口径变松）',
    expect: '合法 migration：expect 默认 equivalent',
  },
  {
    id: 'M027',
    file: 'src/policy.mjs',
    find: 'if (e instanceof UnsupportedError) return { id, list, pattern, flags, opaque: { reason: e.reason }, parsed: null };',
    replace: 'if (e instanceof UnsupportedError) throw e;',
    why: '超出可证明片段的模式被抛成错误（不再是 opaque → unproven）',
    expect: '超出可证明片段 → 条目记为 opaque（带 reason），不抛错',
  },
  {
    id: 'M028',
    file: 'src/policy.mjs',
    find: 'if (!allowedKeys.includes(key)) throw new PolicyError(`未知字段 ${JSON.stringify(key)}（${kind} 允许的字段：${allowedKeys.join(\'、\')}）`);',
    replace: 'if (!allowedKeys.includes(key) && false) throw new PolicyError(`未知字段 ${JSON.stringify(key)}（${kind} 允许的字段：${allowedKeys.join(\'、\')}）`);',
    why: '未知字段被静默忽略（拼错的 require 变成「没有 require」）',
    expect: '未知字段是 PolicyError（按 kind 区分允许字段）',
  },
  {
    id: 'M029',
    file: 'src/policy.mjs',
    find: "if (policy.kind === 'whitelist') return [...policy.allow, ...policy.deny, ...policy.require];",
    replace: "if (policy.kind === 'whitelist') return [...policy.require, ...policy.allow, ...policy.deny];",
    why: 'patternsOf 的规范顺序被打乱（require 跑到 allow 前面）',
    expect: 'patternsOf 的规范顺序：allow → deny → require / before → after',
  },

  // ── src/automaton.mjs ────────────────────────────────────────
  {
    id: 'M030',
    file: 'src/automaton.mjs',
    find: 'if (!parsed.anchoredStart) items.push(anyStar);',
    replace: 'if (parsed.anchoredStart) items.push(anyStar);',
    why: 'fullAst 把前置 Σ* 的方向弄反（无锚点模式不再是 Σ*·L·Σ*）',
    expect: '语言语义：无锚点模式是 Σ*·L·Σ*',
  },
  {
    id: 'M031',
    file: 'src/automaton.mjs',
    find: 'if (!parsed.anchoredEnd) items.push(anyStar);',
    replace: 'if (false) items.push(anyStar);',
    why: 'fullAst 漏掉后置 Σ*（单独 ^ 被当成只含空串）',
    expect: '语言语义：单独 ^ 表示 Σ*（零宽锚点），空串属于 ^ 而不属于 a',
  },
  {
    id: 'M032',
    file: 'src/automaton.mjs',
    find: "const goal = mode === 'inter' ? (a, b) => a.accept && b.accept : (a, b) => a.accept && !b.accept;",
    replace: "const goal = mode === 'inter' ? (a, b) => a.accept && b.accept : (a, b) => !a.accept && b.accept;",
    why: 'diff 的方向搞反（找成了 B \\ A 的最短串）',
    expect: 'searchProduct diff：^abc$ \\ ^a.c$ 为空；反向差集最短是「任一非 b 字符」',
  },
  {
    id: 'M033',
    file: 'src/automaton.mjs',
    find: "if (goal(dfaA.start, dfaB.start)) return { found: true, word: '', length: 0, classes: [], explored: 1 };",
    replace: "if (goal(dfaA.start, dfaB.start) && false) return { found: true, word: '', length: 0, classes: [], explored: 1 };",
    why: '乘积搜索不检查起始状态对（空串是反例时被漏掉，返回更长的串）',
    expect: 'searchProduct inter：相同语言最短公共串为空串',
  },
  {
    id: 'M034',
    file: 'src/automaton.mjs',
    find: 'if (visited.size > maxStates) throw new BudgetExceeded(`乘积自动机状态数超过上限 ${maxStates}`);',
    replace: 'if (visited.size > maxStates + 100) throw new BudgetExceeded(`乘积自动机状态数超过上限 ${maxStates}`);',
    why: '乘积搜索的预算检查被放宽 100 个状态（超限不再弃权）',
    expect: '乘积搜索超过 maxStates → BudgetExceeded',
  },
  {
    id: 'M035',
    file: 'src/automaton.mjs',
    find: 'if (ns.accept) {',
    replace: 'if (!ns.accept) {',
    why: 'shortestAccepted 把「接受」条件取反（返回最短非接受串）',
    expect: 'shortestAccepted：^ab$ 的最短接受串是 ab',
  },
  {
    id: 'M036',
    file: 'src/automaton.mjs',
    find: '      if (!ns.accept) {',
    replace: '      if (ns.accept) {',
    why: 'shortestUncovered 把「不接受」条件取反（覆盖 Σ* 时误报有未覆盖串）',
    expect: 'shortestUncovered：覆盖 Σ* 返回 found=false',
  },
  {
    id: 'M037',
    file: 'src/automaton.mjs',
    find: 'if (nfas.length === 0) return emptyNfa();',
    replace: 'if (nfas.length === 0) return { start: 0, accepts: [0], eps: [[]], trans: [[]], n: 1 };',
    why: '空并集返回接受空串的自动机（空列表不再是空语言）',
    expect: 'unionNfas：空列表得到空语言；单元素返回自身',
  },
  {
    id: 'M038',
    file: 'src/automaton.mjs',
    find: 'st = { key, states, accept: states.some((s) => acceptSet.has(s)) };',
    replace: 'st = { key, states, accept: false };',
    why: 'DFA 状态永远不接受（所有语言都变成空语言）',
    expect: 'searchProduct inter：^abc$ 与 ^a.c$ 的交集最短是 abc',
  },
  {
    id: 'M039',
    file: 'src/automaton.mjs',
    find: 'const hi = sorted[k + 1] - 1;',
    replace: 'const hi = sorted[k + 1];',
    why: '字母表划分的类区间重叠一个码元（相邻类不再互不相交）',
    expect: 'buildAlphabet：字符类覆盖 [0, 0xFFFF] 且互不相交',
  },
  {
    id: 'M040',
    file: 'src/automaton.mjs',
    find: 'if (item.st.accept && out.length < limit) out.push(item.word);',
    replace: 'if (out.length < limit) out.push(item.word);',
    why: 'sampleAccepted 把非接受态也收进样本（覆盖抽样见证混入非法串）',
    expect: 'sampleAccepted 按长度枚举接受串',
  },

  // ── src/proof.mjs ────────────────────────────────────────────
  {
    id: 'M041',
    file: 'src/proof.mjs',
    find: 'if (blocked(a.id) || blocked(d.id)) continue;',
    replace: 'if (blocked(a.id) && blocked(d.id)) continue;',
    why: 'opaque 模式参与冲突关系时不再跳过（去取不存在的 NFA）',
    expect: 'provePolicy：allow 侧有 opaque 时 conflict / cover / redundant 全部不生成',
  },
  {
    id: 'M042',
    file: 'src/proof.mjs',
    find: 'for (let i = 1; i < policy.allow.length; i += 1) {',
    replace: 'for (let i = 2; i < policy.allow.length; i += 1) {',
    why: '冗余 allow 检查从第三条开始（第二条的冗余永远不查）',
    expect: 'provePolicy：redundant-allow → IP131 covered 关系 violated，probeWhenViolated 是 subset',
  },
  {
    id: 'M043',
    file: 'src/proof.mjs',
    find: 'if (blocked(rq.id) || anyBlocked(allowIds)) continue;',
    replace: 'if (blocked(rq.id)) continue;',
    why: 'allow 侧有 opaque 时仍计算 require 覆盖（取不存在的 NFA）',
    expect: 'provePolicy：allow 侧有 opaque 时 conflict / cover / redundant 全部不生成',
  },
  {
    id: 'M044',
    file: 'src/proof.mjs',
    find: "const diff = searchProduct(dfaOf([r.id]), dfaOf(earlierIds), 'diff', alphabet);",
    replace: "const diff = searchProduct(dfaOf([r.id]), dfaOf(earlierIds), 'inter', alphabet);",
    why: '遮蔽判定把差集算成交集（完全遮蔽被误判为部分遮蔽 IP111）',
    expect: 'provePolicy：routes-shadowed 完全遮蔽 → IP110 shadowed，violated 探针是 subset',
  },
  {
    id: 'M045',
    file: 'src/proof.mjs',
    find: 'if (policy.expectComplete) {',
    replace: 'if (policy.expectComplete === false) {',
    why: 'expectComplete 的判定条件取反（声明的完整性检查没做，没声明的反而做）',
    expect: 'provePolicy：routes-uncovered expectComplete → IP112 uncovered，空串是最短未覆盖输入',
  },
  {
    id: 'M046',
    file: 'src/proof.mjs',
    find: "if (policy.expect === 'equivalent' || policy.expect === 'superset') {",
    replace: "if (policy.expect === 'equivalent' || policy.expect === 'subset') {",
    why: 'migration 的 superset 方向选错（superset 不查 dropped 反而查 added）',
    expect: 'provePolicy：migration-superset 只查 dropped；migration-subset 只查 added',
  },
  {
    id: 'M047',
    file: 'src/proof.mjs',
    find: "if (deciding.length > 0) status = 'violated';",
    replace: "if (deciding.length > 0) status = 'holds';",
    why: '结构证明有可判定违规时仍报 holds（两层证据交叉核对会被打脸）',
    expect: 'provePolicy：allow-deny-overlap 冲突关系 violated，给出最短反例串与独立探针描述',
  },
  {
    id: 'M048',
    file: 'src/proof.mjs',
    find: "const deciding = relations.filter((r) => r.status === 'violated' && !WARNING_CODES.has(r.code));",
    replace: "const deciding = relations.filter((r) => r.status === 'violated');",
    why: 'warning 规则的 violated 关系被算进结论（空语言 / 冗余把健全策略判成 violated）',
    expect: '夹具矩阵：warning 类三份策略结论仍是 sound，只带一条提示发现',
  },

  // ── src/witness.mjs ──────────────────────────────────────────
  {
    id: 'M049',
    file: 'src/witness.mjs',
    find: 'if (chars.length < 8 && !chars.includes(ch)) chars.push(ch);',
    replace: 'if (chars.length < 7 && !chars.includes(ch)) chars.push(ch);',
    why: '探针字母表只取 7 个字符（探针串从 585 条缩水到 400 条）',
    expect: 'probeAlphabet：最多 8 个字符且不重复',
  },
  {
    id: 'M050',
    file: 'src/witness.mjs',
    find: 'const maxLength = 3;',
    replace: 'const maxLength = 2;',
    why: '探针枚举长度上限从 3 降到 2（585 条探针串的承诺被破坏）',
    expect: 'collectWitnesses：探针字母表恒为 8 个字符，枚举长度上限 3（585 条）',
  },
  {
    id: 'M051',
    file: 'src/witness.mjs',
    find: 'for (let len = 1; len <= maxLen; len += 1) {',
    replace: 'for (let len = 1; len < maxLen; len += 1) {',
    why: 'enumerateStrings 少枚举最长那一层（漏掉长度 = maxLen 的串）',
    expect: 'enumerateStrings：按长度从小到大枚举，含空串',
  },
  {
    id: 'M052',
    file: 'src/witness.mjs',
    find: 'checks = [check(spec.left, true, str), check(spec.right, true, str)];',
    replace: 'checks = [check(spec.left, true, str)];',
    why: 'in-both 见证只复现左规则，右规则没被真实引擎验证',
    expect: 'collectWitnesses：allow-deny-overlap 给出 in-both 见证，两条规则都被真实引擎复现为 true',
  },
  {
    id: 'M053',
    file: 'src/witness.mjs',
    find: 'const hit = corpus.find((s) => test(id, s));',
    replace: 'const hit = corpus.find((s) => test(id, s) && false);',
    why: '空语言见证不检查真实引擎是否命中（证明说空但引擎能匹配时不登记矛盾）',
    expect: 'collectWitnesses：结构证明说语言为空但真实引擎命中探针串 → 矛盾',
  },
  {
    id: 'M054',
    file: 'src/witness.mjs',
    find: 'if (!hits.some((h) => h.actual === true)) {',
    replace: 'if (false) {',
    why: '覆盖抽样不检查「每条抽样串都命中覆盖规则」（假覆盖不再登记矛盾）',
    expect: 'collectWitnesses：结构证明说被覆盖但抽样串不命中覆盖规则 → 矛盾',
  },
  {
    id: 'M055',
    file: 'src/witness.mjs',
    find: "if (def.mode === 'holds') {",
    replace: "if (def.mode !== 'holds') {",
    why: '独立枚举探针把 holds / violated 两种模式的矛盾文案弄反',
    expect: 'collectWitnesses：holds 关系被独立枚举探针找到反例 → 矛盾（探针说关系不成立）',
  },
  {
    id: 'M056',
    file: 'src/witness.mjs',
    find: "IP111: 'partial-shadow',",
    replace: "IP111: 'shadowed',",
    why: 'KIND_OF_CODE 把 IP111 的见证形态写成 shadowed（与规则表 partial-shadow 不一致）',
    expect: 'KIND_OF_CODE 覆盖全部带 witnessKind 的规则码且形态一致',
  },

  // ── src/audit.mjs ────────────────────────────────────────────
  {
    id: 'M057',
    file: 'src/audit.mjs',
    find: "const reText = (pattern, flags) => `/${pattern.replace(/\\//g, '\\\\/')}/${flags}`;",
    replace: 'const reText = (pattern, flags) => `/${pattern}/${flags}`;',
    why: 'opaque / budget 文案不转义斜杠（/^/api/$/m 这种歧义写法）',
    expect: 'auditPolicy：IP150 文案含模式 id、所属列表、转义斜杠的 /pattern/flags 与 reason',
  },
  {
    id: 'M058',
    file: 'src/audit.mjs',
    find: 'findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));',
    replace: 'findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 999) - (RULE_ORDER.get(a.code) ?? 999));',
    why: '发现排序反了（提示排在错误前面，破坏 RULE_ORDER 契约）',
    expect: '夹具矩阵：multi-bug → IP101 / IP102 / IP131 三条发现，violation 且带三条见证',
  },
  {
    id: 'M059',
    file: 'src/audit.mjs',
    find: 'const ws = wit.witnesses.filter((w) => w.code === f.code && w.kind === rule.witnessKind && w.reproduced === true);',
    replace: 'const ws = wit.witnesses.filter((w) => w.code === f.code && w.kind === rule.witnessKind && w.reproduced !== true);',
    why: '交叉核对把「已复现」条件取反（所有带见证的发现都被判成缺证）',
    expect: '夹具矩阵：全部合法夹具两层证据交叉核对通过（crossCheck 返回 null）',
  },
  {
    id: 'M060',
    file: 'src/audit.mjs',
    find: "if (rel.status !== 'violated') return `见证层复现了 ${w.relationId} 的反例，但结构证明判定它成立：两层证据矛盾`;",
    replace: "if (rel.status !== 'violated' && false) return `见证层复现了 ${w.relationId} 的反例，但结构证明判定它成立：两层证据矛盾`;",
    why: '见证为 holds 关系作证时不再报矛盾',
    expect: 'crossCheck：见证为 holds 的关系作证 → 两层证据矛盾',
  },
  {
    id: 'M061',
    file: 'src/audit.mjs',
    find: "if (breachCodes.length > 0 && proof.status === 'holds') {",
    replace: "if (breachCodes.length > 0 && proof.status === 'violated') {",
    why: '交叉核对④把 holds / violated 弄反（正常违规反而被报成两层矛盾）',
    expect: '夹具矩阵：全部合法夹具两层证据交叉核对通过（crossCheck 返回 null）',
  },
  {
    id: 'M062',
    file: 'src/audit.mjs',
    find: 'if (!witnessByRel.has(rel.id) && !contradictionRels.has(rel.id)) {',
    replace: 'if (false) {',
    why: 'violated 关系既无见证也无矛盾时不再报缺证',
    expect: 'crossCheck：violated 关系既无见证也无矛盾 → 报告缺证',
  },
  {
    id: 'M063',
    file: 'src/audit.mjs',
    find: '超出可证明片段：${o.reason}。它参与的包含 / 重叠关系无法判定',
    replace: '超出可证明片段：${o.reason}',
    why: 'IP150 文案丢掉「它参与的包含 / 重叠关系无法判定」这半句（说不清后果）',
    expect: 'auditPolicy：IP150 文案含模式 id、所属列表、转义斜杠的 /pattern/flags 与 reason',
  },
  {
    id: 'M064',
    file: 'src/audit.mjs',
    find: '? `关系 ${b.id} 的分析超出预算：${b.reason}。判定被放弃 —— 不冒充 sound`',
    replace: '? `关系 ${b.id} 的分析超出预算：${b.reason}`',
    why: '关系级 IP152 文案不再声明「不冒充 sound」',
    expect: 'auditPolicy：IP152 文案 —— 模式级与关系级两种句式，都声明不冒充 sound',
  },
  {
    id: 'M065',
    file: 'src/audit.mjs',
    find: 'verdict: verdictFromFindings(findings),',
    replace: "verdict: findings.length === 0 ? 'sound' : 'violation',",
    why: '结论不看严重度（只有提示发现的策略被判成 violation）',
    expect: '夹具矩阵：warning 类三份策略结论仍是 sound，只带一条提示发现',
  },

  // ── src/verdict.mjs / src/rules.mjs ──────────────────────────
  {
    id: 'M066',
    file: 'src/verdict.mjs',
    find: "if (severity === 'critical' || severity === 'error') return VERDICTS.VIOLATION;",
    replace: "if (severity === 'critical') return VERDICTS.VIOLATION;",
    why: 'error 严重度不再映射成 violation（只有 critical 算数）',
    expect: 'effectOfSeverity：error/critical → violation，unproven → unproven，warning → null',
  },
  {
    id: 'M067',
    file: 'src/verdict.mjs',
    find: '  if (violated) return VERDICTS.VIOLATION;\n  if (unproven) return VERDICTS.UNPROVEN;',
    replace: '  if (unproven) return VERDICTS.UNPROVEN;\n  if (violated) return VERDICTS.VIOLATION;',
    why: 'unproven 压过 violation（已证实的反例被「还有没查清的部分」冲淡）',
    expect: 'verdictFromFindings：violation 优先于 unproven',
  },
  {
    id: 'M068',
    file: 'src/verdict.mjs',
    find: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;',
    replace: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.SOUND;',
    why: 'unproven 的退出码退化成 0（「不知道」被当成「没问题」）',
    expect: 'exitCodeForVerdict 与未知结论回落 2',
  },
  {
    id: 'M069',
    file: 'src/verdict.mjs',
    find: "  if (statuses.includes('violated')) return 'violated';\n  if (statuses.includes('unproven')) return 'unproven';",
    replace: "  if (statuses.includes('unproven')) return 'unproven';\n  if (statuses.includes('violated')) return 'violated';",
    why: 'combineProofStatuses 的优先级反了（unproven 压过 violated）',
    expect: 'combineProofStatuses：violated > unproven > holds',
  },
  {
    id: 'M070',
    file: 'src/rules.mjs',
    find: 'if (!rule) throw new Error(`未登记的规则码：${code}`);',
    replace: 'if (!rule && false) throw new Error(`未登记的规则码：${code}`);',
    why: 'finding() 不校验规则码是否登记（未登记码带着 undefined 字段溜进报告）',
    expect: 'finding() 构造发现并拒绝未登记规则码',
  },
  {
    id: 'M071',
    file: 'src/rules.mjs',
    find: "export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];",
    replace: "export const DECIDING_SEVERITIES = ['critical', 'error', 'warning', 'unproven'];",
    why: 'DECIDING_SEVERITIES 把 warning 也算进会改变结论的档位',
    expect: '规则表：deciding 严重度与 BREACH_CODES 口径一致',
  },

  // ── src/report.mjs ───────────────────────────────────────────
  {
    id: 'M072',
    file: 'src/report.mjs',
    find: "const VERDICT_MARK = { sound: '✔', violation: '✘', unproven: '？' };",
    replace: "const VERDICT_MARK = { sound: '✔', violation: '✘', unproven: '?' };",
    why: 'unproven 的结论标记退化成半角问号（与其余两态的全角符号不一致）',
    expect: 'report 导出：VERDICT_MARK 与 severityTag 映射',
  },
  {
    id: 'M073',
    file: 'src/report.mjs',
    find: 'L.push(`退出码：${exit}`);',
    replace: 'L.push(`退出码：${exit === 0 ? 1 : 0}`);',
    why: '文本报告的退出码行与实际退出码相反（屏幕说的和进程退出码对不上）',
    expect: 'renderText：--quiet 之外退出码行永远是最后一行，且与 verdict 一致',
  },
  {
    id: 'M074',
    file: 'src/report.mjs',
    find: 'return `${LAYER_LABELS[layer]?.split(\' \')[0] ?? `${layer}层`}`;',
    replace: 'return `${LAYER_LABELS[layer] ?? `${layer}层`}层`;',
    why: '层级标签把整句 LAYER_LABELS 拼上「层」重复渲染（铁律 163：不得重复拼接已含后缀的标签）',
    expect: 'run audit：violation → 退出码 1，含发现与逐项复现行',
  },
  {
    id: 'M075',
    file: 'src/report.mjs',
    find: "const deciding = result.findings.filter((f) => f.severity !== 'warning');",
    replace: 'const deciding = result.findings;',
    why: '提示被同时算进「会改变结论的发现」栏（三态折叠失效，提示重复出现）',
    expect: 'renderText：提示分栏与「不改变结论」标注（三态折叠）',
  },
  {
    id: 'M076',
    file: 'src/report.mjs',
    find: 'const parts = w.checks.map((c) => `${c.id} ${reText(c.pattern, c.flags)} → ${c.actual}（期望 ${c.expect}）`);',
    replace: 'const parts = w.checks.map((c) => `${c.id} ${reText(c.pattern, c.flags)} → ${c.actual}`);',
    why: '复现行丢掉「（期望 …）」（看不出引擎结果是否符合结构证明的期望）',
    expect: 'renderText：见证复现行的三种形态（字符串 / 空语言 / 覆盖抽样）',
  },
  {
    id: 'M077',
    file: 'src/report.mjs',
    find: '...(f.witness ? { witness: f.witness } : {}),',
    replace: 'witness: f.witness ?? null,',
    why: 'JSON 报告给无见证的发现也加上 witness: null 键（字段契约被破坏）',
    expect: 'renderJson：字段契约、witnessCount 一致、无见证的发现不带 witness 键',
  },
  {
    id: 'M078',
    file: 'src/report.mjs',
    find: '**结论：${result.verdict}**（${result.kind}；结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）',
    replace: '**结论：${result.verdict}**（${result.kind}；结构证明 ${result.verdict}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）',
    why: 'Markdown 结论行把结构证明状态写成了结论本身（两层证据被折叠成一个字段）',
    expect: 'run audit：--format=markdown / md → 标题、结论行、三张表',
  },
  {
    id: 'M079',
    file: 'src/report.mjs',
    find: "if (format === 'markdown' || format === 'md') return renderMarkdown(result);",
    replace: "if (format === 'markdown') return renderMarkdown(result);",
    why: 'md 别名不再分发到 Markdown 渲染器（落到 text）',
    expect: 'render：格式分发 text / json / markdown / md，未知格式回落 text',
  },

  // ── src/cli.mjs / src/index.mjs / bin ────────────────────────
  {
    id: 'M080',
    file: 'src/cli.mjs',
    find: "if (a === '--format' || a.startsWith('--format=')) {",
    replace: "if (a === '--format') {",
    why: '--format=json 写法不再被识别（当成未知选项报用法错误）',
    expect: 'parseArgs：子命令与位置参数',
  },
  {
    id: 'M081',
    file: 'src/cli.mjs',
    find: "if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);",
    replace: "if (!['text', 'json', 'markdown', 'md', 'xml'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);",
    why: '非法格式 xml 被放行（静默回落到 text，而不是报用法错误）',
    expect: 'parseArgs：--format 缺值 / 非法格式 / 未知选项 → UsageError',
  },
  {
    id: 'M082',
    file: 'src/cli.mjs',
    find: 'if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };',
    replace: 'if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };',
    why: '--help 的退出码变成 2（把正常求助当成用法错误）',
    expect: 'run：--version / --help / 无参数',
  },
  {
    id: 'M083',
    file: 'src/cli.mjs',
    find: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };',
    replace: 'return { stdout: `结论：${result.verdict}`, exitCode: code };',
    why: '--quiet 把退出码行也折叠掉了（铁律 128：退出码行必须在屏幕上）',
    expect: 'run audit：--quiet 只留结论行与退出码行，退出码行不折叠',
  },
  {
    id: 'M084',
    file: 'src/cli.mjs',
    find: 'const rule = RULES_BY_CODE.get(args.code.toUpperCase());',
    replace: 'const rule = RULES_BY_CODE.get(args.code);',
    why: 'explain 的规则码区分大小写（explain ip101 报未登记）',
    expect: 'run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据',
  },
  {
    id: 'M085',
    file: 'src/cli.mjs',
    find: 'throw new UsageError(`不认识的子命令：${args.command}`);',
    replace: 'return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };',
    why: '未知子命令静默回落成打印用法（不抛 UsageError，调用方无法区分）',
    expect: 'run：用法错误一律抛 UsageError（不静默回落）',
  },
  {
    id: 'M086',
    file: 'src/cli.mjs',
    find: 'if (!args.code) throw new UsageError(\'缺少规则码：inclproof explain IP101\');',
    replace: "if (!args.code) return { stdout: '', exitCode: EXIT_CODES.USAGE };",
    why: 'explain 缺规则码时静默返回空输出（不抛 UsageError）',
    expect: 'run：用法错误一律抛 UsageError（不静默回落）',
  },
  {
    id: 'M087',
    file: 'src/cli.mjs',
    find: 'throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);',
    replace: 'throw new UsageError(`策略文件不是合法 JSON：${e.message}`);',
    why: '非法 JSON 被报成 UsageError（参数错误与策略错误的类别混淆）',
    expect: 'loadPolicy：非法 JSON → PolicyError；schema 错误 → PolicyError 透传',
  },
  {
    id: 'M088',
    file: 'src/cli.mjs',
    find: "if (format === 'json' || format === 'markdown' || format === 'md') {",
    replace: "if (format === 'markdown' || format === 'md') {",
    why: 'rules --format json 回落成文本表（结构化输出丢失）',
    expect: 'run rules：json / markdown 都输出 12 条结构化规则',
  },
  {
    id: 'M089',
    file: 'src/cli.mjs',
    find: '`严重度：${rule.severity}${rule.severity === \'warning\' ? \'（提示，不改变结论）\' : \'\'}`,',
    replace: '`严重度：${rule.severity}`,',
    why: 'explain 不再标注 warning 是「提示，不改变结论」',
    expect: 'run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据',
  },
  {
    id: 'M090',
    file: 'src/index.mjs',
    find: "export { auditPolicy, crossCheck } from './audit.mjs';",
    replace: "export { auditPolicy } from './audit.mjs';",
    why: '包入口漏导出 crossCheck（公开 API 清单被破坏）',
    expect: 'index：公开导出恰好是预期清单（不多不少）',
  },
  {
    id: 'M091',
    file: 'bin/inclproof.mjs',
    find: 'if (e instanceof UsageError || e instanceof PolicyError) {',
    replace: 'if (e instanceof UsageError) {',
    why: '策略错误（PolicyError）不再走「错误：」通道，被当成内部错误打堆栈',
    expect: 'bin：用法错误与策略错误走 stderr「错误：」+ 退出码 2',
  },
  {
    id: 'M092',
    file: 'bin/inclproof.mjs',
    find: 'process.exitCode = exitCode;',
    replace: 'process.exitCode = 0;',
    why: 'bin 层把进程退出码写死成 0（violation / unproven 在 shell 里看不出区别）',
    expect: 'bin：端到端退出码 0 / 1 / 3 与 stdout 末行一致',
  },
];

// ── 对账脚本自身的受控实验（铁律 136）─────────────────────────────
// 规则同步门禁如果永远打印「通过」，那它就不是门禁。这里故意把四处对账对象改错。
const SYNC_EXPERIMENTS = [
  {
    id: 'S01',
    why: '把 witness.mjs 的 IP101 形态改成 in-both-x（与规则表的 witnessKind 不一致）',
    file: 'src/witness.mjs',
    find: "  IP101: 'in-both',",
    replace: "  IP101: 'in-both-x',",
  },
  {
    id: 'S02',
    why: '在 audit.mjs 里引用一个未登记的规则码 IP999',
    file: 'src/audit.mjs',
    find: 'const reText = (pattern, flags) =>',
    replace: "const _UNREGISTERED = 'IP999';\nconst reText = (pattern, flags) =>",
  },
  {
    id: 'S03',
    why: '规则表把 IP151 改名成 IP159（README / audit / cli 里的 IP151 变成已删除码）',
    file: 'src/rules.mjs',
    find: "{ code: 'IP151', layer: 'meta',",
    replace: "{ code: 'IP159', layer: 'meta',",
  },
  {
    id: 'S04',
    why: 'README 里多写一个不存在的规则码 IP999',
    file: 'README.md',
    find: '## 10. 许可',
    replace: '## 10. 许可\n\n另见 IP999。',
  },
  {
    id: 'S05',
    why: '把 LAYER_LABELS 的 hygiene 键改成 hygienes（层级标签缺失）',
    file: 'src/rules.mjs',
    find: "  hygiene: '卫生层 —— 空语言与冗余规则（只提示，不改变结论）',",
    replace: "  hygienes: '卫生层 —— 空语言与冗余规则（只提示，不改变结论）',",
  },
  {
    id: 'S06',
    why: '把 IP102 的 witnessKind 删掉（规则表说没有形态，KIND_OF_CODE 里却有）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'in-required-not-allow' },",
    replace: "witness: 'fixture', breach: true },",
  },
  {
    id: 'S07',
    why: '让 proof.mjs import 见证层 witness.mjs（不在允许的 L0–L2 内）—— 结构证明与见证层的独立边界被打破',
    file: 'src/proof.mjs',
    find: "import { displayString } from './charset.mjs';",
    replace: "import { displayString } from './charset.mjs';\nimport { collectWitnesses } from './witness.mjs';",
  },
  {
    id: 'S08',
    why: 'ARCHITECTURE.md 把 audit（L4）的允许 import 改成 L0–L2（与它 import witness.mjs（L3）不符）',
    file: 'ARCHITECTURE.md',
    find: '| L4 | audit | L0–L3 |',
    replace: '| L4 | audit | L0–L2 |',
  },
  {
    id: 'S09',
    why: 'KIND_OF_CODE 多写一个 IP150（规则表里它的 witnessKind 是 null）',
    file: 'src/witness.mjs',
    find: "  IP130: 'empty',",
    replace: "  IP130: 'empty',\n  IP150: 'empty',",
  },
  {
    id: 'S10',
    why: '规则表把 IP111 的 witnessKind 改成 shadowed（KIND_OF_CODE 仍是 partial-shadow）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: false, witnessKind: 'partial-shadow' },",
    replace: "witness: 'fixture', breach: false, witnessKind: 'shadowed' },",
  },
];

function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test')).filter((n) => n.endsWith('.test.mjs')).sort().map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  // TAP 输出把反斜杠转义成 \\、# 转义成 \#；还原后再与 test/ 里的用例名逐字比对
  const failed = [...text.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1].trim().replace(/\\(.)/g, '$1'));
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? -1);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? -1);
  return { status: r.status, failed, total, pass, text };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

// ── 基线 ────────────────────────────────────────────────────────
const base = runTests(ROOT);
if (base.status !== 0 || base.failed.length > 0) {
  process.stderr.write(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：\n${base.failed.join('\n')}\n`);
  process.exit(2);
}

const work = mkdtempSync(join(tmpdir(), 'inclproof-mutate-'));
const rows = [];
let survived = 0;
let misdirected = 0;

try {
  for (const m of MUTATIONS) {
    const dir = join(work, m.id);
    mkdirSync(dir, { recursive: true });
    for (const sub of ['src', 'test', 'examples', 'bin']) {
      cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
    }
    cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));

    const target = join(dir, m.file);
    const before = readFileSync(target, 'utf8');
    const n = countOf(before, m.find);
    if (n !== 1) {
      rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
      misdirected += 1;
      continue;
    }
    writeFileSync(target, before.replace(m.find, () => m.replace));
    const r = runTests(dir);
    writeFileSync(target, before);

    if (r.status === 0) {
      rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
      survived += 1;
      continue;
    }
    const hit = r.failed.some((name) => name === m.expect);
    if (!hit) {
      rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
      misdirected += 1;
      continue;
    }
    rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

// ── 对账脚本受控实验 ────────────────────────────────────────────
function runSync(dir) {
  const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

const syncRows = [];
let syncMissed = 0;
const work2 = mkdtempSync(join(tmpdir(), 'inclproof-sync-'));
try {
  for (const e of SYNC_EXPERIMENTS) {
    const dir = join(work2, e.id);
    mkdirSync(dir, { recursive: true });
    for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) {
      cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
    }
    for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) {
      if (existsSync(join(ROOT, f))) cpSync(join(ROOT, f), join(dir, f));
    }
    const target = join(dir, e.file);
    const before = readFileSync(target, 'utf8');
    const n = countOf(before, e.find);
    if (n !== 1) {
      syncRows.push({ id: e.id, state: '无效', detail: `实验点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 40)}` });
      syncMissed += 1;
      continue;
    }
    writeFileSync(target, before.replace(e.find, () => e.replace));
    const r = runSync(dir);
    writeFileSync(target, before);
    if (r.status === 0) {
      syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（sync 仍然退出 0）` });
      syncMissed += 1;
    } else {
      const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
      syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
    }
  }
} finally {
  rmSync(work2, { recursive: true, force: true });
}

const out = [];
out.push('inclproof · 变异测试');
out.push('');
out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${MUTATIONS.length} 条，对账受控实验 ${SYNC_EXPERIMENTS.length} 条`);
out.push('');
out.push('【源码变异】');
for (const row of rows) {
  out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
}
out.push('');
out.push('【对账脚本受控实验】');
for (const row of syncRows) {
  out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
}
out.push('');
out.push(`被杀 ${rows.filter((r) => r.state === '被杀').length} / 存活 ${survived} / 指错 ${misdirected}`
  + ` / 对账漏检 ${syncMissed}`);
const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
out.push(`退出码 ${ok ? 0 : 1}`);
process.stdout.write(`${out.join('\n')}\n`);
process.exitCode = ok ? 0 : 1;
