import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  run, parseArgs, loadPolicy, renderRules, renderExplain, USAGE, VERSION,
  render, renderText, renderJson, renderMarkdown, VERDICT_MARK, severityTag,
  UsageError, PolicyError, RULES, RULES_BY_CODE, auditPolicy, validatePolicy, SCHEMA,
} from '../src/index.mjs';
import { ROOT, fixturePolicy, fixtureRaw, auditFixture } from './helpers.mjs';

const FIX = (name) => join(ROOT, 'examples', 'fixtures', name);
const BIN = join(ROOT, 'bin', 'inclproof.mjs');

function cli(args) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd: ROOT, encoding: 'utf8', env, maxBuffer: 16 * 1024 * 1024 });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

test('parseArgs：默认值', () => {
  assert.deepEqual(parseArgs([]), {
    command: null, file: null, format: 'text', verbose: false, quiet: false, code: null, help: false, version: false,
  });
});

test('parseArgs：子命令与位置参数', () => {
  const a = parseArgs(['audit', 'p.json', '--verbose', '--format', 'json']);
  assert.equal(a.command, 'audit');
  assert.equal(a.file, 'p.json');
  assert.equal(a.format, 'json');
  assert.equal(a.verbose, true);
  const b = parseArgs(['explain', 'ip101', '-q']);
  assert.equal(b.command, 'explain');
  assert.equal(b.code, 'ip101');
  assert.equal(b.quiet, true);
  const c = parseArgs(['rules', '--format=md']);
  assert.equal(c.command, 'rules');
  assert.equal(c.format, 'md');
  const d = parseArgs(['-h']);
  assert.equal(d.help, true);
  const e = parseArgs(['--version']);
  assert.equal(e.version, true);
  const f = parseArgs(['audit', 'p.json', '--format=json']);
  assert.equal(f.format, 'json');
  assert.equal(f.file, 'p.json');
});

test('parseArgs：--format 缺值 / 非法格式 / 未知选项 → UsageError', () => {
  assert.throws(() => parseArgs(['audit', 'p.json', '--format']), (e) => e instanceof UsageError && /需要一个值/.test(e.message));
  assert.throws(() => parseArgs(['audit', 'p.json', '--format', 'xml']), (e) => e instanceof UsageError && /不支持 "xml"/.test(e.message));
  assert.throws(() => parseArgs(['audit', 'p.json', '--bogus']), (e) => e instanceof UsageError && /不认识的选项：--bogus/.test(e.message));
});

test('loadPolicy：读文件、解析 JSON、校验 schema', () => {
  const p = loadPolicy(FIX('sound-whitelist.json'));
  assert.equal(p.kind, 'whitelist');
  assert.equal(p.allow.length, 2);
  assert.throws(() => loadPolicy(null), (e) => e instanceof UsageError && /缺少策略文件路径/.test(e.message));
  assert.throws(() => loadPolicy(FIX('no-such.json')), (e) => e instanceof UsageError && /读不到策略文件/.test(e.message));
});

test('loadPolicy：非法 JSON → PolicyError；schema 错误 → PolicyError 透传', () => {
  const dir = mkdtempSync(join(tmpdir(), 'inclproof-cli-'));
  try {
    const bad = join(dir, 'bad.json');
    writeFileSync(bad, '{ not json');
    assert.throws(() => loadPolicy(bad), (e) => e instanceof PolicyError && /不是合法 JSON/.test(e.message));
    assert.throws(() => loadPolicy(FIX('invalid-schema.json')), (e) => e instanceof PolicyError && /schema 必须是/.test(e.message));
    assert.throws(() => loadPolicy(FIX('invalid-regex.json')), (e) => e instanceof PolicyError && /正则语法不合法/.test(e.message));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('run：--version / --help / 无参数', () => {
  const v = run(['--version']);
  assert.equal(v.stdout, `inclproof ${VERSION}`);
  assert.equal(v.exitCode, 0);
  const h = run(['--help']);
  assert.equal(h.stdout, USAGE);
  assert.equal(h.exitCode, 0);
  assert.equal(run(['-h']).stdout, USAGE);
  const none = run([]);
  assert.equal(none.stdout, USAGE);
  assert.equal(none.exitCode, 2);
});

test('run：用法错误一律抛 UsageError（不静默回落）', () => {
  assert.throws(() => run(['frobnicate']), (e) => e instanceof UsageError && /不认识的子命令：frobnicate/.test(e.message));
  assert.throws(() => run(['audit']), (e) => e instanceof UsageError && /缺少策略文件路径/.test(e.message));
  assert.throws(() => run(['explain']), (e) => e instanceof UsageError && /缺少规则码/.test(e.message));
  assert.throws(() => run(['explain', 'IP999']), (e) => e instanceof UsageError && /未登记的规则码：IP999/.test(e.message));
});

test('run audit：sound → 退出码 0，首行策略、次行结论、末行退出码', () => {
  const r = run(['audit', FIX('sound-whitelist.json')]);
  assert.equal(r.exitCode, 0);
  const lines = r.stdout.split('\n');
  assert.equal(lines[0], '策略：健全白名单：允许与拒绝不相交，require 被覆盖（whitelist）');
  assert.equal(lines[1], '结论：✔ sound（结构证明 holds｜见证 0 条｜发现 0 条）');
  assert.equal(lines[lines.length - 1], '退出码：0');
  assert.match(r.stdout, /未发现不成立的声明关系。/);
});

test('run audit：violation → 退出码 1，含发现与逐项复现行', () => {
  const r = run(['audit', FIX('allow-deny-overlap.json')]);
  assert.equal(r.exitCode, 1);
  assert.match(r.stdout, /^结论：✘ violation（结构证明 violated｜见证 1 条｜发现 1 条）$/m);
  assert.match(r.stdout, /\[错误\] IP101 allow-deny-overlap（冲突层）/);
  assert.ok(r.stdout.includes('复现：allow-api /^\\/api\\// → true（期望 true）；deny-admin /^\\/api\\/admin/ → true（期望 true）'));
  assert.ok(r.stdout.endsWith('退出码：1'));
});

test('run audit：unproven → 退出码 3，弃权段声明不把不知道当没问题', () => {
  const r = run(['audit', FIX('opaque-backref.json')]);
  assert.equal(r.exitCode, 3);
  assert.match(r.stdout, /^结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）$/m);
  assert.match(r.stdout, /── 模型外行为与弃权（1）─+/);
  assert.ok(r.stdout.includes('  opaque：allow-dup（allow）/^(a+)\\1$/ 超出可证明片段：backreference-or-octal'));
  assert.ok(r.stdout.includes('  结论为 unproven —— 本工具不把「不知道」当成「没问题」。'));
  assert.ok(r.stdout.endsWith('退出码：3'));
});

test('run audit：budget → 退出码 3，弃权段打印 budget 行', () => {
  const r = run(['audit', FIX('budget-exceeded.json')]);
  assert.equal(r.exitCode, 3);
  assert.ok(r.stdout.includes('  budget：模式 allow-huge（allow）/^((a{32}){32}){32}$/ 超出预算：NFA 状态数超过上限 4096'));
  assert.match(r.stdout, /\[未决\] IP152 analysis-budget-exceeded（元层）/);
});

test('run audit：--format json → 可解析的 inclproof.report.v1 报告', () => {
  const r = run(['audit', FIX('multi-bug.json'), '--format', 'json']);
  assert.equal(r.exitCode, 1);
  const j = JSON.parse(r.stdout);
  assert.equal(j.schema, 'inclproof.report.v1');
  assert.equal(j.verdict, 'violation');
  assert.equal(j.exitCode, 1);
  assert.equal(j.kind, 'whitelist');
  assert.equal(j.witnessCount, 3);
  assert.equal(j.witnesses.length, 3);
  assert.deepEqual(j.findings.map((f) => f.code), ['IP101', 'IP102', 'IP131']);
  assert.equal(j.findings[0].witness.kind, 'in-both');
  assert.equal('witness' in j.findings[2], true);
  assert.equal(j.probe.relations, 2);
});

test('run audit：--format=markdown / md → 标题、结论行、三张表', () => {
  const r = run(['audit', FIX('multi-bug.json'), '--format=markdown']);
  assert.equal(r.exitCode, 1);
  assert.ok(r.stdout.startsWith('# 正则模式策略语言关系审计 — 多处问题叠加：重叠 + 必保未覆盖 + 冗余 allow\n'));
  assert.match(r.stdout, /\*\*结论：violation\*\*（whitelist；结构证明 violated，见证 3 条，发现 3 条）/);
  assert.match(r.stdout, /## 语言关系/);
  assert.match(r.stdout, /## 发现/);
  assert.match(r.stdout, /## 已复现的见证/);
  const md = run(['audit', FIX('multi-bug.json'), '--format', 'md']);
  assert.equal(md.stdout, r.stdout);
});

test('run audit：--quiet 只留结论行与退出码行，退出码行不折叠', () => {
  const r = run(['audit', FIX('multi-bug.json'), '--quiet']);
  assert.equal(r.stdout, '结论：violation\n退出码：1');
  assert.equal(r.exitCode, 1);
  const q = run(['audit', FIX('sound-whitelist.json'), '-q']);
  assert.equal(q.stdout, '结论：sound\n退出码：0');
  assert.equal(q.exitCode, 0);
  const u = run(['audit', FIX('opaque-backref.json'), '--quiet']);
  assert.equal(u.stdout, '结论：unproven\n退出码：3');
  assert.equal(u.exitCode, 3);
});

test('run audit：--verbose 追加见证形态说明，非 verbose 不打印', () => {
  const r = run(['audit', FIX('multi-bug.json'), '--verbose']);
  assert.ok(r.stdout.includes('      见证形态：in-both｜复现引擎：真实 RegExp.prototype.test｜已复现：true'));
  assert.ok(r.stdout.includes('      见证形态：covered｜复现引擎：真实 RegExp.prototype.test｜已复现：true'));
  const plain = run(['audit', FIX('multi-bug.json')]);
  assert.equal(plain.stdout.includes('见证形态：'), false);
});

test('run audit：非法策略文件抛 PolicyError（bin 层映射为退出码 2）', () => {
  assert.throws(() => run(['audit', FIX('invalid-field.json')]), (e) => e instanceof PolicyError && /未知字段 "extra"/.test(e.message));
  assert.throws(() => run(['audit', FIX('invalid-empty-allow.json')]), (e) => e instanceof PolicyError && /空输入 = 真空通过/.test(e.message));
});

test('run rules：文本按层分组，末行声明总数', () => {
  const r = run(['rules']);
  assert.equal(r.exitCode, 0);
  const lines = r.stdout.split('\n');
  assert.equal(lines[0], '规则码总表（按层级）');
  assert.equal(lines[lines.length - 1], `共 ${RULES.length} 条规则码。`);
  for (const layer of ['conflict', 'coverage', 'routing', 'hygiene', 'meta']) {
    assert.ok(r.stdout.includes(`── ${layer} ──`), layer);
  }
  assert.ok(r.stdout.includes('  IP101 [error] allow-deny-overlap'));
  assert.ok(r.stdout.includes('  IP111 [warning] partial-shadow'));
});

test('run rules：json / markdown 都输出 12 条结构化规则', () => {
  for (const fmt of ['json', 'markdown', 'md']) {
    const r = run(['rules', '--format', fmt]);
    assert.equal(r.exitCode, 0);
    const arr = JSON.parse(r.stdout);
    assert.equal(arr.length, 12);
    assert.deepEqual(Object.keys(arr[0]).sort(), ['breach', 'code', 'layer', 'severity', 'summary', 'title', 'witnessKind']);
    assert.deepEqual(arr.map((x) => x.code).sort(), [...RULES_BY_CODE.keys()].sort());
  }
});

test('renderRules：未知格式回落文本', () => {
  const t = renderRules(RULES, 'text');
  assert.ok(t.startsWith('规则码总表（按层级）'));
  assert.equal(renderRules(RULES, 'xml'), t);
});

test('run explain：大小写不敏感，输出层级 / 严重度 / 含义 / 判据', () => {
  const r = run(['explain', 'ip101']);
  assert.equal(r.exitCode, 0);
  assert.ok(r.stdout.startsWith('IP101 — allow-deny-overlap\n'));
  assert.match(r.stdout, /层级：conflict/);
  assert.match(r.stdout, /严重度：error/);
  assert.match(r.stdout, /是否说明「声明的语言关系不成立」：是/);
  assert.match(r.stdout, /必须给出一条 in-both 形态的见证/);
  const w = run(['explain', 'IP111']);
  assert.match(w.stdout, /严重度：warning（提示，不改变结论）/);
  assert.match(w.stdout, /是否说明「声明的语言关系不成立」：否/);
});

test('renderExplain：元层三条规则的判据文案各不同', () => {
  assert.match(renderExplain(RULES_BY_CODE.get('IP150')), /策略里有模式超出可证明片段时触发/);
  assert.match(renderExplain(RULES_BY_CODE.get('IP151')), /由结构证明与见证层的交叉核对触发/);
  assert.match(renderExplain(RULES_BY_CODE.get('IP152')), /自动机状态数超过上限时触发/);
});

test('renderText：提示分栏与「不改变结论」标注（三态折叠）', () => {
  const r = auditFixture('multi-bug.json');
  const t = renderText(r);
  assert.match(t, /── 会改变结论的发现（2）─+/);
  assert.match(t, /── 提示（1）· 不改变结论，仅供排查 ─+/);
  const onlyHints = renderText(auditFixture('routes-partial.json'));
  assert.equal(onlyHints.includes('会改变结论的发现'), false);
  assert.match(onlyHints, /── 提示（1）· 不改变结论，仅供排查/);
  assert.match(onlyHints, /^结论：✔ sound/m);
  assert.ok(onlyHints.endsWith('退出码：0'));
});

test('renderText：无发现时两行说明，且不出现分栏标题', () => {
  const t = renderText(auditFixture('sound-whitelist.json'));
  assert.ok(t.includes('未发现不成立的声明关系。\n结构证明的每条关系都成立，真实引擎复现与独立枚举探针也未能构造出反例。'));
  assert.equal(t.includes('── 会改变结论的发现'), false);
  assert.equal(t.includes('── 提示'), false);
  assert.equal(t.includes('── 模型外行为与弃权'), false);
});

test('renderText：见证复现行的三种形态（字符串 / 空语言 / 覆盖抽样）', () => {
  const routes = renderText(auditFixture('routes-shadowed.json'));
  assert.ok(routes.includes('      复现：route-export /^\\/admin\\/export$/ → true（期望 true）'));
  assert.ok(routes.includes('      任一命中：route-admin /^\\/admin\\/.*/ → true（期望至少一个 true）'));
  const empty = renderText(auditFixture('empty-language.json'));
  assert.ok(empty.includes('      见证：真实 RegExp 在 585 条探针串上均未命中（空语言）；自动机可达状态无接受态'));
  const covered = renderText(auditFixture('redundant-allow.json'));
  assert.ok(covered.includes('      见证：抽样 1 条最短接受串（"/api/v1"），每条都命中覆盖规则（allow-api）'));
});

test('renderText：/…/flags 中的斜杠被转义（不出现 /^/api// 歧义写法）', () => {
  const t = renderText(auditFixture('allow-deny-overlap.json'));
  assert.ok(t.includes('/^\\/api\\//'));
  assert.equal(t.includes('/^/api//'), false);
  const o = renderText(auditFixture('opaque-flag.json'));
  assert.ok(o.includes('/^\\/api\\/$/m'));
});

test('renderText：--quiet 之外退出码行永远是最后一行，且与 verdict 一致', () => {
  for (const [name, code] of [['sound-whitelist.json', 0], ['multi-bug.json', 1], ['opaque-backref.json', 3], ['budget-exceeded.json', 3]]) {
    const t = renderText(auditFixture(name));
    assert.equal(t.split('\n').pop(), `退出码：${code}`, name);
  }
});

test('renderJson：字段契约、witnessCount 一致、无见证的发现不带 witness 键', () => {
  const r = auditFixture('violation-plus-opaque.json');
  const j = JSON.parse(renderJson(r));
  assert.deepEqual(Object.keys(j), [
    'schema', 'policy', 'kind', 'verdict', 'exitCode', 'proof', 'witnessCount', 'witnesses', 'probe', 'contradictions', 'findings',
  ]);
  assert.equal(j.witnessCount, j.witnesses.length);
  assert.equal(j.exitCode, 1);
  assert.equal('witness' in j.findings[0], true);
  assert.equal('witness' in j.findings[1], false);
  assert.deepEqual(Object.keys(j.proof), ['status', 'relations', 'opaque', 'budget']);
  const u = JSON.parse(renderJson(auditFixture('opaque-backref.json')));
  assert.equal(u.exitCode, 3);
  assert.equal(u.witnessCount, 0);
});

test('renderMarkdown：关系表行数 = 关系数 + 2，见证列表按形态渲染', () => {
  const r = auditFixture('multi-bug.json');
  const md = renderMarkdown(r);
  const lines = md.split('\n');
  const start = lines.indexOf('| 关系 | 规则 | 主张 | 状态 | 说明 |');
  assert.ok(start > 0);
  assert.equal(lines[start + 1], '|---|---|---|---|---|');
  let rows = 0;
  for (let i = start + 2; i < lines.length && lines[i].startsWith('| '); i += 1) rows += 1;
  assert.equal(rows, r.proof.relations.length);
  assert.ok(md.includes('- `IP101` "/api/admin"（长度 10）— in-both'));
  assert.ok(md.includes('- `IP131` allow-api-v1 — 被更早规则覆盖（抽样 1 条）'));
  const e = renderMarkdown(auditFixture('empty-language.json'));
  assert.ok(e.includes('- `IP130` deny-dead — 空语言（真实引擎 585 条探针串均未命中）'));
  const s = renderMarkdown(auditFixture('sound-whitelist.json'));
  assert.equal(s.includes('## 已复现的见证'), false);
  assert.match(s, /## 发现\n\n无。/);
});

test('render：格式分发 text / json / markdown / md，未知格式回落 text', () => {
  const r = auditFixture('multi-bug.json');
  assert.equal(render(r, 'json'), renderJson(r));
  assert.equal(render(r, 'markdown'), renderMarkdown(r));
  assert.equal(render(r, 'md'), renderMarkdown(r));
  assert.equal(render(r, 'text'), renderText(r));
  assert.equal(render(r, 'xml'), renderText(r));
  assert.equal(render(r, 'text', { verbose: true }), renderText(r, { verbose: true }));
});

test('report 导出：VERDICT_MARK 与 severityTag 映射', () => {
  assert.deepEqual(VERDICT_MARK, { sound: '✔', violation: '✘', unproven: '？' });
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('weird'), 'weird');
});

test('bin：端到端退出码 0 / 1 / 3 与 stdout 末行一致', () => {
  for (const [name, code, verdict] of [['sound-whitelist.json', 0, 'sound'], ['allow-deny-overlap.json', 1, 'violation'], ['routes-shadowed.json', 1, 'violation'], ['opaque-backref.json', 3, 'unproven'], ['budget-exceeded.json', 3, 'unproven']]) {
    const r = cli(['audit', FIX(name)]);
    assert.equal(r.status, code, name);
    assert.equal(r.stderr, '', name);
    assert.equal(r.stdout.trimEnd().split('\n').pop(), `退出码：${code}`, name);
    assert.match(r.stdout.split('\n')[1], new RegExp(`^结论：. ${verdict}（`), name);
  }
});

test('bin：--quiet 仍打印退出码行，进程退出码与之一致', () => {
  const r = cli(['audit', FIX('allow-deny-overlap.json'), '--quiet']);
  assert.equal(r.status, 1);
  assert.equal(r.stdout, '结论：violation\n退出码：1\n');
});

test('bin：用法错误与策略错误走 stderr「错误：」+ 退出码 2', () => {
  const a = cli(['audit', FIX('invalid-regex.json')]);
  assert.equal(a.status, 2);
  assert.equal(a.stdout, '');
  assert.match(a.stderr, /^错误：正则语法不合法/);
  const b = cli(['audit', FIX('invalid-schema.json')]);
  assert.equal(b.status, 2);
  assert.match(b.stderr, /^错误：schema 必须是/);
  const c = cli(['audit', FIX('no-such.json')]);
  assert.equal(c.status, 2);
  assert.match(c.stderr, /^错误：读不到策略文件/);
  const d = cli(['frobnicate']);
  assert.equal(d.status, 2);
  assert.match(d.stderr, /^错误：不认识的子命令/);
  const e = cli([]);
  assert.equal(e.status, 2);
  assert.ok(e.stdout.startsWith('inclproof — '));
});

test('bin：--version / --help 退出码 0', () => {
  const v = cli(['--version']);
  assert.equal(v.status, 0);
  assert.equal(v.stdout, `inclproof ${VERSION}\n`);
  const h = cli(['--help']);
  assert.equal(h.status, 0);
  assert.equal(h.stdout, `${USAGE}\n`);
});

test('bin：管道截断不影响退出码语义（process.exitCode 自然退出）', () => {
  const r = spawnSync('/bin/sh', ['-c', `${JSON.stringify(process.execPath)} ${JSON.stringify(BIN)} audit ${JSON.stringify(FIX('multi-bug.json'))} --quiet | cat`], { encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.equal(r.stdout, '结论：violation\n退出码：1\n');
  const r2 = spawnSync('/bin/sh', ['-c', `${JSON.stringify(process.execPath)} ${JSON.stringify(BIN)} audit ${JSON.stringify(FIX('multi-bug.json'))} --quiet; echo "rc=$?"`], { encoding: 'utf8' });
  assert.equal(r2.stdout, '结论：violation\n退出码：1\nrc=1\n');
});

test('USAGE：声明三种 kind 的 schema 示例、退出码表与可证明片段', () => {
  for (const s of ['inclproof audit <policy.json>', '0  成立（sound）', '1  不成立（violation）', '3  未决（unproven）', '2  用法错误', SCHEMA, 'whitelist', 'routes', 'migration', 'expectComplete', 'equivalent', 'opaque']) {
    assert.ok(USAGE.includes(s), s);
  }
});

test('cli 与库一致：run(audit) 的 stdout 等于 render(auditPolicy(validatePolicy(raw)))', () => {
  const raw = fixtureRaw('multi-bug.json');
  const expected = render(auditPolicy(validatePolicy(raw)), 'text');
  assert.equal(run(['audit', FIX('multi-bug.json')]).stdout, expected);
  assert.equal(fixturePolicy('multi-bug.json').name, raw.name);
});
