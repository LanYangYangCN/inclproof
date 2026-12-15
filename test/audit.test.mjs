import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import {
  auditPolicy, crossCheck, finding, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, KIND_OF_CODE,
  verdictFromFindings, renderJson, provePolicy, validatePolicy, SCHEMA,
} from '../src/index.mjs';
import { auditFixture, fixturePolicy, fixtureRaw, ROOT } from './helpers.mjs';

const codesOf = (r) => r.findings.map((f) => f.code);

test('夹具矩阵：sound 类八份策略零发现、退出码 0', () => {
  const names = [
    'minimal.json', 'sound-whitelist.json', 'kelvin.json', 'no-dotall.json',
    'migration-equivalent.json', 'migration-superset.json', 'migration-subset.json', 'routes-sound.json',
  ];
  for (const name of names) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'sound', name);
    assert.deepEqual(r.findings, [], name);
    assert.equal(r.proof.status, 'holds', name);
    assert.equal(r.witnesses.length, 0, name);
    assert.equal(r.contradictions.length, 0, name);
  }
});

test('夹具矩阵：warning 类三份策略结论仍是 sound，只带一条提示发现', () => {
  const cases = [['redundant-allow.json', 'IP131'], ['empty-language.json', 'IP130'], ['routes-partial.json', 'IP111']];
  for (const [name, code] of cases) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'sound', name);
    assert.equal(r.proof.status, 'holds', name);
    assert.deepEqual(codesOf(r), [code], name);
    assert.equal(r.findings[0].severity, 'warning', name);
    assert.equal(r.witnesses.length, 1, name);
    assert.equal(r.witnesses[0].code, code, name);
  }
});

test('夹具矩阵：violation 类九份策略各只有一条 error 发现且带已复现见证', () => {
  const cases = [
    ['allow-deny-overlap.json', 'IP101'], ['case-fold.json', 'IP101'], ['dotall.json', 'IP101'],
    ['unicode-escape.json', 'IP101'], ['required-not-allowed.json', 'IP102'], ['routes-shadowed.json', 'IP110'],
    ['routes-uncovered.json', 'IP112'], ['migration-dropped.json', 'IP120'], ['migration-added.json', 'IP121'],
  ];
  for (const [name, code] of cases) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'violation', name);
    assert.equal(r.proof.status, 'violated', name);
    assert.deepEqual(codesOf(r), [code], name);
    assert.equal(r.findings[0].severity, 'error', name);
    assert.equal(r.findings[0].witness.kind, KIND_OF_CODE[code], name);
    assert.equal(r.findings[0].witness.reproduced, true, name);
    assert.equal(r.witnesses.length, 1, name);
  }
});

test('夹具矩阵：unproven 类六份策略给出 IP150 / IP152 且不冒充 sound', () => {
  const opaque = ['opaque-backref.json', 'opaque-lookahead.json', 'opaque-flag.json', 'opaque-anchor.json', 'opaque-word-boundary.json'];
  for (const name of opaque) {
    const r = auditFixture(name);
    assert.equal(r.verdict, 'unproven', name);
    assert.equal(r.proof.status, 'unproven', name);
    assert.deepEqual(codesOf(r), ['IP150'], name);
    assert.equal(r.findings[0].severity, 'unproven', name);
    assert.equal(r.witnesses.length, 0, name);
  }
  const b = auditFixture('budget-exceeded.json');
  assert.equal(b.verdict, 'unproven');
  assert.deepEqual(codesOf(b), ['IP152']);
  assert.equal(b.findings[0].severity, 'unproven');
  assert.deepEqual(b.proof.budget.map((x) => x.id), ['allow-huge']);
});

test('夹具矩阵：multi-bug → IP101 / IP102 / IP131 三条发现，violation 且带三条见证', () => {
  const r = auditFixture('multi-bug.json');
  assert.equal(r.verdict, 'violation');
  assert.deepEqual(codesOf(r), ['IP101', 'IP102', 'IP131']);
  assert.deepEqual(r.findings.map((f) => f.severity), ['error', 'error', 'warning']);
  assert.equal(r.witnesses.length, 3);
  assert.deepEqual(r.witnesses.map((w) => w.kind), ['in-both', 'in-required-not-allow', 'covered']);
  assert.equal(r.proof.relations.length, 8);
});

test('夹具矩阵：violation-plus-opaque → violation 优先，发现 [IP101, IP150]', () => {
  const r = auditFixture('violation-plus-opaque.json');
  assert.equal(r.verdict, 'violation');
  assert.equal(r.proof.status, 'violated');
  assert.deepEqual(codesOf(r), ['IP101', 'IP150']);
  assert.equal(r.witnesses.length, 1);
  assert.equal(r.witnesses[0].kind, 'in-both');
  assert.equal(r.findings[1].witness, undefined);
});

test('夹具矩阵：全部合法夹具的发现按 RULE_ORDER 升序，且结论等于 verdictFromFindings', () => {
  const dir = join(ROOT, 'examples', 'fixtures');
  let n = 0;
  for (const name of readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) {
    if (name.startsWith('invalid-')) continue;
    const r = auditFixture(name);
    for (let i = 1; i < r.findings.length; i += 1) {
      assert.ok(RULE_ORDER.get(r.findings[i - 1].code) <= RULE_ORDER.get(r.findings[i].code), name);
    }
    assert.equal(r.verdict, verdictFromFindings(r.findings), name);
    assert.equal(r.verdict, r.contradictions.length > 0 ? 'unproven' : r.verdict, name);
    n += 1;
  }
  assert.ok(n >= 28);
});

test('夹具矩阵：全部合法夹具两层证据交叉核对通过（crossCheck 返回 null）', () => {
  const dir = join(ROOT, 'examples', 'fixtures');
  for (const name of readdirSync(dir).filter((x) => x.endsWith('.json')).sort()) {
    if (name.startsWith('invalid-')) continue;
    const r = auditFixture(name);
    const verdict = crossCheck(r.proof, { witnesses: r.witnesses, contradictions: r.contradictions }, r.findings);
    assert.equal(verdict, null, `${name}: ${verdict}`);
    for (const f of r.findings) {
      const rule = RULES_BY_CODE.get(f.code);
      if (!rule.witnessKind) {
        assert.equal(f.witness, undefined, name);
        continue;
      }
      assert.equal(f.witness.kind, rule.witnessKind, name);
      assert.equal(f.witness.reproduced, true, name);
      assert.equal(f.witness.code, f.code, name);
    }
  }
});

test('auditPolicy：结果字段契约与发现对象字段', () => {
  const r = auditFixture('multi-bug.json');
  assert.deepEqual(Object.keys(r).sort(), ['contradictions', 'findings', 'kind', 'policy', 'probe', 'proof', 'verdict', 'witnesses']);
  assert.equal(r.policy, '多处问题叠加：重叠 + 必保未覆盖 + 冗余 allow');
  assert.equal(r.kind, 'whitelist');
  const f = r.findings[0];
  assert.deepEqual(Object.keys(f).sort(), ['code', 'layer', 'message', 'severity', 'subject', 'title', 'witness']);
  assert.equal(f.title, 'allow-deny-overlap');
  assert.equal(f.layer, 'conflict');
  assert.equal(f.subject, 'allow-api');
  assert.equal(f.witness, r.witnesses[0]);
});

test('auditPolicy：发现文案 —— 冲突 / 覆盖 / 遮蔽 / 迁移 / 卫生 / 元层', () => {
  assert.match(auditFixture('allow-deny-overlap.json').findings[0].message, /allow 规则 allow-api 与 deny 规则 deny-admin 存在共同输入："\/api\/admin"（长度 10）/);
  assert.match(auditFixture('required-not-allowed.json').findings[0].message, /require 规则 req-legacy 的输入 "\/v1\/"（长度 4）不被任何 allow 规则覆盖/);
  assert.match(auditFixture('routes-shadowed.json').findings[0].message, /路由 route-export 被更早的路由（route-admin）完全遮蔽："\/admin\/export"（长度 13）/);
  assert.match(auditFixture('routes-partial.json').findings[0].message, /部分重叠.*被更早规则截走；仍有 "\/admin\/" 只命中它/);
  assert.match(auditFixture('routes-uncovered.json').findings[0].message, /expectComplete=true，但存在不匹配任何路由的输入 ""（长度 0）/);
  assert.match(auditFixture('migration-dropped.json').findings[0].message, /迁移后丢失："\/v1\/users\/0"（长度 11）在迁移前可匹配、迁移后不再匹配/);
  assert.match(auditFixture('migration-added.json').findings[0].message, /迁移后新增匹配："\/api\/v2\/"（长度 8）在迁移前不匹配、迁移后匹配/);
  assert.match(auditFixture('empty-language.json').findings[0].message, /规则 deny-dead（deny）匹配不到任何字符串（可达 2 个 DFA 状态，无接受态）/);
  assert.match(auditFixture('redundant-allow.json').findings[0].message, /allow 规则 allow-api-v1 被更早的 allow 规则（allow-api）完全覆盖：冗余/);
});

test('auditPolicy：IP150 文案含模式 id、所属列表、转义斜杠的 /pattern/flags 与 reason', () => {
  const r = auditFixture('opaque-backref.json');
  assert.equal(r.findings[0].subject, 'allow-dup');
  assert.equal(r.findings[0].message, '模式 allow-dup（allow，/^(a+)\\1$/）超出可证明片段：backreference-or-octal。它参与的包含 / 重叠关系无法判定');
  const f = auditFixture('opaque-flag.json');
  assert.equal(f.findings[0].message, '模式 allow-multiline（allow，/^\\/api\\/$/m）超出可证明片段：flag:m。它参与的包含 / 重叠关系无法判定');
});

test('auditPolicy：IP152 文案 —— 模式级与关系级两种句式，都声明不冒充 sound', () => {
  const b = auditFixture('budget-exceeded.json');
  assert.equal(b.findings[0].subject, 'allow-huge');
  assert.equal(
    b.findings[0].message,
    '模式 allow-huge（allow，/^((a{32}){32}){32}$/）分析超出预算：NFA 状态数超过上限 4096。判定被放弃 —— 不冒充 sound',
  );
  const p = validatePolicy({
    schema: SCHEMA, kind: 'whitelist', name: '关系级预算',
    allow: ['^[a-z]*a[a-z]{20}$'], deny: ['^[a-z]*b[a-z]{20}$'],
  });
  const r = auditPolicy(p);
  assert.equal(r.verdict, 'unproven');
  assert.ok(r.findings.length >= 1);
  assert.ok(r.findings.every((f) => f.code === 'IP152'));
  assert.ok(r.findings.some((f) => f.message === '关系 conflict:allow-1*deny-1 的分析超出预算：乘积自动机状态数超过上限 20000。判定被放弃 —— 不冒充 sound'));
  assert.ok(r.findings.every((f) => f.message.endsWith('不冒充 sound')));
});

test('auditPolicy：opaque 模式阻断 allow 侧时其余关系仍审计，提示与发现互不折叠', () => {
  const p = validatePolicy({
    schema: SCHEMA, kind: 'whitelist', name: '混合',
    allow: ['^/api/', '^(a+)\\1$'], deny: ['^/api/admin'], require: ['^/api/v1/'],
  });
  const r = auditPolicy(p);
  assert.equal(r.verdict, 'violation');
  assert.deepEqual(codesOf(r), ['IP101', 'IP150']);
  assert.equal(r.proof.opaque.length, 1);
  assert.equal(r.proof.relations.some((x) => x.id.startsWith('cover:')), false);
});

test('auditPolicy：两次审计同一策略的 JSON 报告逐字节相同', () => {
  const a = renderJson(auditFixture('multi-bug.json'));
  const b = renderJson(auditFixture('multi-bug.json'));
  assert.equal(a, b);
});

test('auditPolicy：单测直接调用 provePolicy 得到相同关系表（audit 不篡改证明）', () => {
  const p = fixturePolicy('multi-bug.json');
  const r = auditPolicy(p);
  assert.deepEqual(r.proof, provePolicy(p));
});

test('auditPolicy：渲染级字段契约 —— 带见证的发现渲染复现行，不带见证的发现不渲染', () => {
  const r = auditFixture('routes-shadowed.json');
  assert.equal(typeof r.findings[0].witness.checks[0].expect, 'boolean');
  assert.equal(r.findings[0].witness.anyOf[0].actual, true);
  assert.equal(r.findings[0].witness.anyOfExpect, true);
});

test('crossCheck：正常结果返回 null', () => {
  const r = auditFixture('allow-deny-overlap.json');
  assert.equal(crossCheck(r.proof, { witnesses: r.witnesses, contradictions: r.contradictions }, r.findings), null);
});

test('crossCheck：violated 关系既无见证也无矛盾 → 报告缺证', () => {
  const r = auditFixture('allow-deny-overlap.json');
  const msg = crossCheck(r.proof, { witnesses: [], contradictions: [] }, r.findings);
  assert.equal(msg, '关系 conflict:allow-api*deny-admin（IP101）被判为不成立，但见证层既没有复现、也没有登记矛盾');
});

test('crossCheck：带 witnessKind 的发现缺少对应形态见证 → 报告形态不一致', () => {
  const proof = provePolicy(fixturePolicy('sound-whitelist.json'));
  const findings = [finding('IP101', 'x', '注入的发现')];
  const msg = crossCheck(proof, { witnesses: [], contradictions: [] }, findings);
  assert.equal(msg, 'IP101（allow-deny-overlap）要求 in-both 形态的见证，见证层没有提供：两层证据形态不一致');
});

test('crossCheck：见证指向不存在的结构证明关系', () => {
  const proof = provePolicy(fixturePolicy('sound-whitelist.json'));
  const w = [{ code: 'IP101', relationId: 'ghost', kind: 'in-both', reproduced: true }];
  assert.equal(crossCheck(proof, { witnesses: w, contradictions: [] }, []), '见证 ghost 没有对应的结构证明关系');
});

test('crossCheck：见证为 holds 的关系作证 → 两层证据矛盾', () => {
  const proof = provePolicy(fixturePolicy('sound-whitelist.json'));
  const w = [{ code: 'IP130', relationId: 'nonempty:allow-api', kind: 'empty', reproduced: true }];
  const msg = crossCheck(proof, { witnesses: w, contradictions: [] }, []);
  assert.equal(msg, '见证层复现了 nonempty:allow-api 的反例，但结构证明判定它成立：两层证据矛盾');
});

test('crossCheck：见证规则码与结构证明不一致', () => {
  const r = auditFixture('allow-deny-overlap.json');
  const w = [{ ...r.witnesses[0], code: 'IP102' }];
  const msg = crossCheck(r.proof, { witnesses: w, contradictions: [] }, []);
  assert.equal(msg, '见证 conflict:allow-api*deny-admin 的规则码 IP102 与结构证明的 IP101 不一致');
});

test('crossCheck：见证形态与规则码要求的形态不一致', () => {
  const r = auditFixture('allow-deny-overlap.json');
  const w = [{ ...r.witnesses[0], kind: 'shadowed' }];
  const msg = crossCheck(r.proof, { witnesses: w, contradictions: [] }, []);
  assert.equal(msg, '见证 conflict:allow-api*deny-admin 的形态 shadowed 与规则 IP101 要求的 in-both 不一致');
});

test('crossCheck：发现含 breach 码但结构证明声明 holds → 矛盾', () => {
  const r = auditFixture('allow-deny-overlap.json');
  const lyingProof = { ...r.proof, status: 'holds' };
  const msg = crossCheck(lyingProof, { witnesses: r.witnesses, contradictions: [] }, r.findings);
  assert.equal(msg, '发现里含 breach 规则码（IP101），但结构证明判定 holds：两层证据矛盾');
});

test('crossCheck：结构证明声明 violated 但发现里没有任何 breach 码 → 矛盾；有矛盾登记则放行', () => {
  const r = auditFixture('allow-deny-overlap.json');
  const msg = crossCheck(r.proof, { witnesses: r.witnesses, contradictions: [] }, []);
  assert.equal(msg, '结构证明判定 violated，但发现里没有任何 breach 规则码：两层证据矛盾');
  const relaxed = crossCheck(r.proof, { witnesses: r.witnesses, contradictions: [{ relationId: 'x', code: 'IP151', message: 'm' }] }, []);
  assert.equal(relaxed, null);
});

test('crossCheck：BREACH_CODES 只含 error / critical 的 breach 规则码', () => {
  assert.deepEqual([...BREACH_CODES].sort(), ['IP101', 'IP102', 'IP110', 'IP112', 'IP120', 'IP121']);
  for (const code of BREACH_CODES) {
    const rule = RULES_BY_CODE.get(code);
    assert.equal(rule.breach, true);
    assert.ok(rule.severity === 'error' || rule.severity === 'critical');
  }
  assert.equal(RULES_BY_CODE.get('IP111').breach, false);
  assert.equal(RULES_BY_CODE.get('IP130').breach, false);
});

test('crossCheck：夹具 raw 的 schema 字段全部是 inclproof.policy.v1（invalid-schema 除外）', () => {
  const dir = join(ROOT, 'examples', 'fixtures');
  for (const name of readdirSync(dir).filter((x) => x.endsWith('.json'))) {
    if (name === 'invalid-schema.json') continue;
    const raw = fixtureRaw(name);
    assert.equal(raw.schema, SCHEMA, name);
  }
  assert.equal(fixtureRaw('invalid-schema.json').schema, 'wrong.schema.v1');
});
