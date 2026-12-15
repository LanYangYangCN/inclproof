import test from 'node:test';
import assert from 'node:assert/strict';
import {
  collectWitnesses, probeAlphabet, enumerateStrings, provePolicy, validatePolicy, SCHEMA, KIND_OF_CODE,
} from '../src/index.mjs';
import { fixturePolicy, auditFixture } from './helpers.mjs';

const wit = (name) => {
  const policy = fixturePolicy(name);
  const proof = provePolicy(policy);
  return { policy, proof, out: collectWitnesses(policy, proof) };
};

test('probeAlphabet：取策略字面量并用默认字符补足 8 个', () => {
  assert.equal(probeAlphabet(fixturePolicy('allow-deny-overlap.json')).join(''), '/apidmnb');
  assert.equal(probeAlphabet(fixturePolicy('sound-whitelist.json')).join(''), '/apihelt');
});

test('probeAlphabet：opaque 模式的字面量不计入，默认字符补齐', () => {
  const p = fixturePolicy('opaque-lookahead.json');
  assert.equal(probeAlphabet(p).join(''), '/apib0_.');
  assert.equal(probeAlphabet(p).length, 8);
});

test('probeAlphabet：最多 8 个字符且不重复', () => {
  const p = validatePolicy({ schema: SCHEMA, kind: 'whitelist', name: '字母表', allow: ['^abcdefghij$'] });
  const a = probeAlphabet(p);
  assert.equal(a.length, 8);
  assert.equal(new Set(a).size, 8);
  assert.equal(a.join(''), 'abcdefgh');
});

test('enumerateStrings：按长度从小到大枚举，含空串', () => {
  assert.deepEqual(enumerateStrings(['a', 'b'], 2), ['', 'a', 'b', 'aa', 'ab', 'ba', 'bb']);
  assert.deepEqual(enumerateStrings(['x'], 0), ['']);
  assert.equal(enumerateStrings(['a', 'b', 'c'], 3).length, 1 + 3 + 9 + 27);
});

test('collectWitnesses：allow-deny-overlap 给出 in-both 见证，两条规则都被真实引擎复现为 true', () => {
  const { out } = wit('allow-deny-overlap.json');
  assert.equal(out.witnesses.length, 1);
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP101');
  assert.equal(w.kind, 'in-both');
  assert.equal(w.string, '/api/admin');
  assert.equal(w.display, '"/api/admin"');
  assert.equal(w.length, 10);
  assert.equal(w.reproduced, true);
  assert.deepEqual(w.checks, [
    { id: 'allow-api', pattern: '^/api/', flags: '', expect: true, actual: true },
    { id: 'deny-admin', pattern: '^/api/admin', flags: '', expect: true, actual: true },
  ]);
  assert.equal(out.contradictions.length, 0);
});

test('collectWitnesses：required-not-allowed 见证含「必保命中 + 所有 allow 不命中」', () => {
  const { out } = wit('required-not-allowed.json');
  const w = out.witnesses[0];
  assert.equal(w.kind, 'in-required-not-allow');
  assert.equal(w.checks.length, 2);
  assert.equal(w.checks[0].id, 'req-legacy');
  assert.equal(w.checks[0].expect, true);
  assert.equal(w.checks[0].actual, true);
  assert.equal(w.checks[1].id, 'allow-api');
  assert.equal(w.checks[1].expect, false);
  assert.equal(w.checks[1].actual, false);
  assert.equal(w.anyOf, undefined);
});

test('collectWitnesses：routes-shadowed 见证 checks 路由本身 + anyOf 更早路由命中', () => {
  const { out } = wit('routes-shadowed.json');
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP110');
  assert.equal(w.kind, 'shadowed');
  assert.equal(w.string, '/admin/export');
  assert.deepEqual(w.checks, [{ id: 'route-export', pattern: '^/admin/export$', flags: '', expect: true, actual: true }]);
  assert.deepEqual(w.anyOf, [{ id: 'route-admin', pattern: '^/admin/.*', flags: '', actual: true }]);
  assert.equal(w.anyOfExpect, true);
});

test('collectWitnesses：routes-partial 见证是 partial-shadow，同样带 anyOf', () => {
  const { out } = wit('routes-partial.json');
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP111');
  assert.equal(w.kind, 'partial-shadow');
  assert.equal(w.string, '/admin/export/');
  assert.equal(w.anyOf.length, 1);
  assert.equal(w.anyOf[0].id, 'route-export');
  assert.equal(w.anyOf[0].actual, true);
});

test('collectWitnesses：routes-uncovered 空串反例对每条路由都期望 false', () => {
  const { out } = wit('routes-uncovered.json');
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP112');
  assert.equal(w.kind, 'uncovered');
  assert.equal(w.string, '');
  assert.equal(w.length, 0);
  assert.equal(w.checks.length, 2);
  assert.ok(w.checks.every((c) => c.expect === false && c.actual === false));
});

test('collectWitnesses：migration-dropped 见证 checks 新规则 false + anyOf 旧规则 true', () => {
  const { out } = wit('migration-dropped.json');
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP120');
  assert.equal(w.kind, 'in-before-not-after');
  assert.equal(w.string, '/v1/users/0');
  assert.deepEqual(w.checks, [{ id: 'v2', pattern: '^/v1/users/\\d{2,}$', flags: '', expect: false, actual: false }]);
  assert.deepEqual(w.anyOf, [{ id: 'v1', pattern: '^/v1/users/\\d+$', flags: '', actual: true }]);
});

test('collectWitnesses：migration-added 见证 checks 旧规则 false + anyOf 新规则 true', () => {
  const { out } = wit('migration-added.json');
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP121');
  assert.equal(w.kind, 'in-after-not-before');
  assert.equal(w.string, '/api/v2/');
  assert.deepEqual(w.checks, [{ id: 'v1', pattern: '^/api/v1/.*', flags: '', expect: false, actual: false }]);
  assert.equal(w.anyOf[0].id, 'v2');
  assert.equal(w.anyOf[0].actual, true);
});

test('collectWitnesses：empty-language 见证是空语言语料复核（无 string 字段）', () => {
  const { out } = wit('empty-language.json');
  assert.equal(out.witnesses.length, 1);
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP130');
  assert.equal(w.kind, 'empty');
  assert.equal(w.subject, 'deny-dead');
  assert.equal(w.probed, 585);
  assert.equal(w.reproduced, true);
  assert.equal('string' in w, false);
  assert.equal(w.checks, undefined);
});

test('collectWitnesses：redundant-allow 见证是 covered 抽样（每条抽样串都命中覆盖规则）', () => {
  const { out } = wit('redundant-allow.json');
  assert.equal(out.witnesses.length, 1);
  const w = out.witnesses[0];
  assert.equal(w.code, 'IP131');
  assert.equal(w.kind, 'covered');
  assert.deepEqual(w.by, ['allow-api']);
  assert.equal(w.sampled, 1);
  assert.deepEqual(w.sample, ['"/api/v1"']);
  assert.equal(w.reproduced, true);
});

test('collectWitnesses：probe 统计 = 字符串数 × 模式数，关系数是带探针的关系条数', () => {
  const { out } = wit('sound-whitelist.json');
  assert.equal(out.witnesses.length, 0);
  assert.equal(out.contradictions.length, 0);
  assert.deepEqual(out.probe, {
    alphabet: '/apihelt', maxLength: 3, strings: 585, patterns: 4, checks: 2340, relations: 3,
  });
  assert.equal(out.probe.checks, out.probe.strings * out.probe.patterns);
  const multi = wit('multi-bug.json').out;
  assert.deepEqual(multi.probe, {
    alphabet: '/apiv1dm', maxLength: 3, strings: 585, patterns: 4, checks: 2340, relations: 2,
  });
});

test('collectWitnesses：探针字母表恒为 8 个字符，枚举长度上限 3（585 条）', () => {
  const p = validatePolicy({ schema: SCHEMA, kind: 'whitelist', name: '小字母表', allow: ['^ab$'] });
  const out = collectWitnesses(p, provePolicy(p));
  assert.equal(out.probe.alphabet, 'ab0_/.- ');
  assert.equal(out.probe.maxLength, 3);
  assert.equal(out.probe.strings, 585);
  assert.equal(out.probe.strings, 1 + 8 + 64 + 512);
});

test('collectWitnesses：结构证明的反例串真实引擎不复现 → 登记 IP151 矛盾且不发见证', () => {
  const policy = fixturePolicy('allow-deny-overlap.json');
  const proof = structuredClone(provePolicy(policy));
  const r = proof.relations.find((x) => x.status === 'violated');
  r.witnessSpec.string = '/nope';
  r.witnessSpec.length = 5;
  const out = collectWitnesses(policy, proof);
  assert.equal(out.witnesses.length, 0);
  assert.equal(out.contradictions.length, 1);
  assert.equal(out.contradictions[0].relationId, r.id);
  assert.equal(out.contradictions[0].code, 'IP151');
  assert.match(out.contradictions[0].message, /真实 RegExp 复现不一致/);
  assert.match(out.contradictions[0].message, /allow-api 期望 true 实际 false/);
});

const TINY = () => validatePolicy({ schema: SCHEMA, kind: 'whitelist', name: '小策略', allow: ['^/a'] });

test('collectWitnesses：结构证明说语言为空但真实引擎命中探针串 → 矛盾', () => {
  const policy = TINY();
  const proof = structuredClone(provePolicy(policy));
  const r = proof.relations[0];
  r.status = 'violated';
  r.code = 'IP130';
  r.witnessSpec = { kind: 'empty', patternId: 'allow-1' };
  r.probeWhenViolated = null;
  const out = collectWitnesses(policy, proof);
  assert.equal(out.witnesses.length, 0);
  assert.equal(out.contradictions.length, 1);
  assert.match(out.contradictions[0].message, /判定 allow-1 的语言为空，但真实 RegExp 在 "\/a" 上匹配为 true/);
});

test('collectWitnesses：结构证明说被覆盖但抽样串不命中覆盖规则 → 矛盾', () => {
  const policy = validatePolicy({
    schema: SCHEMA, kind: 'whitelist', name: '假覆盖',
    allow: ['^/api/x', '^/api/v1$'],
  });
  const proof = provePolicy(policy);
  const relation = {
    id: 'redundant:allow-2', code: 'IP131', claim: 'L(allow-2) ⊄ ⋃{allow-1}', status: 'violated', subject: 'allow-2',
    detail: '注入', witnessSpec: { kind: 'covered', patternId: 'allow-2', by: ['allow-1'] },
    probeWhenHolds: null, probeWhenViolated: null,
  };
  const out = collectWitnesses(policy, { ...proof, relations: [...proof.relations, relation] });
  const c = out.contradictions.find((x) => x.relationId === 'redundant:allow-2');
  assert.ok(c);
  assert.match(c.message, /不命中任何覆盖规则（allow-1）/);
  assert.equal(out.witnesses.some((w) => w.relationId === 'redundant:allow-2'), false);
});

test('collectWitnesses：holds 关系被独立枚举探针找到反例 → 矛盾（探针说关系不成立）', () => {
  const policy = TINY();
  const proof = structuredClone(provePolicy(policy));
  proof.relations[0].probeWhenHolds = { kind: 'matches', a: ['allow-1'] };
  const out = collectWitnesses(policy, proof);
  assert.equal(out.contradictions.length, 1);
  assert.match(out.contradictions[0].message, /独立枚举探针在 "\/a" 上发现关系 nonempty:allow-1/);
  assert.match(out.contradictions[0].message, /不成立，但结构证明判定为成立/);
});

test('collectWitnesses：violated 关系被独立枚举探针推翻 → 矛盾（探针说关系成立）', () => {
  const policy = TINY();
  const proof = structuredClone(provePolicy(policy));
  proof.relations[0] = {
    id: 'conflict:allow-1*allow-1', code: 'IP101', claim: 'L(allow-1) ∩ L(allow-1) = ∅', status: 'violated', subject: 'allow-1',
    detail: '注入', witnessSpec: { kind: 'in-both', string: '/a', length: 2, left: 'allow-1', right: 'allow-1' },
    probeWhenHolds: null, probeWhenViolated: { kind: 'matches', a: ['allow-1'] },
  };
  const out = collectWitnesses(policy, proof);
  assert.equal(out.witnesses.length, 1);
  assert.equal(out.witnesses[0].reproduced, true);
  assert.equal(out.contradictions.length, 1);
  assert.match(out.contradictions[0].message, /独立枚举探针在 "\/a" 上发现关系 conflict:allow-1\*allow-1/);
  assert.match(out.contradictions[0].message, /成立，但结构证明判定为不成立（给出的反例是 "\/a"）/);
});

test('collectWitnesses：KIND_OF_CODE 与规则表 witnessKind 一一对应', () => {
  for (const [code, kind] of Object.entries(KIND_OF_CODE)) {
    assert.equal(typeof kind, 'string');
    assert.ok(code.startsWith('IP1'));
  }
  assert.equal(KIND_OF_CODE.IP101, 'in-both');
  assert.equal(KIND_OF_CODE.IP131, 'covered');
});

test('collectWitnesses：multibug 三条见证的形态序列是 in-both / in-required-not-allow / covered', () => {
  const r = auditFixture('multi-bug.json');
  assert.deepEqual(r.witnesses.map((w) => w.kind), ['in-both', 'in-required-not-allow', 'covered']);
  assert.ok(r.witnesses.every((w) => w.reproduced === true));
});
