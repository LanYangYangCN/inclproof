import test from 'node:test';
import assert from 'node:assert/strict';
import {
  provePolicy, validatePolicy, KIND_OF_CODE, SCHEMA, auditPolicy,
} from '../src/index.mjs';
import { fixturePolicy, fixtureRaw, ROOT } from './helpers.mjs';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';

const rel = (proof, id) => proof.relations.find((r) => r.id === id);

test('provePolicy：sound-whitelist 八条关系全部 holds，无 opaque / budget', () => {
  const proof = provePolicy(fixturePolicy('sound-whitelist.json'));
  assert.equal(proof.status, 'holds');
  assert.equal(proof.relations.length, 8);
  assert.ok(proof.relations.every((r) => r.status === 'holds' && r.witnessSpec === null));
  assert.deepEqual(proof.opaque, []);
  assert.deepEqual(proof.budget, []);
  assert.ok(rel(proof, 'conflict:allow-api*deny-admin'));
  assert.ok(rel(proof, 'cover:req-v1'));
  assert.ok(rel(proof, 'redundant:allow-health'));
});

test('provePolicy：allow-deny-overlap 冲突关系 violated，给出最短反例串与独立探针描述', () => {
  const proof = provePolicy(fixturePolicy('allow-deny-overlap.json'));
  assert.equal(proof.status, 'violated');
  const r = rel(proof, 'conflict:allow-api*deny-admin');
  assert.equal(r.code, 'IP101');
  assert.equal(r.status, 'violated');
  assert.deepEqual(r.witnessSpec, { kind: 'in-both', string: '/api/admin', length: 10, left: 'allow-api', right: 'deny-admin' });
  assert.equal(r.probeWhenHolds, null);
  assert.equal(r.probeWhenViolated, null);
  assert.equal(rel(proof, 'nonempty:allow-api').status, 'holds');
  assert.equal(rel(proof, 'nonempty:deny-admin').status, 'holds');
  assert.equal(rel(proof, 'nonempty:allow-api').probeWhenHolds, null);
});

test('provePolicy：required-not-allowed 只让未覆盖的 require 关系 violated，已覆盖的 holds 带 subset 探针', () => {
  const proof = provePolicy(fixturePolicy('required-not-allowed.json'));
  assert.equal(proof.status, 'violated');
  const bad = rel(proof, 'cover:req-legacy');
  assert.equal(bad.code, 'IP102');
  assert.equal(bad.status, 'violated');
  assert.equal(bad.witnessSpec.kind, 'in-required-not-allow');
  assert.equal(bad.witnessSpec.required, 'req-legacy');
  assert.deepEqual(bad.witnessSpec.allow, ['allow-api']);
  const ok = rel(proof, 'cover:req-v1');
  assert.equal(ok.status, 'holds');
  assert.deepEqual(ok.probeWhenHolds, { kind: 'subset', a: ['req-v1'], b: ['allow-api'] });
});

test('provePolicy：routes-shadowed 完全遮蔽 → IP110 shadowed，violated 探针是 subset', () => {
  const proof = provePolicy(fixturePolicy('routes-shadowed.json'));
  assert.equal(proof.status, 'violated');
  const r = rel(proof, 'shadow:route-export');
  assert.equal(r.code, 'IP110');
  assert.equal(r.status, 'violated');
  assert.deepEqual(r.witnessSpec, { kind: 'shadowed', string: '/admin/export', length: 13, route: 'route-export', earlier: ['route-admin'] });
  assert.deepEqual(r.probeWhenViolated, { kind: 'subset', a: ['route-export'], b: ['route-admin'] });
  const first = rel(proof, 'nonempty:route-admin');
  assert.equal(first.status, 'holds');
});

test('provePolicy：routes-partial 部分遮蔽是 warning（IP111）不改变结构证明结论', () => {
  const proof = provePolicy(fixturePolicy('routes-partial.json'));
  assert.equal(proof.status, 'holds');
  const r = rel(proof, 'shadow:route-admin');
  assert.equal(r.code, 'IP111');
  assert.equal(r.status, 'violated');
  assert.equal(r.witnessSpec.kind, 'partial-shadow');
  assert.equal(r.witnessSpec.route, 'route-admin');
  assert.deepEqual(r.witnessSpec.earlier, ['route-export']);
  assert.equal(r.witnessSpec.kept, '/admin/');
});

test('provePolicy：routes-uncovered expectComplete → IP112 uncovered，空串是最短未覆盖输入', () => {
  const proof = provePolicy(fixturePolicy('routes-uncovered.json'));
  assert.equal(proof.status, 'violated');
  const r = rel(proof, 'complete');
  assert.equal(r.code, 'IP112');
  assert.equal(r.subject, 'routes');
  assert.deepEqual(r.witnessSpec, { kind: 'uncovered', string: '', length: 0, routes: ['route-api', 'route-admin'] });
  assert.equal(rel(proof, 'shadow:route-admin').status, 'holds');
  assert.deepEqual(rel(proof, 'shadow:route-admin').probeWhenHolds, { kind: 'overlap', a: ['route-admin'], b: ['route-api'] });
});

test('provePolicy：migration-dropped → IP120 in-before-not-after，added 方向 holds', () => {
  const proof = provePolicy(fixturePolicy('migration-dropped.json'));
  assert.equal(proof.status, 'violated');
  const r = rel(proof, 'migration:dropped');
  assert.equal(r.code, 'IP120');
  assert.equal(r.witnessSpec.kind, 'in-before-not-after');
  assert.deepEqual(r.witnessSpec.before, ['v1']);
  assert.deepEqual(r.witnessSpec.after, ['v2']);
  assert.equal(rel(proof, 'migration:added').status, 'holds');
});

test('provePolicy：migration-added → IP121 in-after-not-before，dropped 方向 holds', () => {
  const proof = provePolicy(fixturePolicy('migration-added.json'));
  assert.equal(proof.status, 'violated');
  const r = rel(proof, 'migration:added');
  assert.equal(r.code, 'IP121');
  assert.equal(r.witnessSpec.kind, 'in-after-not-before');
  assert.equal(rel(proof, 'migration:dropped').status, 'holds');
});

test('provePolicy：migration-equivalent 两方向都 holds；默认 expect 是 equivalent', () => {
  const proof = provePolicy(fixturePolicy('migration-equivalent.json'));
  assert.equal(proof.status, 'holds');
  assert.equal(proof.relations.length, 4);
  assert.equal(rel(proof, 'migration:dropped').status, 'holds');
  assert.equal(rel(proof, 'migration:added').status, 'holds');
  const p = validatePolicy({ schema: SCHEMA, kind: 'migration', name: '默认 expect', before: ['^a$'], after: ['^a$'] });
  assert.equal(p.expect, 'equivalent');
  const q = provePolicy(p);
  assert.equal(q.relations.filter((r) => r.id.startsWith('migration:')).length, 2);
});

test('provePolicy：migration-superset 只查 dropped；migration-subset 只查 added', () => {
  const sup = provePolicy(fixturePolicy('migration-superset.json'));
  assert.equal(sup.relations.some((r) => r.id === 'migration:added'), false);
  assert.equal(sup.relations.some((r) => r.id === 'migration:dropped'), true);
  const sub = provePolicy(fixturePolicy('migration-subset.json'));
  assert.equal(sub.relations.some((r) => r.id === 'migration:dropped'), false);
  assert.equal(sub.relations.some((r) => r.id === 'migration:added'), true);
  assert.equal(sub.status, 'holds');
});

test('provePolicy：empty-language → IP130 空语言关系 violated，witnessSpec 是 empty', () => {
  const proof = provePolicy(fixturePolicy('empty-language.json'));
  assert.equal(proof.status, 'holds');
  const r = rel(proof, 'nonempty:deny-dead');
  assert.equal(r.code, 'IP130');
  assert.equal(r.status, 'violated');
  assert.deepEqual(r.witnessSpec, { kind: 'empty', patternId: 'deny-dead' });
  assert.deepEqual(r.probeWhenViolated, { kind: 'matches', a: ['deny-dead'] });
  assert.equal(rel(proof, 'conflict:allow-api*deny-dead').status, 'holds');
});

test('provePolicy：redundant-allow → IP131 covered 关系 violated，probeWhenViolated 是 subset', () => {
  const proof = provePolicy(fixturePolicy('redundant-allow.json'));
  assert.equal(proof.status, 'holds');
  const r = rel(proof, 'redundant:allow-api-v1');
  assert.equal(r.code, 'IP131');
  assert.equal(r.status, 'violated');
  assert.deepEqual(r.witnessSpec, { kind: 'covered', patternId: 'allow-api-v1', by: ['allow-api'] });
  assert.deepEqual(r.probeWhenViolated, { kind: 'subset', a: ['allow-api-v1'], b: ['allow-api'] });
});

test('provePolicy：opaque 模式不生成关系，其参与的关系被阻断，结论 unproven', () => {
  const proof = provePolicy(fixturePolicy('opaque-backref.json'));
  assert.equal(proof.status, 'unproven');
  assert.equal(proof.opaque.length, 1);
  assert.equal(proof.opaque[0].id, 'allow-dup');
  assert.equal(proof.opaque[0].reason, 'backreference-or-octal');
  assert.deepEqual(proof.relations.map((r) => r.id), ['nonempty:allow-api']);
  assert.equal(proof.relations[0].status, 'holds');
});

test('provePolicy：allow 侧有 opaque 时 conflict / cover / redundant 全部不生成', () => {
  const p = validatePolicy({
    schema: SCHEMA, kind: 'whitelist', name: 'opaque 阻断',
    allow: ['^(a+)\\1$', '^/x/'], deny: ['^/y/'], require: ['^/z/'],
  });
  const proof = provePolicy(p);
  assert.equal(proof.status, 'unproven');
  assert.deepEqual(
    proof.relations.map((r) => r.id).sort(),
    ['conflict:allow-2*deny-1', 'nonempty:allow-2', 'nonempty:deny-1', 'nonempty:require-1'],
  );
  assert.equal(proof.relations.some((r) => r.id.includes('allow-1')), false);
  assert.equal(proof.relations.some((r) => r.id.startsWith('cover:')), false);
  assert.equal(proof.relations.some((r) => r.id.startsWith('redundant:')), false);
});

test('provePolicy：violation 优先于 opaque（有可判定违规时结论仍是 violated）', () => {
  const proof = provePolicy(fixturePolicy('violation-plus-opaque.json'));
  assert.equal(proof.status, 'violated');
  assert.equal(proof.opaque.length, 1);
  assert.equal(proof.opaque[0].id, 'deny-look');
});

test('provePolicy：budget-exceeded → 模式级预算超限登记 pattern，结论 unproven 无关系', () => {
  const proof = provePolicy(fixturePolicy('budget-exceeded.json'));
  assert.equal(proof.status, 'unproven');
  assert.equal(proof.relations.length, 0);
  assert.equal(proof.budget.length, 1);
  assert.equal(proof.budget[0].id, 'allow-huge');
  assert.equal(proof.budget[0].list, 'allow');
  assert.equal(proof.budget[0].pattern, '^((a{32}){32}){32}$');
  assert.match(proof.budget[0].reason, /NFA 状态数超过上限 4096/);
});

test('provePolicy：关系级预算超限登记 pattern=null（乘积自动机 / 单自动机 BFS）', () => {
  const p = validatePolicy({
    schema: SCHEMA, kind: 'whitelist', name: '关系级预算',
    allow: ['^[a-z]*a[a-z]{20}$'], deny: ['^[a-z]*b[a-z]{20}$'],
  });
  const proof = provePolicy(p);
  assert.equal(proof.status, 'unproven');
  assert.equal(proof.relations.length, 0);
  assert.ok(proof.budget.length >= 1);
  assert.ok(proof.budget.every((b) => b.pattern === null && b.list === null && b.flags === ''));
  assert.ok(proof.budget.some((b) => b.id === 'conflict:allow-1*deny-1' && /乘积自动机状态数超过上限 20000/.test(b.reason)));
});

test('provePolicy：全部夹具里每条 violated 关系的 witnessSpec.kind 与规则表见证形态一致', () => {
  const dir = join(ROOT, 'examples', 'fixtures');
  let checked = 0;
  for (const name of readdirSync(dir).filter((n) => n.endsWith('.json')).sort()) {
    if (name.startsWith('invalid-')) continue;
    let policy;
    try {
      policy = validatePolicy(fixtureRaw(name));
    } catch {
      continue;
    }
    const proof = provePolicy(policy);
    for (const r of proof.relations) {
      if (r.status === 'violated') {
        assert.ok(r.witnessSpec, `${name} ${r.id} violated 但缺 witnessSpec`);
        assert.equal(r.witnessSpec.kind, KIND_OF_CODE[r.code], `${name} ${r.id} 形态不匹配`);
        checked += 1;
      } else {
        assert.equal(r.witnessSpec, null, `${name} ${r.id} holds 却带 witnessSpec`);
      }
    }
  }
  assert.ok(checked >= 10);
});

test('provePolicy：审计结果里的 proof 是纯数据（可 JSON 往返）', () => {
  const r = auditPolicy(fixturePolicy('multi-bug.json'));
  assert.deepEqual(Object.keys(r.proof).sort(), ['budget', 'opaque', 'relations', 'status']);
  assert.deepEqual(JSON.parse(JSON.stringify(r.proof)), r.proof);
});
