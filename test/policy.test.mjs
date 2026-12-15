import test from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, patternsOf, opaquePatterns, PolicyError, SCHEMA, KINDS, EXPECTS, LISTS } from '../src/index.mjs';

const base = (over = {}) => ({ schema: SCHEMA, kind: 'whitelist', name: '测试', allow: ['^/api/'], ...over });

test('合法 whitelist：字符串简写获得默认 id，可选列表补空数组', () => {
  const p = validatePolicy(base());
  assert.equal(p.kind, 'whitelist');
  assert.equal(p.allow[0].id, 'allow-1');
  assert.equal(p.allow[0].list, 'allow');
  assert.equal(p.allow[0].flags, '');
  assert.equal(p.allow[0].opaque, null);
  assert.ok(p.allow[0].parsed);
  assert.deepEqual(p.deny, []);
  assert.deepEqual(p.require, []);
});

test('合法 whitelist：对象条目保留 id 与 flags', () => {
  const p = validatePolicy(base({ allow: [{ id: 'a', pattern: '^a$', flags: 'i' }] }));
  assert.equal(p.allow[0].id, 'a');
  assert.equal(p.allow[0].flags, 'i');
  assert.equal(p.allow[0].parsed.ignoreCase, true);
});

test('对象条目缺省 id 按列表位置命名', () => {
  const p = validatePolicy(base({ deny: [{ pattern: 'x' }, { pattern: 'y' }] }));
  assert.equal(p.deny[0].id, 'deny-1');
  assert.equal(p.deny[1].id, 'deny-2');
});

test('合法 routes：expectComplete 默认 false', () => {
  const p = validatePolicy({ schema: SCHEMA, kind: 'routes', name: '路由', routes: ['^/a'] });
  assert.equal(p.expectComplete, false);
  assert.equal(p.routes[0].id, 'routes-1');
});

test('合法 migration：expect 默认 equivalent', () => {
  const p = validatePolicy({ schema: SCHEMA, kind: 'migration', name: '迁移', before: ['a'], after: ['b'] });
  assert.equal(p.expect, 'equivalent');
});

test('schema / kind / name 不合法都是 PolicyError', () => {
  assert.throws(() => validatePolicy(null), PolicyError);
  assert.throws(() => validatePolicy([]), PolicyError);
  assert.throws(() => validatePolicy(base({ schema: 'x' })), PolicyError);
  assert.throws(() => validatePolicy(base({ kind: 'x' })), PolicyError);
  assert.throws(() => validatePolicy(base({ name: '' })), PolicyError);
  assert.throws(() => validatePolicy(base({ name: '   ' })), PolicyError);
  assert.throws(() => validatePolicy(base({ name: 5 })), PolicyError);
});

test('未知字段是 PolicyError（按 kind 区分允许字段）', () => {
  assert.throws(() => validatePolicy(base({ extra: 1 })), /未知字段/);
  assert.throws(() => validatePolicy(base({ routes: ['a'] })), /未知字段/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, kind: 'routes', name: 'x', routes: ['a'], allow: ['b'] }), /未知字段/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, kind: 'migration', name: 'x', before: ['a'], after: ['b'], expectComplete: true }), /未知字段/);
});

test('必填列表缺失 / 非数组 / 空数组都是 PolicyError', () => {
  assert.throws(() => validatePolicy({ schema: SCHEMA, kind: 'whitelist', name: 'x' }), /缺少必填字段 allow/);
  assert.throws(() => validatePolicy(base({ allow: '^/api/' })), /必须是数组/);
  assert.throws(() => validatePolicy(base({ allow: [] })), /不能为空数组/);
  assert.throws(() => validatePolicy(base({ deny: [] })), /不能为空数组/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, kind: 'routes', name: 'x', routes: [] }), /不能为空数组/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, kind: 'migration', name: 'x', before: ['a'] }), /缺少必填字段 after/);
});

test('条目不是字符串或对象 → PolicyError', () => {
  assert.throws(() => validatePolicy(base({ allow: [123] })), PolicyError);
  assert.throws(() => validatePolicy(base({ allow: [null] })), PolicyError);
  assert.throws(() => validatePolicy(base({ allow: [['a']] })), PolicyError);
});

test('条目对象：未知字段 / 缺 pattern / 非字符串 flags / 空 id → PolicyError', () => {
  assert.throws(() => validatePolicy(base({ allow: [{ pattern: 'a', extra: 1 }] })), /未知字段/);
  assert.throws(() => validatePolicy(base({ allow: [{ id: 'a' }] })), /pattern 必须是字符串/);
  assert.throws(() => validatePolicy(base({ allow: [{ pattern: 'a', flags: 1 }] })), /flags 必须是字符串/);
  assert.throws(() => validatePolicy(base({ allow: [{ id: '', pattern: 'a' }] })), /id 必须是非空字符串/);
});

test('id 在整份策略内唯一（跨列表也算）', () => {
  assert.throws(() => validatePolicy(base({ allow: [{ id: 'x', pattern: 'a' }, { id: 'x', pattern: 'b' }] })), /规则 id 重复/);
  assert.throws(() => validatePolicy(base({ allow: [{ id: 'x', pattern: 'a' }], deny: [{ id: 'x', pattern: 'b' }] })), /规则 id 重复/);
});

test('正则语法不合法 → PolicyError（不是 opaque）', () => {
  assert.throws(() => validatePolicy(base({ allow: ['[z-a]'] })), /正则语法不合法/);
  assert.throws(() => validatePolicy(base({ allow: ['a{2,1}'] })), /正则语法不合法/);
  assert.throws(() => validatePolicy(base({ allow: [{ pattern: 'a', flags: 'zz' }] })), /正则语法不合法/);
});

test('超出可证明片段 → 条目记为 opaque（带 reason），不抛错', () => {
  const p = validatePolicy(base({ allow: ['^/api/', '^(a+)\\1$'] }));
  assert.equal(p.allow[0].opaque, null);
  assert.equal(p.allow[1].opaque.reason, 'backreference-or-octal');
  assert.equal(p.allow[1].parsed, null);
  assert.deepEqual(opaquePatterns(p).map((o) => o.id), ['allow-2']);
});

test('opaque 条目的 flags 仍保留', () => {
  const p = validatePolicy(base({ allow: [{ id: 'm', pattern: '^/api/$', flags: 'm' }] }));
  assert.equal(p.allow[0].opaque.reason, 'flag:m');
  assert.equal(opaquePatterns(p)[0].flags, 'm');
  assert.equal(opaquePatterns(p)[0].pattern, '^/api/$');
});

test('expect 非法值 / expectComplete 非布尔 → PolicyError', () => {
  assert.throws(() => validatePolicy({ schema: SCHEMA, kind: 'migration', name: 'x', before: ['a'], after: ['b'], expect: 'equal' }), /expect 必须是/);
  assert.throws(() => validatePolicy({ schema: SCHEMA, kind: 'routes', name: 'x', routes: ['a'], expectComplete: 'yes' }), /expectComplete 必须是布尔值/);
});

test('patternsOf 的规范顺序：allow → deny → require / before → after', () => {
  const w = validatePolicy(base({ deny: ['^/d'], require: ['^/r'] }));
  assert.deepEqual(patternsOf(w).map((p) => p.id), ['allow-1', 'deny-1', 'require-1']);
  const m = validatePolicy({ schema: SCHEMA, kind: 'migration', name: 'x', before: ['a'], after: ['b'] });
  assert.deepEqual(patternsOf(m).map((p) => p.id), ['before-1', 'after-1']);
  const r = validatePolicy({ schema: SCHEMA, kind: 'routes', name: 'x', routes: ['a', 'b'] });
  assert.deepEqual(patternsOf(r).map((p) => p.id), ['routes-1', 'routes-2']);
});

test('常量表：KINDS / EXPECTS / LISTS 与校验逻辑一致', () => {
  assert.deepEqual(KINDS, ['whitelist', 'routes', 'migration']);
  assert.deepEqual(EXPECTS, ['equivalent', 'superset', 'subset']);
  assert.deepEqual(LISTS.whitelist, ['allow', 'deny', 'require']);
  assert.deepEqual(LISTS.routes, ['routes']);
  assert.deepEqual(LISTS.migration, ['before', 'after']);
});
