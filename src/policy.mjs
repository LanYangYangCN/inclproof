// L2：策略校验与归一 —— 把 JSON 变成审计对象；不合法一律 PolicyError（退出码 2），不静默回落。
//
// 三种策略（kind）：
//   whitelist  allow / deny / require —— 白名单：允许集与拒绝集不得重叠；require 必须被 allow 覆盖
//   routes     首匹配路由表 —— 后面的路由不得被更早路由遮蔽；可声明 expectComplete 要求覆盖 Σ*
//   migration  迁移前后对照 —— before / after 两个并集按 expect 比较（equivalent / superset / subset）
//
// 每个模式条目可以是字符串（简写）或 { id?, pattern, flags? }。
// 模式分三类：
//   · 语法合法且在可证明片段内 → parsed 非空
//   · 语法合法但超出片段     → opaque = { reason }（结论至少 unproven，IP150）
//   · 语法本身不合法         → PolicyError（退出码 2）
// 第三种和前两种是两件事，不能折叠（铁律 141）。

import { PolicyError, UnsupportedError } from './errors.mjs';
import { parseRegex } from './parse.mjs';

export const SCHEMA = 'inclproof.policy.v1';
export const KINDS = ['whitelist', 'routes', 'migration'];
export const EXPECTS = ['equivalent', 'superset', 'subset'];
export const LISTS = {
  whitelist: ['allow', 'deny', 'require'],
  routes: ['routes'],
  migration: ['before', 'after'],
};
const REQUIRED_LISTS = { whitelist: ['allow'], routes: ['routes'], migration: ['before', 'after'] };
const KIND_KEYS = {
  whitelist: ['allow', 'deny', 'require'],
  routes: ['routes', 'expectComplete'],
  migration: ['before', 'after', 'expect'],
};
const ENTRY_KEYS = ['id', 'pattern', 'flags'];

function isPlainObject(x) {
  return x !== null && typeof x === 'object' && !Array.isArray(x);
}

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是一个 JSON 对象');
  if (raw.schema !== SCHEMA) throw new PolicyError(`schema 必须是 ${JSON.stringify(SCHEMA)}，实际是 ${JSON.stringify(raw.schema)}`);
  if (!KINDS.includes(raw.kind)) throw new PolicyError(`kind 必须是 ${KINDS.join(' / ')} 之一，实际是 ${JSON.stringify(raw.kind)}`);
  if (typeof raw.name !== 'string' || raw.name.trim() === '') throw new PolicyError('name 必须是非空字符串');
  const kind = raw.kind;
  const allowedKeys = ['schema', 'kind', 'name', ...KIND_KEYS[kind]];
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.includes(key)) throw new PolicyError(`未知字段 ${JSON.stringify(key)}（${kind} 允许的字段：${allowedKeys.join('、')}）`);
  }
  const ids = new Set();
  const lists = {};
  for (const listName of LISTS[kind]) {
    const isRequired = REQUIRED_LISTS[kind].includes(listName);
    if (!(listName in raw) || raw[listName] === undefined) {
      if (isRequired) throw new PolicyError(`缺少必填字段 ${listName}（${kind} 需要非空的 ${listName} 数组）`);
      lists[listName] = [];
      continue;
    }
    lists[listName] = normalizeList(raw[listName], listName, ids);
  }

  if (kind === 'whitelist') {
    return { schema: SCHEMA, kind, name: raw.name, allow: lists.allow, deny: lists.deny, require: lists.require };
  }
  if (kind === 'routes') {
    let expectComplete = false;
    if ('expectComplete' in raw) {
      if (typeof raw.expectComplete !== 'boolean') throw new PolicyError('expectComplete 必须是布尔值');
      expectComplete = raw.expectComplete;
    }
    return { schema: SCHEMA, kind, name: raw.name, routes: lists.routes, expectComplete };
  }
  let expect = 'equivalent';
  if ('expect' in raw) {
    if (!EXPECTS.includes(raw.expect)) throw new PolicyError(`expect 必须是 ${EXPECTS.join(' / ')} 之一，实际是 ${JSON.stringify(raw.expect)}`);
    expect = raw.expect;
  }
  return { schema: SCHEMA, kind, name: raw.name, before: lists.before, after: lists.after, expect };
}

function normalizeList(rawList, listName, ids) {
  if (!Array.isArray(rawList)) throw new PolicyError(`${listName} 必须是数组`);
  if (rawList.length === 0) throw new PolicyError(`${listName} 不能为空数组（空输入 = 真空通过，拒绝判定）`);
  const out = [];
  for (let i = 0; i < rawList.length; i += 1) {
    const entry = rawList[i];
    let id;
    let pattern;
    let flags = '';
    if (typeof entry === 'string') {
      pattern = entry;
      id = `${listName}-${i + 1}`;
    } else if (isPlainObject(entry)) {
      for (const key of Object.keys(entry)) {
        if (!ENTRY_KEYS.includes(key)) throw new PolicyError(`${listName}[${i}] 含未知字段 ${JSON.stringify(key)}（允许：id、pattern、flags）`);
      }
      if (typeof entry.pattern !== 'string') throw new PolicyError(`${listName}[${i}].pattern 必须是字符串`);
      pattern = entry.pattern;
      if ('id' in entry) {
        if (typeof entry.id !== 'string' || entry.id.trim() === '') throw new PolicyError(`${listName}[${i}].id 必须是非空字符串`);
        id = entry.id;
      } else {
        id = `${listName}-${i + 1}`;
      }
      if ('flags' in entry) {
        if (typeof entry.flags !== 'string') throw new PolicyError(`${listName}[${i}].flags 必须是字符串`);
        flags = entry.flags;
      }
    } else {
      throw new PolicyError(`${listName}[${i}] 必须是字符串或 { id?, pattern, flags? } 对象`);
    }
    if (ids.has(id)) throw new PolicyError(`规则 id 重复：${JSON.stringify(id)}（id 必须在整份策略内唯一）`);
    ids.add(id);
    out.push(compileEntry({ id, list: listName, pattern, flags }));
  }
  return out;
}

function compileEntry({ id, list, pattern, flags }) {
  try {
    const parsed = parseRegex(pattern, flags);
    return { id, list, pattern, flags, opaque: null, parsed };
  } catch (e) {
    if (e instanceof UnsupportedError) return { id, list, pattern, flags, opaque: { reason: e.reason }, parsed: null };
    throw e;
  }
}

// 规范顺序：whitelist: allow → deny → require；routes: routes；migration: before → after。
export function patternsOf(policy) {
  if (policy.kind === 'whitelist') return [...policy.allow, ...policy.deny, ...policy.require];
  if (policy.kind === 'routes') return [...policy.routes];
  return [...policy.before, ...policy.after];
}

export function opaquePatterns(policy) {
  return patternsOf(policy)
    .filter((p) => p.opaque)
    .map((p) => ({ id: p.id, list: p.list, pattern: p.pattern, flags: p.flags, reason: p.opaque.reason }));
}
