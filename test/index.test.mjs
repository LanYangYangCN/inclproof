import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as api from '../src/index.mjs';
import { ROOT } from './helpers.mjs';

const EXPECTED = [
  'VERSION',
  'UsageError', 'PolicyError', 'UnsupportedError', 'BudgetExceeded',
  'VERDICTS', 'EXIT_CODES', 'VERDICT_LABELS', 'effectOfSeverity', 'verdictFromFindings', 'exitCodeForVerdict', 'combineProofStatuses',
  'RULES', 'RULES_BY_CODE', 'RULE_ORDER', 'BREACH_CODES', 'WITNESS_KINDS', 'LAYERS', 'LAYER_LABELS', 'SEVERITIES', 'DECIDING_SEVERITIES', 'finding',
  'MAX_CODE', 'csNormalize', 'csEmpty', 'csSingleton', 'csRange', 'csUnion', 'csIntersect', 'csComplement', 'csContains', 'csIsEmpty',
  'csSize', 'csEquals', 'csFold', 'canonicalCode', 'canonTable', 'representative', 'displayChar', 'displayString', 'csToString',
  'CS_ALL', 'CS_DIGIT', 'CS_WORD', 'CS_SPACE', 'CS_DOT',
  'parseRegex', 'MAX_REPEAT', 'SUPPORTED_FLAGS',
  'validatePolicy', 'patternsOf', 'opaquePatterns', 'SCHEMA', 'KINDS', 'EXPECTS', 'LISTS',
  'MAX_NFA_STATES', 'MAX_PRODUCT_STATES', 'fullAst', 'buildAlphabet', 'compilePattern', 'emptyNfa', 'unionNfas', 'makeDfa',
  'searchProduct', 'shortestAccepted', 'shortestUncovered', 'sampleAccepted', 'singleDfa',
  'provePolicy',
  'collectWitnesses', 'probeAlphabet', 'enumerateStrings', 'KIND_OF_CODE',
  'auditPolicy', 'crossCheck',
  'render', 'renderText', 'renderJson', 'renderMarkdown', 'VERDICT_MARK', 'severityTag',
  'run', 'parseArgs', 'loadPolicy', 'renderRules', 'renderExplain', 'USAGE',
];

test('index：公开导出恰好是预期清单（不多不少）', () => {
  const actual = Object.keys(api).sort();
  assert.deepEqual(actual, [...EXPECTED].sort());
  assert.equal(actual.length, 88);
  assert.equal(new Set(EXPECTED).size, EXPECTED.length);
});

test('index：所有导出均已定义，函数导出可调用且带名字', () => {
  for (const name of EXPECTED) {
    const v = api[name];
    assert.notEqual(v, undefined, `${name} 是 undefined`);
    if (typeof v === 'function') {
      assert.ok(v.name.length > 0 || name === 'default', `${name} 是匿名函数`);
    }
  }
});

test('index：没有默认导出', () => {
  assert.equal('default' in api, false);
});

test('index：VERSION 与 package.json 一致', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(api.VERSION, pkg.version);
  assert.equal(pkg.name, 'inclproof');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.type, 'module');
});

test('index：子路径模块（policy / audit / rules）与入口是同一引用', async () => {
  const policy = await import('../src/policy.mjs');
  const audit = await import('../src/audit.mjs');
  const rules = await import('../src/rules.mjs');
  assert.equal(policy.validatePolicy, api.validatePolicy);
  assert.equal(policy.SCHEMA, api.SCHEMA);
  assert.equal(audit.auditPolicy, api.auditPolicy);
  assert.equal(audit.crossCheck, api.crossCheck);
  assert.equal(rules.RULES, api.RULES);
  assert.equal(rules.finding, api.finding);
  assert.equal(rules.BREACH_CODES, api.BREACH_CODES);
});

test('index：错误类型保留机器码与 reason 字段', () => {
  const u = new api.UsageError('x');
  assert.equal(u.code, 'ERR_USAGE');
  assert.equal(u.name, 'UsageError');
  const p = new api.PolicyError('y');
  assert.equal(p.code, 'ERR_POLICY');
  const s = new api.UnsupportedError('flag:m');
  assert.equal(s.code, 'ERR_UNSUPPORTED');
  assert.equal(s.reason, 'flag:m');
  assert.equal(s.message, '超出可证明片段：flag:m');
  const b = new api.BudgetExceeded('满了');
  assert.equal(b.code, 'ERR_BUDGET');
  assert.equal(b.message, '满了');
});

test('index：常量表冻结或只读语义（规则表条目字段齐全）', () => {
  assert.equal(api.RULES.length, 12);
  for (const r of api.RULES) {
    assert.deepEqual(Object.keys(r).sort(), ['breach', 'code', 'layer', 'severity', 'summary', 'title', 'witness', 'witnessKind']);
    assert.ok(api.LAYERS.includes(r.layer));
    assert.ok(api.SEVERITIES.includes(r.severity));
  }
  assert.equal(api.WITNESS_KINDS.length, 9);
  assert.equal(api.MAX_REPEAT, 32);
  assert.equal(api.MAX_CODE, 0xFFFF);
  assert.equal(api.MAX_NFA_STATES, 4096);
  assert.equal(api.MAX_PRODUCT_STATES, 20000);
});
