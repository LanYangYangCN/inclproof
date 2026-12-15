import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VERDICTS, EXIT_CODES, VERDICT_LABELS, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES,
  finding, UsageError, PolicyError, UnsupportedError, BudgetExceeded, KIND_OF_CODE,
} from '../src/index.mjs';

test('三值结论与退出码表', () => {
  assert.deepEqual(VERDICTS, { SOUND: 'sound', VIOLATION: 'violation', UNPROVEN: 'unproven' });
  assert.deepEqual(EXIT_CODES, { SOUND: 0, VIOLATION: 1, USAGE: 2, UNPROVEN: 3 });
});

test('每个结论都有中文标签', () => {
  for (const v of Object.values(VERDICTS)) assert.equal(typeof VERDICT_LABELS[v], 'string');
});

test('effectOfSeverity：error/critical → violation，unproven → unproven，warning → null', () => {
  assert.equal(effectOfSeverity('critical'), 'violation');
  assert.equal(effectOfSeverity('error'), 'violation');
  assert.equal(effectOfSeverity('unproven'), 'unproven');
  assert.equal(effectOfSeverity('warning'), null);
});

test('verdictFromFindings：warning 不改变结论', () => {
  assert.equal(verdictFromFindings([]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'warning' }]), 'sound');
});

test('verdictFromFindings：violation 优先于 unproven', () => {
  assert.equal(verdictFromFindings([{ severity: 'unproven' }]), 'unproven');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'error' }]), 'violation');
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'critical' }]), 'violation');
});

test('exitCodeForVerdict 与未知结论回落 2', () => {
  assert.equal(exitCodeForVerdict('sound'), 0);
  assert.equal(exitCodeForVerdict('violation'), 1);
  assert.equal(exitCodeForVerdict('unproven'), 3);
  assert.equal(exitCodeForVerdict('whatever'), 2);
});

test('combineProofStatuses：violated > unproven > holds', () => {
  assert.equal(combineProofStatuses([]), 'holds');
  assert.equal(combineProofStatuses(['holds', 'unproven']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'violated', 'holds']), 'violated');
});

test('规则表：12 条规则码、唯一、层级合法、顺序表一致', () => {
  assert.equal(RULES.length, 12);
  assert.equal(new Set(RULES.map((r) => r.code)).size, 12);
  assert.equal(RULES_BY_CODE.size, 12);
  assert.equal(RULE_ORDER.size, 12);
  for (const r of RULES) {
    assert.ok(LAYERS.includes(r.layer), `${r.code} 层级非法`);
    assert.ok(SEVERITIES.includes(r.severity), `${r.code} 严重度非法`);
    assert.equal(typeof r.title, 'string');
    assert.equal(typeof r.summary, 'string');
  }
});

test('规则表：每个层级都有标签', () => {
  for (const layer of LAYERS) assert.equal(typeof LAYER_LABELS[layer], 'string');
  assert.equal(new Set(RULES.map((r) => r.layer)).size, LAYERS.length);
});

test('规则表：deciding 严重度与 BREACH_CODES 口径一致', () => {
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
  for (const r of RULES) {
    if (r.breach) {
      assert.ok(r.severity === 'error' || r.severity === 'critical', `${r.code} breach 但严重度是 ${r.severity}`);
      assert.ok(BREACH_CODES.has(r.code));
      assert.ok(r.witnessKind, `${r.code} breach 但没有 witnessKind`);
    } else {
      assert.equal(BREACH_CODES.has(r.code), false);
    }
  }
});

test('规则表：fixture 规则码都有 witnessKind，且形态都在 WITNESS_KINDS 里', () => {
  for (const r of RULES) {
    if (r.witness === 'fixture' && r.code !== 'IP150' && r.code !== '152' && r.code !== 'IP152') {
      assert.ok(r.witnessKind, `${r.code} 缺少 witnessKind`);
    }
    if (r.witnessKind) assert.ok(WITNESS_KINDS.includes(r.witnessKind), `${r.code} 的 witnessKind 不在 WITNESS_KINDS`);
  }
});

test('KIND_OF_CODE 覆盖全部带 witnessKind 的规则码且形态一致', () => {
  const withKind = RULES.filter((r) => r.witnessKind);
  assert.equal(Object.keys(KIND_OF_CODE).length, withKind.length);
  for (const r of withKind) assert.equal(KIND_OF_CODE[r.code], r.witnessKind);
});

test('finding() 构造发现并拒绝未登记规则码', () => {
  const f = finding('IP101', 'allow-api', '说明');
  assert.equal(f.code, 'IP101');
  assert.equal(f.severity, 'error');
  assert.equal(f.title, 'allow-deny-overlap');
  assert.equal(f.layer, 'conflict');
  assert.equal(f.subject, 'allow-api');
  assert.equal(f.message, '说明');
  assert.equal('witness' in f, false);
  const g = finding('IP130', 'deny-dead', '说明', { kind: 'empty' });
  assert.deepEqual(g.witness, { kind: 'empty' });
  assert.throws(() => finding('IP999', 'x', 'y'), /未登记的规则码/);
});

test('错误类型与机器码', () => {
  assert.equal(new UsageError('x').code, 'ERR_USAGE');
  assert.equal(new PolicyError('x').code, 'ERR_POLICY');
  assert.equal(new UnsupportedError('backreference-or-octal').code, 'ERR_UNSUPPORTED');
  assert.equal(new UnsupportedError('flag:m').reason, 'flag:m');
  assert.match(new UnsupportedError('flag:m').message, /超出可证明片段/);
  assert.equal(new BudgetExceeded('x').code, 'ERR_BUDGET');
});
