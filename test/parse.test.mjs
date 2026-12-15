import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRegex, PolicyError, UnsupportedError, CS_DOT, CS_ALL } from '../src/index.mjs';

const opaqueReason = (src, flags = '') => {
  try {
    parseRegex(src, flags);
  } catch (e) {
    assert.ok(e instanceof UnsupportedError, `期望 UnsupportedError，实际 ${e?.name}`);
    return e.reason;
  }
  assert.fail(`期望 ${JSON.stringify(src)} 超出可证明片段`);
};

const parseError = (src, flags = '') => {
  try {
    parseRegex(src, flags);
  } catch (e) {
    assert.ok(e instanceof PolicyError, `期望 PolicyError，实际 ${e?.name}`);
    return e;
  }
  assert.fail(`期望 ${JSON.stringify(src)} 语法不合法`);
};

test('字面量序列解析成 seq/char', () => {
  const p = parseRegex('abc');
  assert.equal(p.ast.type, 'seq');
  assert.equal(p.ast.items.length, 3);
  assert.deepEqual(p.ast.items[0], { type: 'char', set: [[0x61, 0x61]] });
  assert.equal(p.anchoredStart, false);
  assert.equal(p.anchoredEnd, false);
});

test('空模式解析成 empty', () => {
  const p = parseRegex('');
  assert.deepEqual(p.ast, { type: 'empty' });
});

test('. 默认不匹配换行，s 标志下匹配全部码元', () => {
  assert.deepEqual(parseRegex('.').ast.set, CS_DOT);
  assert.deepEqual(parseRegex('.', 's').ast.set, CS_ALL);
  assert.equal(parseRegex('.', 's').dotAll, true);
});

test('字符类区间与取反', () => {
  const p = parseRegex('[a-c]');
  assert.deepEqual(p.ast.set, [[0x61, 0x63]]);
  const n = parseRegex('[^a-c]');
  assert.equal(n.ast.set.length, 2);
  assert.equal(n.ast.set[0][0], 0);
  assert.equal(n.ast.set[1][1], 0xFFFF);
});

test('字符类里 - 在首尾是字面量', () => {
  assert.deepEqual(parseRegex('[-a]').ast.set, [[0x2D, 0x2D], [0x61, 0x61]]);
  assert.deepEqual(parseRegex('[a-]').ast.set, [[0x2D, 0x2D], [0x61, 0x61]]);
});

test('Annex B：[\\d-a] 与 [a-\\d] 都解析为 数字、-、a', () => {
  const expected = [[0x2D, 0x2D], [0x30, 0x39], [0x61, 0x61]];
  assert.deepEqual(parseRegex('[\\d-a]').ast.set, expected);
  assert.deepEqual(parseRegex('[a-\\d]').ast.set, expected);
});

test('字符类转义：\\d \\D \\w \\W \\s \\S 与类内 \\b（退格）', () => {
  assert.deepEqual(parseRegex('[\\d]').ast.set, [[0x30, 0x39]]);
  assert.deepEqual(parseRegex('[\\b]').ast.set, [[0x08, 0x08]]);
  const nonWord = parseRegex('\\W').ast.set;
  assert.equal(nonWord.some(([lo, hi]) => lo <= 0x61 && 0x61 <= hi), false);
});

test('转义字符：\\n \\r \\t \\f \\v \\0 \\xHH \\uHHHH 与标点恒等转义', () => {
  assert.deepEqual(parseRegex('\\n').ast.set, [[0x0A, 0x0A]]);
  assert.deepEqual(parseRegex('\\r').ast.set, [[0x0D, 0x0D]]);
  assert.deepEqual(parseRegex('\\t').ast.set, [[0x09, 0x09]]);
  assert.deepEqual(parseRegex('\\f').ast.set, [[0x0C, 0x0C]]);
  assert.deepEqual(parseRegex('\\v').ast.set, [[0x0B, 0x0B]]);
  assert.deepEqual(parseRegex('\\0').ast.set, [[0x00, 0x00]]);
  assert.deepEqual(parseRegex('\\x41').ast.set, [[0x41, 0x41]]);
  assert.deepEqual(parseRegex('\\u0042').ast.set, [[0x42, 0x42]]);
  assert.deepEqual(parseRegex('\\-').ast.set, [[0x2D, 0x2D]]);
});

test('分组：捕获组、非捕获组、命名组都返回内层 AST', () => {
  assert.deepEqual(parseRegex('(a)').ast, { type: 'char', set: [[0x61, 0x61]] });
  assert.deepEqual(parseRegex('(?:a)').ast, { type: 'char', set: [[0x61, 0x61]] });
  assert.deepEqual(parseRegex('(?<n>a)').ast, { type: 'char', set: [[0x61, 0x61]] });
});

test('交替与空分支', () => {
  const p = parseRegex('a|');
  assert.equal(p.ast.type, 'alt');
  assert.equal(p.ast.options.length, 2);
  assert.deepEqual(p.ast.options[1], { type: 'empty' });
  const q = parseRegex('(|)');
  assert.equal(q.ast.options.length, 2);
  assert.deepEqual(q.ast.options[0], { type: 'empty' });
});

test('量词 * + ? {n} {n,} {n,m} 与惰性后缀', () => {
  assert.deepEqual(parseRegex('a*').ast, { type: 'repeat', node: { type: 'char', set: [[0x61, 0x61]] }, min: 0, max: null });
  assert.deepEqual(parseRegex('a+').ast, { type: 'repeat', node: { type: 'char', set: [[0x61, 0x61]] }, min: 1, max: null });
  assert.deepEqual(parseRegex('a?').ast, { type: 'repeat', node: { type: 'char', set: [[0x61, 0x61]] }, min: 0, max: 1 });
  assert.deepEqual(parseRegex('a{3}').ast, { type: 'repeat', node: { type: 'char', set: [[0x61, 0x61]] }, min: 3, max: 3 });
  assert.deepEqual(parseRegex('a{3,}').ast, { type: 'repeat', node: { type: 'char', set: [[0x61, 0x61]] }, min: 3, max: null });
  assert.deepEqual(parseRegex('a{2,4}').ast, { type: 'repeat', node: { type: 'char', set: [[0x61, 0x61]] }, min: 2, max: 4 });
  assert.deepEqual(parseRegex('a+?').ast, parseRegex('a+').ast);
  assert.deepEqual(parseRegex('a{1,1}').ast, { type: 'char', set: [[0x61, 0x61]] });
});

test('Annex B：不是合法量词的 { 是字面量', () => {
  const p = parseRegex('a{');
  assert.equal(p.ast.type, 'seq');
  assert.deepEqual(p.ast.items[1], { type: 'char', set: [[0x7B, 0x7B]] });
  const q = parseRegex('a{x}');
  assert.equal(q.ast.items.length, 4);
  const r = parseRegex('a{1,2');
  assert.equal(r.ast.type, 'seq');
});

test('i 标志折叠字面量与字符类', () => {
  assert.deepEqual(parseRegex('k', 'i').ast.set, [[0x4B, 0x4B], [0x6B, 0x6B]]);
  assert.deepEqual(parseRegex('[a-z]', 'i').ast.set, [[0x41, 0x5A], [0x61, 0x7A]]);
  assert.deepEqual(parseRegex('k').ast.set, [[0x6B, 0x6B]]);
});

test('锚点只在首尾被剥掉：^a$', () => {
  const p = parseRegex('^a$');
  assert.equal(p.anchoredStart, true);
  assert.equal(p.anchoredEnd, true);
  assert.deepEqual(p.ast, { type: 'char', set: [[0x61, 0x61]] });
});

test('只有 ^ 或只有 $ 时另一个方向不加锚', () => {
  assert.equal(parseRegex('^a').anchoredStart, true);
  assert.equal(parseRegex('^a').anchoredEnd, false);
  assert.equal(parseRegex('a$').anchoredStart, false);
  assert.equal(parseRegex('a$').anchoredEnd, true);
});

test('单独 ^ / $ 剥掉后是 empty（语言为 Σ*）', () => {
  const p = parseRegex('^');
  assert.equal(p.anchoredStart, true);
  assert.deepEqual(p.ast, { type: 'empty' });
  const q = parseRegex('$');
  assert.equal(q.anchoredEnd, true);
  assert.deepEqual(q.ast, { type: 'empty' });
});

test('转义的 \\$ 结尾不算锚点', () => {
  const p = parseRegex('a\\$');
  assert.equal(p.anchoredEnd, false);
  assert.equal(p.ast.type, 'seq');
  assert.deepEqual(p.ast.items[1].set, [[0x24, 0x24]]);
});

test('双反斜杠后的 $ 仍是锚点', () => {
  const p = parseRegex('a\\\\$');
  assert.equal(p.anchoredEnd, true);
  assert.equal(p.ast.type, 'seq');
});

test('分组内的交替带首尾锚点仍然支持（^(?:cat|dog)$）', () => {
  const p = parseRegex('^(?:cat|dog)$');
  assert.equal(p.anchoredStart, true);
  assert.equal(p.anchoredEnd, true);
  assert.equal(p.ast.type, 'alt');
});

test('顶层交替带锚点 → opaque：anchors-with-alternation', () => {
  assert.equal(opaqueReason('^a|b$'), 'anchors-with-alternation');
  assert.equal(opaqueReason('^a|b'), 'anchors-with-alternation');
});

test('中间锚点 → opaque：anchor-in-middle', () => {
  assert.equal(opaqueReason('a^b'), 'anchor-in-middle');
  assert.equal(opaqueReason('a$b'), 'anchor-in-middle');
  assert.equal(opaqueReason('(^a)'), 'anchor-in-middle');
});

test('反向引用 → opaque：backreference-or-octal', () => {
  assert.equal(opaqueReason('(a)\\1'), 'backreference-or-octal');
  assert.equal(opaqueReason('[\\1]'), 'backreference-or-octal');
});

test('命名反向引用 → opaque：named-backreference', () => {
  assert.equal(opaqueReason('(?<n>a)\\k<n>'), 'named-backreference');
});

test('前后瞻与内联修饰 → opaque：lookaround-or-modifier', () => {
  for (const src of ['(?=a)b', '(?!a)b', '(?<=a)b', '(?<!a)b']) assert.equal(opaqueReason(src), 'lookaround-or-modifier');
});

test('词边界 → opaque：word-boundary', () => {
  assert.equal(opaqueReason('\\bfoo'), 'word-boundary');
  assert.equal(opaqueReason('foo\\B'), 'word-boundary');
});

test('控制转义 / Unicode 属性 / \\u{...} / 旧式八进制 → opaque', () => {
  assert.equal(opaqueReason('\\cA'), 'control-escape');
  assert.equal(opaqueReason('\\p{L}'), 'unicode-property');
  assert.equal(opaqueReason('\\P{L}'), 'unicode-property');
  assert.equal(opaqueReason('\\u{41}'), 'unicode-code-point-escape');
  assert.equal(opaqueReason('\\01'), 'legacy-octal');
});

test('未知字母恒等转义 → opaque：identity-escape', () => {
  assert.equal(opaqueReason('\\a'), 'identity-escape:\\a');
  assert.equal(opaqueReason('\\q'), 'identity-escape:\\q');
});

test('不合法的 \\x / \\u 转义 → opaque（合法但非本义）', () => {
  assert.equal(opaqueReason('\\x4'), 'bad-hex-escape');
  assert.equal(opaqueReason('\\u12'), 'bad-unicode-escape');
});

test('量词上界 > 32 → opaque：repeat-bound', () => {
  assert.equal(opaqueReason('a{33}'), 'repeat-bound');
  assert.equal(opaqueReason('a{1,33}'), 'repeat-bound');
  assert.equal(parseRegex('a{32}').ast.max, 32);
});

test('不支持的标志 → opaque：flag:<f>', () => {
  for (const f of ['m', 'u', 'y', 'g', 'd', 'v']) assert.equal(opaqueReason('a', f), `flag:${f}`);
  assert.equal(opaqueReason('a', 'im'), 'flag:m');
});

test('语法不合法的正则是 PolicyError 而不是 opaque', () => {
  for (const src of ['[z-a]', 'a{2,1}', '(', 'a**', 'a\\', '[a', '\\']) parseError(src);
  parseError('a', 'zz');
});

test('非字符串输入是 PolicyError', () => {
  assert.throws(() => parseRegex(123), PolicyError);
  assert.throws(() => parseRegex('a', 5), PolicyError);
});
