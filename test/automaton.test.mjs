import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseRegex, buildAlphabet, compilePattern, unionNfas, emptyNfa, makeDfa, fullAst, searchProduct, shortestAccepted,
  shortestUncovered, sampleAccepted, singleDfa, BudgetExceeded, MAX_NFA_STATES,
} from '../src/index.mjs';

// 单模式语言关系工具：A、B 为 parseRegex 结果
function pair(a, b) {
  const alphabet = buildAlphabet([fullAst(a), fullAst(b)]);
  const dfaA = makeDfa(compilePattern(a, alphabet), alphabet);
  const dfaB = makeDfa(compilePattern(b, alphabet), alphabet);
  return { alphabet, dfaA, dfaB };
}
function diffWord(a, b) {
  const { alphabet, dfaA, dfaB } = pair(a, b);
  return searchProduct(dfaA, dfaB, 'diff', alphabet);
}
function interWord(a, b) {
  const { alphabet, dfaA, dfaB } = pair(a, b);
  return searchProduct(dfaA, dfaB, 'inter', alphabet);
}
const P = (src, flags = '') => parseRegex(src, flags);

test('buildAlphabet：字符类覆盖 [0, 0xFFFF] 且互不相交', () => {
  const alphabet = buildAlphabet([fullAst(P('^[a-c]+\\d?x$'))]);
  assert.ok(alphabet.count > 0);
  assert.equal(alphabet.classes[0].lo, 0);
  assert.equal(alphabet.classes[alphabet.classes.length - 1].hi, 0xFFFF);
  for (let k = 1; k < alphabet.count; k += 1) assert.equal(alphabet.classes[k].lo, alphabet.classes[k - 1].hi + 1);
});

test('buildAlphabet：每个类的代表字符落在类内', () => {
  const alphabet = buildAlphabet([fullAst(P('^[0-9a-f]$'))]);
  for (const c of alphabet.classes) {
    assert.ok(c.rep >= c.lo && c.rep <= c.hi);
  }
});

test('语言语义：无锚点模式是 Σ*·L·Σ*', () => {
  const r = diffWord(P('a'), P('^a'));
  assert.equal(r.found, true);
  assert.equal(r.length, 2);
  assert.equal(r.word[1], 'a');
  assert.notEqual(r.word[0], 'a');
});

test('语言语义：^a 被 a 包含（diff 为空）', () => {
  assert.equal(diffWord(P('^a'), P('a')).found, false);
});

test('语言语义：单独 ^ 表示 Σ*（零宽锚点），空串属于 ^ 而不属于 a', () => {
  assert.equal(diffWord(P('^'), P('[\\s\\S]*')).found, false);
  // 反方向也必须成立：Σ* ⊆ L(^)。少了这条，把 ^ 当成 {ε} 的实现也能通过上面那条（M031 曾指错）。
  assert.equal(diffWord(P('[\\s\\S]*'), P('^')).found, false);
  const r = diffWord(P('^'), P('a'));
  assert.equal(r.found, true);
  assert.equal(r.word, '');
  assert.equal(r.length, 0);
});

test('语言语义：^$ 只含空串', () => {
  assert.equal(diffWord(P('^$'), P('a*')).found, false);
  const r = diffWord(P('a*'), P('^$'));
  assert.equal(r.found, true);
  assert.equal(r.length, 1);
  assert.notEqual(r.word, '');
});

test('searchProduct inter：相同语言最短公共串为空串', () => {
  const r = interWord(P('a*'), P('a?'));
  assert.equal(r.found, true);
  assert.equal(r.word, '');
  assert.equal(r.length, 0);
});

test('searchProduct inter：^abc$ 与 ^a.c$ 的交集最短是 abc', () => {
  const r = interWord(P('^abc$'), P('^a.c$'));
  assert.equal(r.found, true);
  assert.equal(r.word, 'abc');
});

test('searchProduct diff：^abc$ \\ ^a.c$ 为空；反向差集最短是「任一非 b 字符」', () => {
  assert.equal(diffWord(P('^abc$'), P('^a.c$')).found, false);
  const r = diffWord(P('^a.c$'), P('^abc$'));
  assert.equal(r.found, true);
  assert.equal(r.length, 3);
  assert.notEqual(r.word, 'abc');
  assert.equal(r.word[0], 'a');
  assert.equal(r.word[2], 'c');
});

test('dot 不含换行：^a.b$ \\ ^a[\\s\\S]b$ 为空；反向差集最短是 a\\nb', () => {
  assert.equal(diffWord(P('^a.b$'), P('^a[\\s\\S]b$')).found, false);
  const r = diffWord(P('^a[\\s\\S]b$'), P('^a.b$'));
  assert.equal(r.found, true);
  assert.equal(r.word, 'a\nb');
});

test('s 标志下 . 匹配换行：两方向差集都为空', () => {
  assert.equal(diffWord(P('^a.b$', 's'), P('^a[\\s\\S]b$')).found, false);
  assert.equal(diffWord(P('^a[\\s\\S]b$'), P('^a.b$', 's')).found, false);
});

test('i 标志折叠：^k$ 与 ^[K]$ 等价（都带 i），但不含 Kelvin', () => {
  assert.equal(diffWord(P('^k$', 'i'), P('^[K]$', 'i')).found, false);
  const r = diffWord(P('^\\u212A$'), P('^k$', 'i'));
  assert.equal(r.found, true);
  assert.equal(r.word, '\u212A');
});

test('BFS 给出最短反例：^[a-z]+$ \\ ^[a-z]{2,}$ 的最短串长度 1', () => {
  const r = diffWord(P('^[a-z]+$'), P('^[a-z]{2,}$'));
  assert.equal(r.found, true);
  assert.equal(r.length, 1);
});

test('BFS 最短优先于字典序：^[a-z]{3}$ \\ ^abc$ 的长度是 3 且非 abc', () => {
  const r = diffWord(P('^[a-z]{3}$'), P('^abc$'));
  assert.equal(r.length, 3);
  assert.notEqual(r.word, 'abc');
});

test('量词 {0} 的语言是空串，与 a* 的差集为空', () => {
  assert.equal(diffWord(P('^a{0}$'), P('^$')).found, false);
});

test('空语言：[] 的最短接受串不存在', () => {
  const p = P('[]');
  const alphabet = buildAlphabet([fullAst(p)]);
  const dfa = makeDfa(compilePattern(p, alphabet), alphabet);
  const r = shortestAccepted(dfa, alphabet);
  assert.equal(r.nonempty, false);
  assert.ok(r.states >= 1);
});

test('空语言：a{2} 与 a{3} 交集为空，但各自非空', () => {
  assert.equal(interWord(P('^a{2}$'), P('^a{3}$')).found, false);
  assert.equal(diffWord(P('^a{2}$'), P('^a{3}$')).found, true);
});

test('shortestAccepted：^ab$ 的最短接受串是 ab', () => {
  const p = P('^ab$');
  const alphabet = buildAlphabet([fullAst(p)]);
  const dfa = makeDfa(compilePattern(p, alphabet), alphabet);
  const r = shortestAccepted(dfa, alphabet);
  assert.equal(r.nonempty, true);
  assert.equal(r.word, 'ab');
  assert.equal(r.length, 2);
});

test('shortestUncovered：覆盖 Σ* 返回 found=false', () => {
  const a = P('^[\\s\\S]*$');
  const alphabet = buildAlphabet([fullAst(a)]);
  const dfa = makeDfa(compilePattern(a, alphabet), alphabet);
  const r = shortestUncovered(dfa, alphabet);
  assert.equal(r.found, false);
});

test('shortestUncovered：^/api/ 与 ^/admin/ 的并集最短未覆盖串是空串', () => {
  const a = P('^/api/');
  const b = P('^/admin/');
  const alphabet = buildAlphabet([fullAst(a), fullAst(b)]);
  const dfa = makeDfa(unionNfas([compilePattern(a, alphabet), compilePattern(b, alphabet)]), alphabet);
  const r = shortestUncovered(dfa, alphabet);
  assert.equal(r.found, true);
  assert.equal(r.word, '');
  assert.equal(r.length, 0);
});

test('shortestUncovered：^$ ^a$ ^b$ 的并集最短未覆盖串是长度 1 的非 a 非 b 字符', () => {
  const a = P('^$');
  const b = P('^a$');
  const c = P('^b$');
  const alphabet = buildAlphabet([fullAst(a), fullAst(b), fullAst(c)]);
  const nfas = [a, b, c].map((p) => compilePattern(p, alphabet));
  const dfa = makeDfa(unionNfas(nfas), alphabet);
  const r = shortestUncovered(dfa, alphabet);
  assert.equal(r.found, true);
  assert.equal(r.length, 1);
  assert.notEqual(r.word, 'a');
  assert.notEqual(r.word, 'b');
});

test('unionNfas：空列表得到空语言；单元素返回自身', () => {
  const alphabet = buildAlphabet([]);
  const e = unionNfas([]);
  assert.deepEqual(e.accepts, []);
  const dfa = makeDfa(e, alphabet);
  assert.equal(shortestAccepted(dfa, alphabet).nonempty, false);
  const pa = P('a');
  const ab = buildAlphabet([fullAst(pa)]);
  const nfa = compilePattern(pa, ab);
  assert.equal(unionNfas([nfa]), nfa);
});

test('emptyNfa 的语言为空', () => {
  const alphabet = buildAlphabet([]);
  const dfa = makeDfa(emptyNfa(), alphabet);
  assert.equal(dfa.start.accept, false);
  assert.equal(shortestAccepted(dfa, alphabet).nonempty, false);
});

test('sampleAccepted 按长度枚举接受串', () => {
  const { dfa, alphabet } = singleDfa(P('^ab?$'));
  const words = sampleAccepted(dfa, alphabet, { limit: 5, maxLen: 4 });
  assert.ok(words.includes('a'));
  assert.ok(words.includes('ab'));
  assert.equal(words.length, 2);
});

test('NFA 状态数超过上限 → BudgetExceeded', () => {
  const huge = P('^((a{32}){32}){32}$');
  const alphabet = buildAlphabet([fullAst(huge)]);
  assert.throws(() => compilePattern(huge, alphabet), (e) => e instanceof BudgetExceeded && /NFA 状态数超过上限/.test(e.message));
  assert.equal(MAX_NFA_STATES, 4096);
});

test('乘积搜索超过 maxStates → BudgetExceeded', () => {
  const a = P('^[a-z]{2}$');
  const b = P('^ab$');
  const { alphabet, dfaA, dfaB } = pair(a, b);
  assert.throws(() => searchProduct(dfaA, dfaB, 'diff', alphabet, { maxStates: 1 }), BudgetExceeded);
});

test('makeDfa 的 move 对死状态保持死状态', () => {
  const p = P('^a$');
  const alphabet = buildAlphabet([fullAst(p)]);
  const dfa = makeDfa(compilePattern(p, alphabet), alphabet);
  const k = alphabet.classes.findIndex((c) => c.lo <= 0x62 && 0x62 <= c.hi);
  const dead = dfa.move(dfa.move(dfa.start, k), k);
  assert.equal(dfa.key(dead), '');
  assert.equal(dead.accept, false);
  assert.equal(dfa.move(dead, k), dead);
});

test('fullAst：带双锚点的模式不包 Σ*，单锚点只包一侧', () => {
  const both = fullAst(P('^a$'));
  assert.equal(both.type, 'char');
  const start = fullAst(P('^a'));
  assert.equal(start.type, 'seq');
  assert.equal(start.items.length, 2);
  const none = fullAst(P('a'));
  assert.equal(none.type, 'seq');
  assert.equal(none.items.length, 3);
});
