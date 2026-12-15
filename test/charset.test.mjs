import test from 'node:test';
import assert from 'node:assert/strict';
import {
  csNormalize, csEmpty, csSingleton, csRange, csUnion, csIntersect, csComplement, csContains, csIsEmpty, csSize,
  csEquals, csFold, canonicalCode, representative, displayChar, displayString, csToString,
  CS_ALL, CS_DIGIT, CS_WORD, CS_SPACE, CS_DOT, MAX_CODE,
} from '../src/index.mjs';

test('csNormalize 合并重叠与相邻区间并排序', () => {
  assert.deepEqual(csNormalize([[5, 7], [1, 3], [4, 4], [10, 12], [11, 20]]), [[1, 7], [10, 20]]);
});

test('csNormalize 丢弃越界与倒置区间', () => {
  assert.deepEqual(csNormalize([[-5, -1], [7, 3], [MAX_CODE + 1, MAX_CODE + 9]]), []);
});

test('csNormalize 把越界上界夹到 MAX_CODE', () => {
  assert.deepEqual(csNormalize([[MAX_CODE - 1, MAX_CODE + 100]]), [[MAX_CODE - 1, MAX_CODE]]);
});

test('csSingleton 越界返回空集', () => {
  assert.deepEqual(csSingleton(-1), []);
  assert.deepEqual(csSingleton(MAX_CODE + 1), []);
  assert.deepEqual(csSingleton(0x41), [[0x41, 0x41]]);
});

test('csRange 倒置返回空集', () => {
  assert.deepEqual(csRange(9, 3), []);
  assert.deepEqual(csRange(3, 3), [[3, 3]]);
});

test('csUnion 对空集是恒等', () => {
  const a = [[1, 2], [5, 6]];
  assert.deepEqual(csUnion(a, csEmpty()), a);
  assert.deepEqual(csUnion(csEmpty(), a), a);
  assert.deepEqual(csUnion([[1, 3]], [[4, 6]]), [[1, 6]]);
});

test('csIntersect 求交', () => {
  assert.deepEqual(csIntersect([[1, 5], [8, 10]], [[3, 9]]), [[3, 5], [8, 9]]);
  assert.deepEqual(csIntersect([[1, 2]], [[3, 4]]), []);
});

test('csComplement 是相对全码元空间的补集', () => {
  assert.deepEqual(csComplement([]), [[0, MAX_CODE]]);
  assert.deepEqual(csComplement([[0, MAX_CODE]]), []);
  assert.deepEqual(csComplement([[0x61, 0x61]]), [[0, 0x60], [0x62, MAX_CODE]]);
  assert.deepEqual(csComplement(csComplement([[10, 20]])), [[10, 20]]);
});

test('csContains 二分查找命中与未命中', () => {
  const s = [[10, 20], [30, 30], [40, 50]];
  assert.equal(csContains(s, 10), true);
  assert.equal(csContains(s, 20), true);
  assert.equal(csContains(s, 25), false);
  assert.equal(csContains(s, 30), true);
  assert.equal(csContains(s, 39), false);
  assert.equal(csContains(s, 50), true);
  assert.equal(csContains(s, 51), false);
});

test('csSize / csIsEmpty / csEquals', () => {
  assert.equal(csSize([[1, 3], [10, 10]]), 4);
  assert.equal(csIsEmpty([]), true);
  assert.equal(csIsEmpty([[0, 0]]), false);
  assert.equal(csEquals([[1, 2]], [[1, 2]]), true);
  assert.equal(csEquals([[1, 2]], [[1, 3]]), false);
  assert.equal(csEquals([[1, 2]], [[1, 2], [3, 3]]), false);
});

test('常量字符集与真实 RegExp 一致：\\d \\w \\s .（全 65536 码元抽样点）', () => {
  const probe = (cs, re) => {
    for (let c = 0; c <= MAX_CODE; c += 1) {
      if (csContains(cs, c) !== re.test(String.fromCharCode(c))) return c;
    }
    return -1;
  };
  assert.equal(probe(CS_DIGIT, /^\d$/), -1);
  assert.equal(probe(CS_WORD, /^\w$/), -1);
  assert.equal(probe(CS_SPACE, /^\s$/), -1);
  assert.equal(probe(CS_DOT, /^.$/), -1);
  assert.equal(probe(CS_ALL, /^.$/s), -1);
});

test('canonicalCode：ASCII 大写、非 ASCII 折到非 ASCII、不折回 ASCII', () => {
  assert.equal(canonicalCode(0x61), 0x41); // a → A
  assert.equal(canonicalCode(0x41), 0x41);
  assert.equal(canonicalCode(0xE9), 0xC9); // é → É
  assert.equal(canonicalCode(0x17F), 0x17F); // ſ 的 upper 是 ASCII S → 不折
  assert.equal(canonicalCode(0x212A), 0x212A); // Kelvin → 自身
  assert.equal(canonicalCode(0xDF), 0xDF); // ß 的 upper 是 "SS"（两个码元）→ 不折
});

test('csFold 单例：k 折叠出 K 与 k，不含 Kelvin', () => {
  assert.deepEqual(csFold(csSingleton(0x6B)), [[0x4B, 0x4B], [0x6B, 0x6B]]);
});

test('csFold 单例：é 折叠出 É 与 é', () => {
  assert.deepEqual(csFold(csSingleton(0xE9)), [[0xC9, 0xC9], [0xE9, 0xE9]]);
});

test('csFold 单例：ſ 只含自身（不跨非 ASCII 折叠）', () => {
  assert.deepEqual(csFold(csSingleton(0x17F)), [[0x17F, 0x17F]]);
});

test('csFold 性质：fold(S) ⊇ S；fold(¬[a-z]) = Σ*（小写折进补集里的 A-Z）', () => {
  const s = csRange(0x61, 0x7A);
  const folded = csFold(s);
  assert.deepEqual(folded, [[0x41, 0x5A], [0x61, 0x7A]]);
  assert.ok(csEquals(csIntersect(s, folded), s));
  // 补集里包含 A-Z，而 a-z 的规范码元是 A-Z → fold(¬S) 覆盖全部码元
  assert.deepEqual(csFold(csComplement(s)), CS_ALL);
  // 反向不成立：¬fold(S) 不含 a-z，fold(¬S) 含
  const notFolded = csComplement(folded);
  assert.equal(csContains(csFold(csComplement(s)), 0x61), true);
  assert.equal(csContains(notFolded, 0x61), false);
});

test('csFold 幂等', () => {
  const once = csFold(csRange(0x61, 0x7A));
  assert.deepEqual(csFold(once), once);
});

test('csFold 空集返回空集', () => {
  assert.deepEqual(csFold([]), []);
});

test('representative 优先可读 ASCII，其次最小码元', () => {
  assert.equal(representative([[0, MAX_CODE]]), 'a'.charCodeAt(0));
  assert.equal(representative([[0x30, 0x39]]), '0'.charCodeAt(0));
  assert.equal(representative([[0x00, 0x08]]), 0);
  assert.equal(representative([[0x41, 0x5A]]), 'A'.charCodeAt(0));
});

test('representative 对空集抛错', () => {
  assert.throws(() => representative([]), /空字符集/);
});

test('displayChar 与 displayString 转义控制字符与非 ASCII', () => {
  assert.equal(displayChar(0x61), 'a');
  assert.equal(displayChar(0x0A), '\\u000a');
  assert.equal(displayChar(0x22), '\\"');
  assert.equal(displayChar(0x5C), '\\\\');
  assert.equal(displayChar(0xE9), '\\u00e9');
  assert.equal(displayString('a\nb'), '"a\\u000ab"');
  assert.equal(displayString(''), '""');
});

test('csToString 打印区间', () => {
  assert.equal(csToString([]), '∅');
  assert.equal(csToString([[0x61, 0x63]]), 'a-c');
  assert.equal(csToString([[0x61, 0x61], [0x62, 0x62]]), 'a b');
});
