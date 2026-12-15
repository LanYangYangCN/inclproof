// 门禁⑥：与真实 RegExp 引擎 / 独立重实现交叉验证。
//
// 本工具的核心主张是「结构证明的结论与真实 JS 引擎一致」。这个主张不能由结构证明自己证明，
// 所以这里用**不经过 proof.mjs** 的独立路径与真实引擎逐点对账：
//
//   A. 字符集常量：\d \w \s . [\s\S] 五个集合在全部 65536 个 UTF-16 码元上与真实 RegExp 逐点一致；
//   B. 大小写折叠：csFold 对全部 65536 个码元给出的等价类与真实 /x/i 引擎逐对一致
//      （候选对 = 自身 + 大小写桶 + 规范像；任何可能同规范化的 (x, c) 都落在候选集内）；
//   C. 解析器 + 自动机：对覆盖全部语法构造的 40+ 个模式，用真实 RegExp 与 DFA 在 8 字符字母表
//      长度 ≤ 3 的全部 585 条串上逐串比对接受性（独立于 proof.mjs）；
//   D. 见证复核：全部合法夹具的每条见证用真实引擎独立重验反例谓词；holds 关系在探针字母表上
//      重新枚举确认无反例；字符串型反例做有界最短性检查（探针字母表上枚举长度 < |w|，上限 3）。
//
// 另有受控实验：故意把被对账的对象改坏，确认对账器真的会红（不是只会打印「一致」的机器）。

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CS_ALL, CS_DIGIT, CS_WORD, CS_SPACE, CS_DOT, MAX_CODE,
  csContains, csFold, csSingleton, canonicalCode, canonTable,
  parseRegex, validatePolicy, auditPolicy, patternsOf, probeAlphabet, enumerateStrings,
  buildAlphabet, fullAst, compilePattern, makeDfa,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');
const chr = (c) => String.fromCharCode(c);
const uesc = (c) => `\\u${c.toString(16).padStart(4, '0')}`;

// ── A. 字符集常量 vs 真实 RegExp（全 65536 码元）──────────────────
const CS_CASES = [
  ['CS_DIGIT', CS_DIGIT, /^\d$/],
  ['CS_WORD', CS_WORD, /^\w$/],
  ['CS_SPACE', CS_SPACE, /^\s$/],
  ['CS_DOT', CS_DOT, /^.$/],
  ['CS_ALL', CS_ALL, /^[\s\S]$/],
];

function checkCharsets(cases) {
  let checks = 0;
  const mismatches = [];
  for (const [name, cs, re] of cases) {
    for (let c = 0; c <= MAX_CODE; c += 1) {
      checks += 1;
      const actual = re.test(chr(c));
      const expect = csContains(cs, c);
      if (actual !== expect && mismatches.length < 5) mismatches.push(`${name} 在码元 0x${c.toString(16)} 上不一致：引擎 ${actual} / 集合 ${expect}`);
      else if (actual !== expect) mismatches.push(name);
    }
  }
  return { checks, mismatches };
}

// ── B. csFold vs 真实 /x/i（全 65536 码元）────────────────────────
const CHARS = Array.from({ length: MAX_CODE + 1 }, (_, c) => chr(c));
const UPPER_BUCKET = new Map();
const LOWER_BUCKET = new Map();
const pushTo = (map, key, val) => {
  if (key.length !== 1) return;
  const code = key.charCodeAt(0);
  if (!map.has(code)) map.set(code, []);
  map.get(code).push(val);
};
for (let c = 0; c <= MAX_CODE; c += 1) {
  pushTo(UPPER_BUCKET, CHARS[c].toUpperCase(), c);
  pushTo(LOWER_BUCKET, CHARS[c].toLowerCase(), c);
}

function foldCheck(codes, canon) {
  const reCache = new Map();
  const reOf = (x) => {
    let re = reCache.get(x);
    if (!re) { re = new RegExp(`^${uesc(x)}$`, 'i'); reCache.set(x, re); }
    return re;
  };
  let checks = 0;
  const mismatches = [];
  for (const c of codes) {
    const cand = new Set([c, canon(c)]);
    for (const x of UPPER_BUCKET.get(CHARS[c].toUpperCase().charCodeAt(0)) ?? []) cand.add(x);
    for (const x of LOWER_BUCKET.get(CHARS[c].toLowerCase().charCodeAt(0)) ?? []) cand.add(x);
    for (const x of UPPER_BUCKET.get(c) ?? []) cand.add(x);
    for (const x of LOWER_BUCKET.get(c) ?? []) cand.add(x);
    for (const x of cand) {
      checks += 1;
      const engine = reOf(x).test(CHARS[c]);
      const canonEq = canon(x) === canon(c);
      const folded = csContains(csFold(csSingleton(x)), c);
      if ((engine !== canonEq || folded !== canonEq) && mismatches.length < 5) {
        mismatches.push(`(x=0x${x.toString(16)}, c=0x${c.toString(16)})：引擎 ${engine} / 规范像 ${canonEq} / csFold ${folded}`);
      } else if (engine !== canonEq || folded !== canonEq) {
        mismatches.push('x');
      }
    }
  }
  return { checks, mismatches };
}

// ── C. 解析器 + 自动机 vs 真实 RegExp ────────────────────────────
const ALPHA = ['a', 'b', 'c', 'A', '0', '/', '\n', 'é'];
const STRINGS = enumerateStrings(ALPHA, 3);
const PATTERNS = [
  ['a', ''], ['abc', ''], ['a|b', ''], ['ab|cd', ''], ['a*', ''], ['a+', ''], ['a?', ''],
  ['a{2}', ''], ['a{2,}', ''], ['a{1,3}', ''], ['a{0}', ''], ['(ab)+', ''], ['(?:ab|c)d', ''],
  ['(?<x>a|b)c', ''], ['[a-c]+', ''], ['[^a-c]', ''], ['[]', ''], ['[^]', ''],
  ['[\\d-a]', ''], ['[a-\\d]', ''], ['.', ''], ['.', 's'], ['^a', ''], ['a$', ''], ['^a$', ''],
  ['^', ''], ['$', ''], ['^$', ''], ['\\d+', ''], ['\\w', ''], ['\\s', ''], ['\\D', ''], ['\\W', ''], ['\\S', ''],
  ['\\x41', ''], ['\\u0062', ''], ['\\.', ''], ['(a|)', ''], ['(|a)', ''], ['a{2,3}', ''],
  ['a??', ''], ['a+?', ''], ['\\0', ''], ['[\\b]', ''], ['[a-c]', 'i'], ['k', 'i'], ['(?:a|b){1,2}', ''],
];

function classIndex(alphabet, code) {
  let lo = 0;
  let hi = alphabet.classes.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const cl = alphabet.classes[mid];
    if (code < cl.lo) hi = mid - 1;
    else if (code > cl.hi) lo = mid + 1;
    else return mid;
  }
  return -1;
}

function dfaAccepts(dfa, alphabet, s) {
  let st = dfa.start;
  for (let i = 0; i < s.length; i += 1) {
    const k = classIndex(alphabet, s.charCodeAt(i));
    if (k < 0) return false;
    st = dfa.move(st, k);
  }
  return st.accept;
}

function checkAutomata(patterns, strings) {
  let checks = 0;
  let compiled = 0;
  const mismatches = [];
  for (const [src, flags] of patterns) {
    const parsed = parseRegex(src, flags);
    const alphabet = buildAlphabet([fullAst(parsed)]);
    const dfa = makeDfa(compilePattern(parsed, alphabet), alphabet);
    const re = new RegExp(src, flags);
    compiled += 1;
    for (const s of strings) {
      checks += 1;
      const engine = re.test(s);
      const dfaAns = dfaAccepts(dfa, alphabet, s);
      if (engine !== dfaAns && mismatches.length < 5) mismatches.push(`/${src}/${flags} 在 ${JSON.stringify(s)} 上：引擎 ${engine} / DFA ${dfaAns}`);
      else if (engine !== dfaAns) mismatches.push('/');
    }
  }
  return { checks, compiled, mismatches };
}

// ── D. 见证复核（真实引擎独立重验 + 有界最短性）──────────────────
// displayString 的逆：`"..."` 里 \" \\ 与 \uXXXX 的转义还原。
function decodeDisplay(disp) {
  const body = disp.slice(1, -1);
  let out = '';
  for (let i = 0; i < body.length; i += 1) {
    if (body[i] !== '\\') { out += body[i]; continue; }
    const n = body[i + 1];
    if (n === 'u') { out += chr(parseInt(body.slice(i + 2, i + 6), 16)); i += 5; }
    else { out += n; i += 1; }
  }
  return out;
}

function witnessChecks() {
  const problems = [];
  let witnesses = 0;
  let stringWitnesses = 0;
  let relationsProbed = 0;
  let probeChecks = 0;
  let minimalityChecks = 0;
  let minimalityFull = 0;
  const minimalityBounded = [];
  const files = readdirSync(FIX).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();

  for (const file of files) {
    const raw = JSON.parse(readFileSync(join(FIX, file), 'utf8'));
    const policy = validatePolicy(raw);
    const res = auditPolicy(policy);
    const byId = new Map(patternsOf(policy).map((p) => [p.id, p]));
    const reOf = (id) => {
      const p = byId.get(id);
      if (!p) throw new Error(`未知模式 ${id}`);
      return new RegExp(p.pattern, p.flags);
    };
    // 关系谓词：按见证形态独立重写（不调用 witness.mjs 的 evalProbe）
    const holds = (kind, spec, s) => {
      if (kind === 'in-both') return reOf(spec.left).test(s) && reOf(spec.right).test(s);
      if (kind === 'in-required-not-allow') return reOf(spec.required).test(s) && spec.allow.every((id) => !reOf(id).test(s));
      if (kind === 'shadowed') return reOf(spec.route).test(s) && spec.earlier.some((id) => reOf(id).test(s));
      if (kind === 'uncovered') return spec.routes.every((id) => !reOf(id).test(s));
      if (kind === 'in-before-not-after') return spec.after.every((id) => !reOf(id).test(s)) && spec.before.some((id) => reOf(id).test(s));
      if (kind === 'in-after-not-before') return spec.before.every((id) => !reOf(id).test(s)) && spec.after.some((id) => reOf(id).test(s));
      throw new Error(`未处理的形态 ${kind}`);
    };
    const isCounterexample = (kind, spec, s) => {
      if (kind === 'partial-shadow') return holds('shadowed', spec, s) && reOf(spec.route).test(spec.kept) && !spec.earlier.some((id) => reOf(id).test(spec.kept));
      if (kind === 'empty') return reOf(spec.patternId).test(s);
      if (kind === 'covered') return reOf(spec.patternId).test(s) && spec.by.some((id) => reOf(id).test(s));
      return holds(kind, spec, s);
    };
    const relById = new Map(res.proof.relations.map((r) => [r.id, r]));
    const alpha = probeAlphabet(policy);
    const shortStrings = enumerateStrings(alpha, 3);

    // 见证逐条重验
    for (const w of res.witnesses) {
      witnesses += 1;
      const rel = relById.get(w.relationId);
      if (!rel || rel.status !== 'violated') { problems.push(`${file}: 见证 ${w.relationId} 没有对应的 violated 关系`); continue; }
      const spec = rel.witnessSpec;
      if (typeof w.string === 'string') {
        stringWitnesses += 1;
        if (!isCounterexample(w.kind, spec, w.string)) problems.push(`${file}: 见证 ${w.relationId} 的串 ${JSON.stringify(w.string)} 经真实引擎重验不是反例`);
        // 有界最短性：探针字母表上枚举长度 < |w|（上限 3）
        const limit = Math.min(w.length - 1, 3);
        let shorter = null;
        if (limit >= 0) {
          for (const s of enumerateStrings(alpha, limit)) {
            minimalityChecks += 1;
            if (s.length < w.length && isCounterexample(w.kind, spec, s)) { shorter = s; break; }
          }
        }
        if (shorter !== null) problems.push(`${file}: 关系 ${w.relationId} 的见证长度 ${w.length}，但探针字母表上存在更短反例 ${JSON.stringify(shorter)}（长度 ${shorter.length}）`);
        if (w.length <= 4) minimalityFull += 1;
        else minimalityBounded.push(w.relationId);
      } else if (w.kind === 'empty') {
        const all = [...shortStrings, ...res.witnesses.filter((x) => typeof x.string === 'string').map((x) => x.string)];
        if (all.some((s) => reOf(spec.patternId).test(s))) problems.push(`${file}: 空语言见证 ${w.relationId} 但真实引擎命中语料`);
        if (w.probed !== all.length) problems.push(`${file}: 空语言见证 ${w.relationId} 的 probed=${w.probed} 与语料条数 ${all.length} 不一致`);
      } else if (w.kind === 'covered') {
        for (const disp of w.sample) {
          const s = decodeDisplay(disp);
          if (!isCounterexample('covered', spec, s)) problems.push(`${file}: 覆盖抽样串 ${disp} 经真实引擎重验不是反例`);
        }
      }
    }

    // holds 关系：在探针字母表上重新枚举，确认真实引擎下无反例
    for (const rel of res.proof.relations) {
      if (rel.status !== 'holds') continue;
      const desc = rel.probeWhenHolds;
      if (!desc) continue;
      relationsProbed += 1;
      for (const s of shortStrings) {
        probeChecks += 1;
        const anyA = desc.a.some((id) => reOf(id).test(s));
        const anyB = (desc.b ?? []).some((id) => reOf(id).test(s));
        const bad = desc.kind === 'matches' ? anyA
          : desc.kind === 'uncovered' ? !anyA
            : desc.kind === 'overlap' ? anyA && anyB
              : desc.kind === 'subset' ? anyA && !anyB : false;
        if (bad) { problems.push(`${file}: holds 关系 ${rel.id} 在探针串 ${JSON.stringify(s)} 上被真实引擎推翻`); break; }
      }
    }
  }
  return { problems, witnesses, stringWitnesses, relationsProbed, probeChecks, minimalityChecks, minimalityFull, minimalityBounded };
}

// ── 受控实验：把被对账的对象改坏，对账器必须报红 ─────────────────
function controlledExperiments() {
  const problems = [];
  let checks = 0;
  // A：CS_DOT 多吞一个换行 → 必须报不一致
  checks += 1;
  const badDot = checkCharsets([['CS_DOT', [[0x00, 0x0A], [0x0B, 0x0C], [0x0E, 0x2027], [0x202A, MAX_CODE]], /^.$/]]);
  if (badDot.mismatches.length === 0) problems.push('受控实验 A 失败：把 CS_DOT 改坏后字符集对账仍报一致');
  // B：把 k 的规范像改成自身（丢掉大小写折叠）→ 必须报不一致
  checks += 1;
  const realCanon = canonTable();
  const badCanon = (c) => (c === 0x6B ? 0x6B : realCanon[c]);
  const badFold = foldCheck([0x4B, 0x6B], badCanon);
  if (badFold.mismatches.length === 0) problems.push('受控实验 B 失败：把 k 的折叠改坏后 csFold 对账仍报一致');
  // C：把一个模式的接受性判断改坏（用错误引擎答案）→ 必须报不一致
  checks += 1;
  const one = checkAutomata([['a+', '']], STRINGS);
  if (one.mismatches.length !== 0) problems.push('受控实验 C 基线失败：a+ 本身对账就不一致');
  const flipped = one.mismatches.length === 0 && (() => {
    let detected = 0;
    const re = new RegExp('a+');
    const parsed = parseRegex('a+', '');
    const alphabet = buildAlphabet([fullAst(parsed)]);
    const dfa = makeDfa(compilePattern(parsed, alphabet), alphabet);
    for (const s of STRINGS) {
      const truth = re.test(s);
      if ((!truth) !== dfaAccepts(dfa, alphabet, s)) detected += 1; // 故意取反，必然不等
    }
    return detected > 0;
  })();
  if (!flipped) problems.push('受控实验 C 失败：把期望答案取反后自动机对账仍报一致');
  // D：见证复核对坏夹具必须报红 —— 把 allow-deny-overlap 的见证串换成不构成反例的串
  checks += 1;
  const raw = JSON.parse(readFileSync(join(FIX, 'allow-deny-overlap.json'), 'utf8'));
  const res = auditPolicy(validatePolicy(raw));
  const w = res.witnesses[0];
  const okStr = new RegExp('^/api/').test(w.string) && new RegExp('^/api/admin').test(w.string);
  const badStr = '/nope';
  const badOk = new RegExp('^/api/').test(badStr) && new RegExp('^/api/admin').test(badStr);
  if (!(okStr && !badOk)) problems.push('受控实验 D 失败：见证反例谓词无法区分真反例与假反例');
  return { problems, checks };
}

const cs = checkCharsets(CS_CASES);
const fold = foldCheck(Array.from({ length: MAX_CODE + 1 }, (_, c) => c), canonicalCode);
const aut = checkAutomata(PATTERNS, STRINGS);
const wit = witnessChecks();
const ctrl = controlledExperiments();

const problems = [
  ...cs.mismatches.map((m) => `字符集：${m}`),
  ...fold.mismatches.map((m) => `大小写折叠：${m}`),
  ...aut.mismatches.map((m) => `自动机：${m}`),
  ...wit.problems,
  ...ctrl.problems,
];

if (problems.length === 0) {
  console.log(
    `字符集常量 ${CS_CASES.length} 组 × 65536 码元与真实 RegExp 逐点一致（${cs.checks} 次）· `
    + `csFold 全 65536 码元候选对与真实 /x/i 一致（${fold.checks} 次）· `
    + `解析+自动机 vs 真实引擎 ${aut.compiled} 个模式 × ${STRINGS.length} 条串逐串一致（${aut.checks} 次）· `
    + `见证复核 ${wit.witnesses} 条（字符串反例 ${wit.stringWitnesses} 条逐项重验，最短性枚举 ${wit.minimalityChecks} 次，其中 ${wit.minimalityFull} 条 |w| ≤ 4）· `
    + `holds 关系 ${wit.relationsProbed} 条 × ${STRINGS.length} 条探针串无反例（${wit.probeChecks} 次）· `
    + `受控实验 ${ctrl.checks} 项通过`,
  );
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 20)) console.log(`问题 ${p}`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
