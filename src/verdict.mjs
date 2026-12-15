// 纯叶子模块：结论、退出码、严重度 → 结论的映射。零内部 import。

export const VERDICTS = {
  SOUND: 'sound',
  VIOLATION: 'violation',
  UNPROVEN: 'unproven',
};

export const EXIT_CODES = {
  SOUND: 0,
  VIOLATION: 1,
  USAGE: 2,
  UNPROVEN: 3,
};

export const VERDICT_LABELS = {
  sound: '策略声明的语言关系全部成立：没有反例串，也没有被放弃的判定',
  violation: '至少存在一条可复现的反例串：真实 RegExp 引擎证实某条被声明的语言关系不成立',
  unproven: '存在超出可证明片段的模式、超出预算的判定，或结构证明与真实引擎互相矛盾；不冒充 sound',
};

// 严重度 → 结论的映射。**只有会改变结论的档位**参与：
//   critical / error → violation；unproven → unproven；warning → null（只进报告，不改结论）。
// 把 warning 也算进结论会让「空语言 / 冗余」这类卫生问题把一份健全的策略判成 violation（铁律 28/91）。
export function effectOfSeverity(severity) {
  if (severity === 'critical' || severity === 'error') return VERDICTS.VIOLATION;
  if (severity === 'unproven') return VERDICTS.UNPROVEN;
  return null;
}

// 优先级：violation > unproven > sound。一个已证实的反例不能被「还有没查清的部分」冲淡。
export function verdictFromFindings(findings) {
  let violated = false;
  let unproven = false;
  for (const f of findings) {
    const eff = effectOfSeverity(f.severity);
    if (eff === VERDICTS.VIOLATION) violated = true;
    else if (eff === VERDICTS.UNPROVEN) unproven = true;
  }
  if (violated) return VERDICTS.VIOLATION;
  if (unproven) return VERDICTS.UNPROVEN;
  return VERDICTS.SOUND;
}

export function exitCodeForVerdict(verdict) {
  if (verdict === VERDICTS.SOUND) return EXIT_CODES.SOUND;
  if (verdict === VERDICTS.VIOLATION) return EXIT_CODES.VIOLATION;
  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;
  return EXIT_CODES.USAGE;
}

export function combineProofStatuses(statuses) {
  if (statuses.includes('violated')) return 'violated';
  if (statuses.includes('unproven')) return 'unproven';
  return 'holds';
}
