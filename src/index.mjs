// 公开 API 入口。零运行时依赖。
export { VERSION } from './version.mjs';
export { UsageError, PolicyError, UnsupportedError, BudgetExceeded } from './errors.mjs';
export { VERDICTS, EXIT_CODES, VERDICT_LABELS, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses } from './verdict.mjs';
export {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding,
} from './rules.mjs';
export {
  MAX_CODE, csNormalize, csEmpty, csSingleton, csRange, csUnion, csIntersect, csComplement, csContains, csIsEmpty,
  csSize, csEquals, csFold, canonicalCode, canonTable, representative, displayChar, displayString, csToString,
  CS_ALL, CS_DIGIT, CS_WORD, CS_SPACE, CS_DOT,
} from './charset.mjs';
export { parseRegex, MAX_REPEAT, SUPPORTED_FLAGS } from './parse.mjs';
export { validatePolicy, patternsOf, opaquePatterns, SCHEMA, KINDS, EXPECTS, LISTS } from './policy.mjs';
export {
  MAX_NFA_STATES, MAX_PRODUCT_STATES, fullAst, buildAlphabet, compilePattern, emptyNfa, unionNfas, makeDfa,
  searchProduct, shortestAccepted, shortestUncovered, sampleAccepted, singleDfa,
} from './automaton.mjs';
export { provePolicy } from './proof.mjs';
export { collectWitnesses, probeAlphabet, enumerateStrings, KIND_OF_CODE } from './witness.mjs';
export { auditPolicy, crossCheck } from './audit.mjs';
export { render, renderText, renderJson, renderMarkdown, VERDICT_MARK, severityTag } from './report.mjs';
export { run, parseArgs, loadPolicy, renderRules, renderExplain, USAGE } from './cli.mjs';
