// 纯叶子模块：四类可区分的错误。零内部 import。
//
// UsageError        → CLI 退出 2（参数 / 输入文件 / JSON 形状问题）
// PolicyError       → CLI 退出 2（策略结构不合法：未知字段、枚举值不对、正则语法本身不合法）
// UnsupportedError  → 不是错误：模式语法合法，但超出「可证明片段」（反向引用 / 前后瞻 / 不支持的标志 …）
//                     策略校验阶段被捕获 → 该模式记为 opaque → 结论 unproven（IP150）
// BudgetExceeded    → 自动机状态数超过上限 → 放弃该判定（IP152，unproven）
//
// 机器码一律走 ERR_USAGE / ERR_POLICY，不复用 IPxxx 规则码命名空间（铁律 148）。

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
    this.code = 'ERR_USAGE';
  }
}

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
    this.code = 'ERR_POLICY';
  }
}

export class UnsupportedError extends Error {
  constructor(reason) {
    super(`超出可证明片段：${reason}`);
    this.name = 'UnsupportedError';
    this.code = 'ERR_UNSUPPORTED';
    this.reason = reason;
  }
}

export class BudgetExceeded extends Error {
  constructor(message) {
    super(message);
    this.name = 'BudgetExceeded';
    this.code = 'ERR_BUDGET';
  }
}
