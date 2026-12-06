'use strict';

// 真实 IAM policy 语法 → 工具内部契约（小写字段、数组值）。
// 真实语法特征见 Plan/20 §2；字段映射只在此处发生，输出不含 policy 原文片段。

const KNOWN_SERVICES = new Set([
  's3', 'iam', 'ec2', 'lambda', 'dynamodb', 'rds', 'sqs', 'sns', 'kms',
  'logs', 'cloudwatch', 'sts', 'ecs', 'eks', 'route53', 'cloudfront',
  's3-object-lambda', 'apigateway', 'secretsmanager', 'ssm', 'config',
  'organizations', 'budgets', 'backup', 'codebuild', 'codepipeline',
  'coderepo', 'codecommit', 'elasticloadbalancing', 'autoscaling', 'batch'
]);

function asArray(value) {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value.slice() : [value];
}

function parseError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function expandPrincipal(value) {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value.flatMap(expandPrincipal);
  if (typeof value !== 'object') return [String(value)];
  // Principal 对象形态：{ AWS: "*" } / { AWS: ["arn:...", ...] } / { Service: "..." } /
  // { Federated: "..." } / { CanonicalUser: "..." }。按所有键展开，避免 [object Object]。
  const values = [];
  for (const [key, entry] of Object.entries(value)) {
    if (key === 'AWS' || key === 'Service' || key === 'Federated' || key === 'CanonicalUser') {
      values.push(...asArray(entry).map((v) => String(v)));
    }
  }
  return values;
}

function normalizeStatement(raw, index) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw parseError('NOT_IAM_POLICY', `Statement[${index}] 不是对象`);
  }

  const warnings = [];
  const action = asArray(raw.Action).map((a) => String(a));
  const resource = asArray(raw.Resource).map((r) => String(r));
  const notAction = asArray(raw.NotAction).map((a) => String(a));
  const notResource = asArray(raw.NotResource).map((r) => String(r));

  for (const a of action) {
    const service = String(a).split(':')[0].toLowerCase();
    if (service !== '*' && !KNOWN_SERVICES.has(service)) {
      warnings.push(`unknown-service:${service}`);
    }
  }

  const condition = raw.Condition !== undefined && raw.Condition !== null
    ? JSON.parse(JSON.stringify(raw.Condition))
    : null;

  return {
    sid: raw.Sid !== undefined ? String(raw.Sid) : '',
    effect: raw.Effect !== undefined ? String(raw.Effect) : '',
    action,
    resource,
    condition,
    principal: expandPrincipal(raw.Principal),
    notAction,
    notResource,
    warnings: [...new Set(warnings)]
  };
}

function parsePolicy(text, options = {}) {
  const source = options.source || '(inline)';
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (error) {
    throw parseError('INVALID_JSON', 'policy JSON 语法错误');
  }

  if (!doc || typeof doc !== 'object' || Array.isArray(doc) || !('Statement' in doc)) {
    throw parseError('NOT_IAM_POLICY', '缺少 Statement 字段，非 IAM policy 结构');
  }

  const rawStatements = doc.Statement === undefined || doc.Statement === null
    ? []
    : (Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement]);

  // 空对象 Statement（单对象或数组中混入）视为空语句，不放行成一条 finding。
  const STATEMENT_KEYS = ['Sid', 'Effect', 'Action', 'Resource', 'Condition', 'Principal', 'NotAction', 'NotResource'];
  const meaningful = rawStatements.filter((raw) =>
    raw && typeof raw === 'object' && !Array.isArray(raw) &&
    STATEMENT_KEYS.some((key) => Object.prototype.hasOwnProperty.call(raw, key))
  );

  const warnings = [];
  if (meaningful.length === 0) warnings.push('empty-policy');

  const statements = meaningful.map((raw, index) => {
    const stmt = normalizeStatement(raw, index);
    for (const warning of stmt.warnings) {
      if (!warnings.includes(warning)) warnings.push(warning);
    }
    return stmt;
  });

  return {
    statements,
    warnings,
    source,
    version: doc.Version !== undefined ? String(doc.Version) : null
  };
}

module.exports = { parsePolicy, normalizeStatement, asArray };
