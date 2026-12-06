'use strict';

// 收紧建议生成：按 action 服务前缀推断资源占位符；账号 ID 默认掩码。
// 建议是可复制的模板，不是自动改写（PROMPT §4.2 / TECH §11）。

const ACCOUNT_PLACEHOLDER = 'ACCOUNT_ID';

// 服务前缀 → 资源 ARN 占位符模板。未知服务给出通用占位符（不臆测具体资源类型）。
const SERVICE_RESOURCES = {
  s3: 'arn:aws:s3:::${BUCKET_NAME}/*',
  's3-object-lambda': 'arn:aws:s3-object-lambda:${REGION}:${ACCOUNT_ID}:accesspoint/${ACCESS_POINT}',
  iam: 'arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}',
  ec2: 'arn:aws:ec2:${REGION}:${ACCOUNT_ID}:instance/${INSTANCE_ID}',
  lambda: 'arn:aws:lambda:${REGION}:${ACCOUNT_ID}:function:${FUNCTION_NAME}',
  dynamodb: 'arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/${TABLE_NAME}',
  rds: 'arn:aws:rds:${REGION}:${ACCOUNT_ID}:db:${DB_INSTANCE}',
  sqs: 'arn:aws:sqs:${REGION}:${ACCOUNT_ID}:${QUEUE_NAME}',
  sns: 'arn:aws:sns:${REGION}:${ACCOUNT_ID}:${TOPIC_NAME}',
  kms: 'arn:aws:kms:${REGION}:${ACCOUNT_ID}:key/${KEY_ID}',
  logs: 'arn:aws:logs:${REGION}:${ACCOUNT_ID}:log-group:${LOG_GROUP}:*',
  sts: 'arn:aws:sts::${ACCOUNT_ID}:assumed-role/${ROLE_NAME}/${SESSION_NAME}',
  secretsmanager: 'arn:aws:secretsmanager:${REGION}:${ACCOUNT_ID}:secret:${SECRET_NAME}',
  ssm: 'arn:aws:ssm:${REGION}:${ACCOUNT_ID}:parameter/${PARAMETER_NAME}'
};

function serviceOf(action) {
  const value = String(action || '');
  const colon = value.indexOf(':');
  return colon > 0 ? value.slice(0, colon).toLowerCase() : '';
}

function maskAccount(text) {
  return String(text).replace(/\b\d{12}\b/g, ACCOUNT_PLACEHOLDER);
}

function resourcePlaceholder(action) {
  const service = serviceOf(action);
  if (service && Object.prototype.hasOwnProperty.call(SERVICE_RESOURCES, service)) {
    return SERVICE_RESOURCES[service];
  }
  // 未知服务：保留服务名，资源类型用通用占位符，不臆测具体 ARN 形态。
  return `arn:aws:${service || 'SERVICE'}:\${REGION}:\${ACCOUNT_ID}:\${RESOURCE_TYPE}/\${RESOURCE_ID}`;
}

function conditionTemplate() {
  return '补 Condition 模板：{"StringEquals":{"aws:PrincipalTag/team":"YOUR_TEAM"}}（按实际主体标签替换）';
}

function suggestFor(rule, statement, path, options = {}) {
  const maskAccountEnabled = options.maskAccount !== false;
  const actions = Array.isArray(statement.action) ? statement.action : [];
  const firstAction = actions[0] || '';
  const placeholder = resourcePlaceholder(firstAction);
  const wrap = (text) => maskAccountEnabled ? maskAccount(text) : text;

  switch (rule) {
    case 'R-ACTION-ALL':
      return wrap('将 Action:"*" 替换为实际需要的最小动作列表，例如 ["s3:GetObject","s3:ListBucket"]；按服务补齐具体动作');
    case 'R-RESOURCE-ALL':
      return wrap(`将 Resource:"*" 替换为具体 ARN 占位符，例如 ${placeholder}（按实际资源填写）`);
    case 'R-PRINCIPAL-ALL':
      return wrap('将 Principal:"*" 替换为具体主体 ARN，例如 arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}，并配合 SourceArn/SourceAccount 条件');
    case 'R-ACTION-SERVICE-WILDCARD':
      return wrap('将服务级通配符（如 s3:*）收窄为需要的具体动作，例如 ["s3:GetObject","s3:PutObject"]');
    case 'R-NO-CONDITION-WRITE':
      return wrap(conditionTemplate());
    case 'R-BLACKLIST-SEMANTICS':
      return wrap('黑名单语义需人工确认：NotAction/NotResource 会放行未列出的动作/资源，确认是否改成显式白名单');
    default:
      return wrap('请人工确认该项权限范围，并收紧到具体动作与资源');
  }
}

module.exports = { suggestFor, resourcePlaceholder, conditionTemplate, maskAccount };
