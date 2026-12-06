'use strict';

const { suggestFor } = require('./suggest');

const RULES = [
  { id: 'R-ACTION-ALL', severity: 'high', title: 'Action 全通配符' },
  { id: 'R-RESOURCE-ALL', severity: 'high', title: 'Resource 全通配符' },
  { id: 'R-PRINCIPAL-ALL', severity: 'high', title: 'Principal 全通配符' },
  { id: 'R-ACTION-SERVICE-WILDCARD', severity: 'medium', title: '服务级通配符' },
  { id: 'R-NO-CONDITION-WRITE', severity: 'medium', title: '写动作缺 Condition' },
  { id: 'R-BLACKLIST-SEMANTICS', severity: 'medium', title: '黑名单语义需人工确认' }
];

const SEVERITY_ORDER = { high: 0, medium: 1, low: 2 };

// 常见写动词：命中即认为语句含写动作（PROMPT §8.3）。
// 未知动词按"含写动作"保守处理（Plan/21 §1.4），避免漏报。
const WRITE_VERBS = [
  'put', 'delete', 'create', 'update', 'modify', 'write', 'attach', 'detach',
  'terminate', 'start', 'stop', 'revoke', 'grant', 'set', 'add', 'remove',
  'send', 'publish', 'invoke', 'execute', 'run', 'assign', 'enable', 'disable',
  'register', 'deregister', 'apply', 'configure', 'upload', 'import', 'tag', 'untag',
  'reset', 'rotate', 'schedule', 'cancel', 'authorize', 'deauthorize', 'activate',
  'deactivate', 'restart', 'replace', 'move', 'copy', 'sync', 'deploy', 'build',
  'submit', 'pause', 'resume', 'shutdown', 'overwrite'
];

const READ_VERBS = [
  'get', 'list', 'describe', 'read', 'head', 'select', 'query', 'search', 'view',
  'is', 'can', 'check', 'lookup', 'browse', 'fetch', 'retrieve', 'peek', 'batchget'
];

function listRules() {
  return {
    rules: RULES.map((r) => ({ ...r })),
    count: RULES.length
  };
}

function isWriteAction(action) {
  const value = String(action || '');
  if (value === '*') return true;
  const colon = value.indexOf(':');
  if (colon < 0) return true;
  const verb = value.slice(colon + 1).split('*')[0].toLowerCase();
  if (!verb) return true; // s3:* 含全部动作，按写处理
  if (READ_VERBS.some((read) => verb.startsWith(read))) return false;
  if (WRITE_VERBS.some((write) => verb.startsWith(write))) return true;
  return true; // 未知动词保守按写处理
}

function analyze(statements, options = {}) {
  const findings = [];
  const warnings = [];
  const maskAccount = options.maskAccount !== false;

  const add = (rule, severity, statementIndex, path, suggestion) => {
    findings.push({ rule, severity, statementIndex, path, suggestion });
  };

  for (let index = 0; index < statements.length; index++) {
    const statement = statements[index];
    const base = `Statement[${index}]`;

    for (const warning of statement.warnings || []) {
      if (!warnings.includes(warning)) warnings.push(warning);
    }

    statement.action.forEach((action, actionIndex) => {
      if (action === '*') {
        add('R-ACTION-ALL', 'high', index, `${base}.Action[${actionIndex}]`, suggestFor('R-ACTION-ALL', statement, base, { maskAccount }));
        return;
      }
      if (/^[a-z0-9-]+:\*$/i.test(action)) {
        add('R-ACTION-SERVICE-WILDCARD', 'medium', index, `${base}.Action[${actionIndex}]`, suggestFor('R-ACTION-SERVICE-WILDCARD', statement, base, { maskAccount }));
      }
    });

    statement.resource.forEach((resource, resourceIndex) => {
      if (resource === '*') {
        add('R-RESOURCE-ALL', 'high', index, `${base}.Resource[${resourceIndex}]`, suggestFor('R-RESOURCE-ALL', statement, base, { maskAccount }));
      }
    });

    statement.principal.forEach((principal, principalIndex) => {
      if (principal === '*') {
        add('R-PRINCIPAL-ALL', 'high', index, `${base}.Principal[${principalIndex}]`, suggestFor('R-PRINCIPAL-ALL', statement, base, { maskAccount }));
      }
    });

    if (statement.effect === 'Allow' && statement.condition === null && statement.action.some(isWriteAction)) {
      add('R-NO-CONDITION-WRITE', 'medium', index, `${base}.Condition`, suggestFor('R-NO-CONDITION-WRITE', statement, base, { maskAccount }));
    }

    if (statement.notAction.length > 0 || statement.notResource.length > 0) {
      add('R-BLACKLIST-SEMANTICS', 'medium', index, `${base}.${statement.notAction.length > 0 ? 'NotAction' : 'NotResource'}`, suggestFor('R-BLACKLIST-SEMANTICS', statement, base, { maskAccount }));
    }
  }

  findings.sort((a, b) => {
    const bySeverity = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (bySeverity !== 0) return bySeverity;
    if (a.statementIndex !== b.statementIndex) return a.statementIndex - b.statementIndex;
    return a.rule.localeCompare(b.rule);
  });

  return { findings, warnings };
}

module.exports = { RULES, listRules, analyze, isWriteAction };
