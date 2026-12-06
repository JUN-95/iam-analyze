'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const { parsePolicy } = require('../src/parse');
const { RULES, listRules, analyze } = require('../src/rules');
const { suggestFor, resourcePlaceholder, conditionTemplate } = require('../src/suggest');
const { emitMd, emitJson, countFindings } = require('../src/report');
const { run, parseArgs } = require('../src/cli');

function makeIo() {
  const state = { stdout: '', stderr: '' };
  return {
    state,
    io: {
      out: { write(value) { state.stdout += String(value); } },
      err: { write(value) { state.stderr += String(value); } }
    }
  };
}

function statementsOf(doc) {
  return parsePolicy(JSON.stringify(doc), { source: 'fixture.json' }).statements;
}

function writeTempDir(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iamaudit-m1-'));
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

const WIDE = {
  Version: '2012-10-17',
  Statement: [
    { Sid: 'WideOpen', Effect: 'Allow', Action: '*', Resource: '*' },
    { Sid: 'S3All', Effect: 'Allow', Action: 's3:*', Resource: '*' },
    { Sid: 'ReadOne', Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::qa-reports/*', Condition: { StringEquals: { 'aws:PrincipalTag/team': 'qa' } } }
  ]
};

const COMPLIANT = {
  Version: '2012-10-17',
  Statement: [
    {
      Sid: 'ReadOnly',
      Effect: 'Allow',
      Action: ['s3:GetObject', 's3:ListBucket'],
      Resource: ['arn:aws:s3:::qa-reports', 'arn:aws:s3:::qa-reports/*'],
      Condition: { StringEquals: { 'aws:PrincipalTag/team': 'qa' } }
    }
  ]
};

test('M1-01 导出面齐全且可被调用（骨架 phase 必然失败）', () => {
  assert.equal(typeof listRules, 'function');
  assert.equal(typeof analyze, 'function');
  assert.equal(typeof suggestFor, 'function');
  assert.equal(typeof emitMd, 'function');
  assert.equal(typeof run, 'function');
  assert.doesNotThrow(() => listRules());
});

test('M1-02 规则元数据六条齐全，严重度与 id 固定', () => {
  const list = listRules();
  assert.equal(list.count, 6);
  assert.deepEqual(list.rules.map((r) => r.id).sort(), RULES.map((r) => r.id).sort());
  const byId = Object.fromEntries(list.rules.map((r) => [r.id, r]));
  assert.equal(byId['R-ACTION-ALL'].severity, 'high');
  assert.equal(byId['R-RESOURCE-ALL'].severity, 'high');
  assert.equal(byId['R-PRINCIPAL-ALL'].severity, 'high');
  assert.equal(byId['R-ACTION-SERVICE-WILDCARD'].severity, 'medium');
  assert.equal(byId['R-NO-CONDITION-WRITE'].severity, 'medium');
  assert.equal(byId['R-BLACKLIST-SEMANTICS'].severity, 'medium');
});

test('M1-03 Action:\"*\" + Resource:\"*\" 命中两条 high，建议含具体占位符', () => {
  const statements = statementsOf({ Statement: [{ Sid: 'WideOpen', Effect: 'Allow', Action: '*', Resource: '*' }] });
  const result = analyze(statements);
  const highs = result.findings.filter((f) => f.severity === 'high');
  assert.ok(highs.some((f) => f.rule === 'R-ACTION-ALL'));
  assert.ok(highs.some((f) => f.rule === 'R-RESOURCE-ALL'));
  const actionFinding = highs.find((f) => f.rule === 'R-ACTION-ALL');
  assert.ok(/s3:GetObject|具体动作|最小动作/.test(actionFinding.suggestion));
  const resourceFinding = highs.find((f) => f.rule === 'R-RESOURCE-ALL');
  assert.ok(/BUCKET_NAME|arn:aws:/.test(resourceFinding.suggestion));
});

test('M1-04 合规策略（具体 action/resource + Condition）零 finding，退出码 0', () => {
  const result = analyze(statementsOf(COMPLIANT));
  assert.equal(result.findings.length, 0);
  assert.deepEqual(countFindings(result.findings), { high: 0, medium: 0, low: 0, total: 0 });
});

test('M1-05 s3:* 服务级通配符命中 medium，不误判 high', () => {
  const result = analyze(statementsOf({
    Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: 'arn:aws:s3:::qa/*' }]
  }));
  const f = result.findings.find((x) => x.rule === 'R-ACTION-SERVICE-WILDCARD');
  assert.ok(f);
  assert.equal(f.severity, 'medium');
});

test('M1-06 NotAction 黑名单标记需人工确认，不误判为 Action 全通配符', () => {
  const result = analyze(statementsOf({
    Statement: [{ Effect: 'Allow', NotAction: 's3:DeleteBucket', Resource: '*' }]
  }));
  const f = result.findings.find((x) => x.rule === 'R-BLACKLIST-SEMANTICS');
  assert.ok(f);
  assert.equal(f.severity, 'medium');
  assert.ok(/人工确认/.test(f.suggestion));
  assert.ok(!result.findings.some((x) => x.rule === 'R-ACTION-ALL'));
});

test('M1-07 Allow 写动作缺 Condition 命中 medium；只读缺 Condition 不命中', () => {
  const write = analyze(statementsOf({
    Statement: [{ Effect: 'Allow', Action: 's3:PutObject', Resource: 'arn:aws:s3:::qa/*' }]
  }));
  assert.ok(write.findings.some((f) => f.rule === 'R-NO-CONDITION-WRITE' && f.severity === 'medium'));

  const read = analyze(statementsOf({
    Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::qa/*' }]
  }));
  assert.ok(!read.findings.some((f) => f.rule === 'R-NO-CONDITION-WRITE'));
});

test('M1-08 Principal:\"*\" 与 Principal:{AWS:\"*\"} 都命中 high', () => {
  for (const principal of ['*', { AWS: '*' }]) {
    const result = analyze(statementsOf({
      Statement: [{ Effect: 'Allow', Action: 'sts:AssumeRole', Resource: '*', Principal: principal }]
    }));
    assert.ok(result.findings.some((f) => f.rule === 'R-PRINCIPAL-ALL' && f.severity === 'high'));
  }
});

test('M1-09 Finding 字段固定为 rule/severity/statementIndex/path/suggestion，path 精确到数组索引', () => {
  const result = analyze(statementsOf({
    Statement: [{ Sid: 'X', Effect: 'Allow', Action: ['s3:GetObject', 's3:*'], Resource: '*' }]
  }));
  const service = result.findings.find((f) => f.rule === 'R-ACTION-SERVICE-WILDCARD');
  assert.deepEqual(Object.keys(service).sort(), ['path', 'rule', 'severity', 'statementIndex', 'suggestion']);
  assert.equal(service.statementIndex, 0);
  assert.equal(service.path, 'Statement[0].Action[1]');
});

test('M1-10 结果按 severity 排序 high > medium > low，同级按 statementIndex 升序', () => {
  const result = analyze(statementsOf(WIDE));
  const order = { high: 0, medium: 1, low: 2 };
  for (let i = 1; i < result.findings.length; i++) {
    const prev = result.findings[i - 1];
    const curr = result.findings[i];
    assert.ok(order[prev.severity] <= order[curr.severity]);
    if (prev.severity === curr.severity) {
      assert.ok(prev.statementIndex <= curr.statementIndex);
    }
  }
  assert.equal(result.findings[0].statementIndex, 0);
});

test('M1-11 countFindings 统计 high/medium/low/total', () => {
  const result = analyze(statementsOf(WIDE));
  const counts = countFindings(result.findings);
  assert.equal(counts.total, result.findings.length);
  assert.equal(counts.high + counts.medium + counts.low, counts.total);
  assert.ok(counts.high >= 2);
});

test('M1-12 resourcePlaceholder 按服务前缀推断 ARN 占位符，未知服务给通用占位符', () => {
  assert.match(resourcePlaceholder('s3:GetObject'), /arn:aws:s3:::.*BUCKET_NAME/);
  assert.match(resourcePlaceholder('iam:CreateRole'), /arn:aws:iam::.*ROLE/);
  assert.match(resourcePlaceholder('weirdsvc:DoThing'), /arn:aws:weirdsvc:/);
});

test('M1-13 conditionTemplate 给出可直接复制的 Condition 模板', () => {
  const template = conditionTemplate();
  assert.match(template, /StringEquals/);
  assert.match(template, /aws:PrincipalTag/);
});

test('M1-14 suggestFor 默认掩码账号 ID，不含 12 位数字账号', () => {
  const statement = statementsOf({ Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: 'arn:aws:s3:::123456789012-qa/*' }] })[0];
  const suggestion = suggestFor('R-RESOURCE-ALL', statement, 'Statement[0].Resource[0]', { maskAccount: true });
  assert.ok(!/\b\d{12}\b/.test(suggestion));
});

test('M1-15 emitJson 输出契约字段，findings 不含 policy 原文片段', () => {
  const report = {
    file: path.resolve('wide.json'),
    findings: analyze(statementsOf(WIDE)).findings,
    counts: { high: 2, medium: 2, low: 0, total: 4 },
    warnings: [],
    exitCode: 1
  };
  const parsed = JSON.parse(emitJson(report));
  assert.deepEqual(Object.keys(parsed).sort(), ['counts', 'exitCode', 'file', 'findings', 'warnings']);
  assert.ok(!JSON.stringify(parsed).includes('qa-reports'));
  assert.ok(!/\b\d{12}\b/.test(emitJson(report)));
});

test('M1-16 emitMd 含严重度、Statement 索引与建议', () => {
  const report = {
    file: path.resolve('wide.json'),
    findings: analyze(statementsOf(WIDE)).findings,
    counts: { high: 2, medium: 2, low: 0, total: 4 },
    warnings: [],
    exitCode: 1
  };
  const md = emitMd(report);
  assert.match(md, /IAM 权限审计/);
  assert.match(md, /\[high\]/);
  assert.match(md, /Statement\[0\]/);
  assert.match(md, /建议/);
});

test('M1-17 parseArgs 解析位置参数与 flags，未知 flag 报错', () => {
  assert.deepEqual(parseArgs(['policy.json', '--format', 'json', '--fail-on', 'medium']), {
    positionals: ['policy.json'],
    flags: { format: 'json', 'failOn': 'medium' }
  });
  assert.throws(() => parseArgs(['--unknown']));
});

test('M1-18 CLI 单文件 md 模式：宽泛策略退出 1，stdout 有 md，stderr 无错误', async () => {
  const dir = writeTempDir({ 'wide.json': JSON.stringify(WIDE) });
  const { io, state } = makeIo();
  const code = await run([path.join(dir, 'wide.json')], io);
  assert.equal(code, 1);
  assert.match(state.stdout, /\[high\]/);
  assert.equal(state.stderr, '');
});

test('M1-19 CLI --fail-on 三档退出码：high 仅 high 触发、medium 含 medium、low 全触发', async () => {
  const dir = writeTempDir({
    'mid.json': JSON.stringify({
      Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: 'arn:aws:s3:::qa/*' }]
    })
  });
  const file = path.join(dir, 'mid.json');
  for (const [failOn, expected] of [['high', 0], ['medium', 1], ['low', 1]]) {
    const { io, state } = makeIo();
    const code = await run([file, '--fail-on', failOn, '--format', 'json'], io);
    assert.equal(code, expected, `fail-on=${failOn}`);
    assert.equal(JSON.parse(state.stdout).findings.length > 0, true);
  }
});

test('M1-20 CLI 合规策略退出 0，stdout 有结构化结果', async () => {
  const dir = writeTempDir({ 'ok.json': JSON.stringify(COMPLIANT) });
  const { io, state } = makeIo();
  const code = await run([path.join(dir, 'ok.json'), '--format', 'json'], io);
  assert.equal(code, 0);
  assert.equal(JSON.parse(state.stdout).findings.length, 0);
});

test('M1-21 CLI 损坏 JSON 退出 2，stdout 为空，错误走 stderr', async () => {
  const dir = writeTempDir({ 'broken.json': '{ not json' });
  const { io, state } = makeIo();
  const code = await run([path.join(dir, 'broken.json')], io);
  assert.equal(code, 2);
  assert.equal(state.stdout, '');
  assert.match(state.stderr, /INVALID_JSON|JSON/);
});

test('M1-22 CLI 非 IAM 结构退出 2，提示缺 Statement', async () => {
  const dir = writeTempDir({ 'not-policy.json': '{"name":"demo"}' });
  const { io, state } = makeIo();
  const code = await run([path.join(dir, 'not-policy.json')], io);
  assert.equal(code, 2);
  assert.equal(state.stdout, '');
  assert.match(state.stderr, /Statement|IAM/);
});

test('M1-23 目录批量：单文件损坏不影响其余文件，failures 汇总上报', async () => {
  const dir = writeTempDir({
    'a-wide.json': JSON.stringify(WIDE),
    'b-broken.json': '{ broken',
    'c-compliant.json': JSON.stringify(COMPLIANT),
    'd-readme.txt': 'ignore me'
  });
  const { io, state } = makeIo();
  const code = await run([dir, '--format', 'json'], io);
  assert.equal(code, 1);
  const parsed = JSON.parse(state.stdout);
  assert.equal(parsed.files.length, 2);
  assert.equal(parsed.failures.length, 1);
  assert.match(parsed.failures[0].reason, /INVALID_JSON/);
  assert.equal(parsed.summary.failed, 1);
});

test('M1-24 目录全损坏：无命中但有失败退出 2', async () => {
  const dir = writeTempDir({ 'broken.json': '{ broken' });
  const { io, state } = makeIo();
  const code = await run([dir, '--format', 'json'], io);
  assert.equal(code, 2);
  const parsed = JSON.parse(state.stdout);
  assert.equal(parsed.failures.length, 1);
});

test('M1-25 rules --list 输出六条规则且退出 0', async () => {
  const { io, state } = makeIo();
  const code = await run(['rules', '--list'], io);
  assert.equal(code, 0);
  assert.equal(JSON.parse(state.stdout).count, 6);
});

test('M1-26 幂等：同一输入重复执行输出字节一致，源文件 mtime 不变', async () => {
  const dir = writeTempDir({ 'wide.json': JSON.stringify(WIDE) });
  const file = path.join(dir, 'wide.json');
  const before = fs.statSync(file).mtimeMs;
  const first = makeIo();
  const second = makeIo();
  await run([file, '--format', 'json'], first.io);
  await run([file, '--format', 'json'], second.io);
  assert.equal(first.state.stdout, second.state.stdout);
  assert.equal(fs.statSync(file).mtimeMs, before);
});
