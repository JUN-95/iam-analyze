'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

const { parsePolicy, normalizeStatement, asArray } = require('../src/parse');

function asRaw(overrides = {}) {
  return {
    Sid: 'Demo',
    Effect: 'Allow',
    Action: 's3:GetObject',
    Resource: 'arn:aws:s3:::qa-reports/*',
    ...overrides
  };
}

test('M0-01 导出面齐全且可被调用（骨架 phase 必然失败）', () => {
  assert.equal(typeof parsePolicy, 'function');
  assert.equal(typeof normalizeStatement, 'function');
  assert.equal(typeof asArray, 'function');
  assert.throws(() => parsePolicy('{}'), (error) => !/NOT_IMPLEMENTED/.test(error.message));
});

test('M0-02 asArray 把单字符串包成数组，数组原样返回，undefined 返回空数组', () => {
  assert.deepEqual(asArray('*'), ['*']);
  assert.deepEqual(asArray(['s3:GetObject', 's3:PutObject']), ['s3:GetObject', 's3:PutObject']);
  assert.deepEqual(asArray(undefined), []);
  assert.deepEqual(asArray(null), []);
});

test('M0-03 Statement 单对象形态归一为数组，字段名映射为小写契约', () => {
  const result = parsePolicy(JSON.stringify({
    Version: '2012-10-17',
    Statement: asRaw()
  }), { source: 'single.json' });

  assert.equal(result.statements.length, 1);
  const stmt = result.statements[0];
  assert.equal(stmt.sid, 'Demo');
  assert.equal(stmt.effect, 'Allow');
  assert.deepEqual(stmt.action, ['s3:GetObject']);
  assert.deepEqual(stmt.resource, ['arn:aws:s3:::qa-reports/*']);
  assert.equal(stmt.condition, null);
  assert.equal(result.source, 'single.json');
});

test('M0-04 Statement 数组形态保留索引顺序，索引从 0 开始', () => {
  const result = parsePolicy(JSON.stringify({
    Version: '2012-10-17',
    Statement: [
      asRaw({ Sid: 'First', Action: 's3:GetObject' }),
      asRaw({ Sid: 'Second', Action: ['s3:PutObject', 's3:DeleteObject'] })
    ]
  }), { source: 'array.json' });

  assert.equal(result.statements.length, 2);
  assert.equal(result.statements[0].sid, 'First');
  assert.equal(result.statements[1].sid, 'Second');
  assert.deepEqual(result.statements[1].action, ['s3:PutObject', 's3:DeleteObject']);
});

test('M0-05 Action/Resource/NotAction/NotResource 标量统一为数组', () => {
  const result = parsePolicy(JSON.stringify({
    Statement: [asRaw({
      NotAction: 's3:DeleteBucket',
      NotResource: 'arn:aws:s3:::secret/*'
    })]
  }), { source: 'scalars.json' });

  const stmt = result.statements[0];
  assert.deepEqual(stmt.notAction, ['s3:DeleteBucket']);
  assert.deepEqual(stmt.notResource, ['arn:aws:s3:::secret/*']);
});

test('M0-06 Principal 对象形态按 AWS 键展开为数组，不出现 [object Object]', () => {
  const result = parsePolicy(JSON.stringify({
    Statement: [asRaw({ Principal: { AWS: 'arn:aws:iam::123456789012:role/app' } })]
  }), { source: 'principal-object.json' });

  const stmt = result.statements[0];
  assert.deepEqual(stmt.principal, ['arn:aws:iam::123456789012:role/app']);
  assert.ok(!stmt.principal.some((p) => String(p).includes('[object Object]')));
});

test('M0-07 Principal:\"*\" 保留为通配符数组', () => {
  const result = parsePolicy(JSON.stringify({
    Statement: [asRaw({ Principal: '*' })]
  }), { source: 'principal-star.json' });
  assert.deepEqual(result.statements[0].principal, ['*']);
});

test('M0-08 Condition 原样保留嵌套对象，不解析语义', () => {
  const condition = { StringEquals: { 'aws:PrincipalTag/team': 'qa' } };
  const result = parsePolicy(JSON.stringify({
    Statement: [asRaw({ Condition: condition })]
  }), { source: 'condition.json' });
  assert.deepEqual(result.statements[0].condition, condition);
});

test('M0-09 损坏 JSON 抛错且错误码为 INVALID_JSON，不回显原文', () => {
  assert.throws(() => parsePolicy('{ not json', { source: 'broken.json' }), (error) => {
    assert.equal(error.code, 'INVALID_JSON');
    assert.ok(!error.message.includes('not json'));
    return true;
  });
});

test('M0-10 缺 Statement 的非 IAM JSON 抛错且错误码为 NOT_IAM_POLICY', () => {
  assert.throws(() => parsePolicy('{"name":"demo","version":"1.0"}', { source: 'pkg.json' }), (error) => {
    assert.equal(error.code, 'NOT_IAM_POLICY');
    return true;
  });
});

test('M0-11 Statement 为空数组时放行并标记 empty-policy，零 finding', () => {
  const result = parsePolicy(JSON.stringify({ Statement: [] }), { source: 'empty.json' });
  assert.equal(result.statements.length, 0);
  assert.ok(result.warnings.includes('empty-policy'));
});

test('M0-12 Statement 为空对象时放行并标记 empty-policy', () => {
  const result = parsePolicy(JSON.stringify({ Statement: {} }), { source: 'empty-object.json' });
  assert.equal(result.statements.length, 0);
  assert.ok(result.warnings.includes('empty-policy'));
});

test('M0-13 normalizeStatement 对未知字段保持沉默并标记 unknown-service', () => {
  const stmt = normalizeStatement(asRaw({ Action: ['weirdsvc:DoThing'] }), 0);
  assert.deepEqual(stmt.action, ['weirdsvc:DoThing']);
  assert.ok(stmt.warnings.some((w) => w.startsWith('unknown-service:')));
});
