'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { parsePolicy } = require('./parse');
const { listRules, analyze } = require('./rules');
const { emitMd, emitJson, countFindings } = require('./report');

const VALUE_FLAGS = new Set(['format', 'fail-on', 'mask-account']);
const BOOLEAN_FLAGS = new Set(['list', 'no-mask-account']);
const KEY_MAP = { 'fail-on': 'failOn', 'mask-account': 'maskAccount', 'no-mask-account': 'noMaskAccount' };

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }
    const rawKey = arg.slice(2);
    const key = KEY_MAP[rawKey] || rawKey;
    if (BOOLEAN_FLAGS.has(rawKey)) {
      flags[key] = true;
      continue;
    }
    if (!VALUE_FLAGS.has(rawKey)) {
      throw new Error(`未知参数 --${rawKey}`);
    }
    if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) {
      throw new Error(`--${rawKey} 缺少参数`);
    }
    flags[key] = argv[++i];
  }
  return { positionals, flags };
}

function safeReason(error) {
  return error && error.code ? error.code : 'ANALYSIS_FAILED';
}

function listJsonFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.toLowerCase().endsWith('.json'))
    .map((entry) => path.join(dir, entry.name))
    .sort();
}

function thresholdMet(findings, failOn) {
  const order = { high: 0, medium: 1, low: 2 };
  const threshold = order[failOn];
  return findings.some((f) => order[f.severity] <= threshold);
}

function auditFile(filePath, options) {
  const text = fs.readFileSync(filePath, 'utf8');
  const parsed = parsePolicy(text, { source: filePath });
  const result = analyze(parsed.statements, { maskAccount: options.maskAccount });
  const warnings = [...parsed.warnings, ...result.warnings];
  const findings = result.findings;
  const counts = countFindings(findings);
  const shouldFail = thresholdMet(findings, options.failOn);
  const report = {
    file: filePath,
    findings,
    counts,
    warnings: [...new Set(warnings)],
    exitCode: shouldFail ? 1 : 0
  };
  return { report, shouldFail };
}

function renderBatch(dir, files, failures, options) {
  const reports = files.map((f) => f.report);
  const allFindings = reports.flatMap((r) => r.findings);
  const counts = countFindings(allFindings);
  const withFindings = reports.filter((r) => r.findings.length > 0).length;
  const shouldFail = thresholdMet(allFindings, options.failOn);
  const aggregate = {
    dir,
    files: reports.map((r) => ({
      file: r.file,
      findings: r.findings,
      counts: r.counts,
      warnings: r.warnings,
      exitCode: r.exitCode
    })),
    failures,
    summary: {
      total: files.length,
      withFindings,
      failed: failures.length
    },
    counts,
    warnings: [...new Set(reports.flatMap((r) => r.warnings))],
    exitCode: shouldFail ? 1 : (failures.length ? 2 : 0)
  };
  return { aggregate, shouldFail };
}

async function run(argv, io, options = {}) {
  const out = io && io.out ? io.out : { write() {} };
  const err = io && io.err ? io.err : { write() {} };

  let positionals, flags;
  try {
    ({ positionals, flags } = parseArgs(argv));
  } catch (error) {
    err.write(`${error.message}\n`);
    return 2;
  }

  if (positionals[0] === 'rules') {
    if (!flags.list || positionals.length !== 1) {
      err.write('用法：iamaudit rules --list\n');
      return 2;
    }
    out.write(JSON.stringify(listRules(), null, 2) + '\n');
    return 0;
  }

  const format = flags.format || 'md';
  if (format !== 'md' && format !== 'json') {
    err.write(`--format 仅支持 md|json，收到 ${format}\n`);
    return 2;
  }

  const failOn = flags.failOn || 'high';
  if (!['high', 'medium', 'low'].includes(failOn)) {
    err.write(`--fail-on 仅支持 high|medium|low，收到 ${failOn}\n`);
    return 2;
  }

  if (flags.maskAccount !== undefined && !['true', 'false'].includes(String(flags.maskAccount))) {
    err.write('--mask-account 仅支持 true|false\n');
    return 2;
  }

  const maskAccount = flags.noMaskAccount ? false : (flags.maskAccount === undefined ? true : flags.maskAccount === 'true');
  const auditOptions = { failOn, maskAccount };

  if (positionals.length === 0) {
    err.write('缺少 policy 文件参数（或 rules --list）\n');
    return 2;
  }
  if (positionals.length > 1) {
    err.write(`参数过多：${positionals.slice(1).join(' ')}\n`);
    return 2;
  }

  const target = path.resolve(positionals[0]);
  let stat;
  try {
    stat = fs.statSync(target);
  } catch (error) {
    err.write('目标路径不存在\n');
    return 2;
  }

  if (stat.isDirectory()) {
    const files = [];
    const failures = [];
    for (const file of listJsonFiles(target)) {
      try {
        files.push(auditFile(file, auditOptions));
      } catch (error) {
        failures.push({ file, reason: safeReason(error) });
        if (error.code === 'INVALID_JSON' || error.code === 'NOT_IAM_POLICY') {
          err.write(`${path.basename(file)}: ${error.code}\n`);
        }
      }
    }
    const { aggregate, shouldFail } = renderBatch(target, files, failures, auditOptions);
    out.write(format === 'json' ? emitJson(aggregate) : emitMd(aggregate));
    return shouldFail ? 1 : (failures.length ? 2 : 0);
  }

  let audited;
  try {
    audited = auditFile(target, auditOptions);
  } catch (error) {
    err.write(`${error.code || 'ANALYSIS_FAILED'}: ${error.message}\n`);
    return 2;
  }
  out.write(format === 'json' ? emitJson(audited.report) : emitMd(audited.report));
  return audited.shouldFail ? 1 : 0;
}

module.exports = { run, parseArgs };
