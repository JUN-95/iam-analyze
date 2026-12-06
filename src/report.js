'use strict';

const SEVERITY_LABEL = { high: 'high', medium: 'medium', low: 'low' };

function countFindings(findings) {
  const counts = { high: 0, medium: 0, low: 0, total: findings.length };
  for (const finding of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, finding.severity)) {
      counts[finding.severity] += 1;
    }
  }
  return counts;
}

function emitJson(report) {
  // 目录批量报告保留 files/failures/summary 等字段；单文件报告固定契约字段。
  const payload = Array.isArray(report.files)
    ? {
        dir: report.dir,
        files: report.files,
        failures: report.failures,
        summary: report.summary,
        counts: report.counts,
        warnings: report.warnings,
        exitCode: report.exitCode
      }
    : {
        file: report.file,
        findings: report.findings,
        counts: report.counts,
        warnings: report.warnings,
        exitCode: report.exitCode
      };
  return JSON.stringify(payload, null, 2) + '\n';
}

function emitMd(report) {
  const lines = [];
  lines.push('## IAM 权限审计');
  lines.push('');
  lines.push(`- 文件：${report.file}`);
  lines.push(`- 统计：high ${report.counts.high} / medium ${report.counts.medium} / low ${report.counts.low}（共 ${report.counts.total} 条）`);
  if (report.warnings && report.warnings.length) {
    lines.push(`- 警告：${report.warnings.join('、')}`);
  }
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('未发现过宽权限。');
  } else {
    for (const finding of report.findings) {
      const label = SEVERITY_LABEL[finding.severity] || finding.severity;
      lines.push(`- [${label}] Statement[${finding.statementIndex}] ${finding.path} ${finding.rule} — 建议：${finding.suggestion}`);
    }
  }
  return lines.join('\n') + '\n';
}

module.exports = { emitMd, emitJson, countFindings };
