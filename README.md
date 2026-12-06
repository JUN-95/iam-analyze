# iam-analyze · IAM 策略最小权限分析器

本地静态审查 IAM policy JSON，标出过宽权限并给出可复制的收紧建议，用于 AI 生成 IaC 的提交前审查。不调用 AWS API、不上传策略、不自动改写文件。

> 当前实现为 **M0 + M1**（PROMPT/TECH §2.1 五项 MVP 完整闭环）。规则是静态字符串/正则判定，不做账号级可达性分析。

## 1. 环境与安装

- Node.js 18+（已在 Node 22 验证）。
- 零运行时依赖，无需 `npm install`。
- 在本目录直接运行：

```bash
node bin/iamaudit.js <policy.json|dir> [options]
node bin/iamaudit.js rules --list
```

## 2. 命令

```text
iamaudit <policy.json|dir> --format md|json --fail-on high|medium|low [--no-mask-account]
iamaudit rules --list
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--format md\|json` | `md` | 人读报告或机器可读 JSON |
| `--fail-on high\|medium\|low` | `high` | 达到或超过该严重度时退出 1 |
| `--mask-account true\|false` | `true` | 建议中的 12 位账号 ID 用 `ACCOUNT_ID` 占位符 |
| `--no-mask-account` | 关闭 | 显式关闭掩码（建议仅在本地查看时使用） |

- stdout 只输出结构化结果；警告与错误走 stderr。
- 目录模式只枚举顶层 `.json` 普通文件，不递归；单文件失败记入 `failures` 并继续。

## 3. 规则集

| 规则 ID | 命中条件 | 严重度 |
| --- | --- | --- |
| `R-ACTION-ALL` | `Action: "*"` | high |
| `R-RESOURCE-ALL` | `Resource: "*"` | high |
| `R-PRINCIPAL-ALL` | `Principal: "*"`（含 `{AWS:"*"}`） | high |
| `R-ACTION-SERVICE-WILDCARD` | `Action` 形如 `s3:*` | medium |
| `R-NO-CONDITION-WRITE` | `Allow` + 缺 Condition + 含写动作 | medium |
| `R-BLACKLIST-SEMANTICS` | `NotAction` 或 `NotResource` 存在 | medium（需人工确认，不判 high） |

写动词按常见白名单判定；未知动词保守按"写动作"处理并标记 `unknown-service`，避免漏报。只读动作缺 Condition 不命中。

## 4. 数据契约

- `Statement`：`sid, effect, action[], resource[], condition, principal, notAction[], notResource[]`
- `Finding`：`rule, severity, statementIndex, path, suggestion`
- `AuditReport`（单文件）：`file, findings[], counts{}, warnings[], exitCode`
- 目录报告：`dir, files[], failures[], summary{}, counts{}, warnings[], exitCode`

真实 IAM 语法（`Sid`/`Effect`/`Action`、`Statement` 单对象或数组、标量或数组）由 `src/parse.js` 映射为内部契约。

## 5. 退出码

| 码 | 含义 |
| --- | --- |
| `0` | 低于阈值（或规则全清空） |
| `1` | 达到或超过 `--fail-on` 阈值；目录有命中优先返回 1 |
| `2` | 输入/环境错误（JSON 损坏、非 IAM 结构、参数错误）；目录无命中但有失败返回 2 |

## 6. 失败处置

| 场景 | 处置 |
| --- | --- |
| JSON 语法错误 | 拒绝该文件（单文件退出 2，目录记 `failures` 并继续），reason 只记错误码 |
| 缺 `Statement` / 非 IAM 结构 | 拒绝，退出 2 |
| `Statement` 为空数组或空对象 | 放行 + 标记 `empty-policy`，零 finding |
| 未知 action 服务前缀 | 放行 + 标记 `unknown-service`，建议给通用占位符 |
| 目录含子目录/未知扩展名 | 跳过（只枚举顶层 `.json`） |

## 7. 安全与隐私

- 纯本地分析，不上传、不联网、不调用任何云 API。
- 默认只读，不修改任何策略文件。
- `findings` 不含 policy 原文片段；`path` 是内部索引路径（如 `Statement[0].Action[1]`）。
- 账号 ID 默认掩码为 `ACCOUNT_ID`；`--no-mask-account` 需显式传入。
- 报告中的建议是占位符模板，需人工填入真实资源名。

## 8. 已知限制

- 静态分析无法判断策略在实际账号中的可达性。
- 建议是占位符模板，需人工填入真实资源名；不是自动改写。
- 不覆盖 SCP、Permission Boundary 等账号级控制。
- 写动词未知时保守按"写动作"处理，可能产生人工确认噪声。
- 目录模式不递归子目录。
- 本机 0 个真实 IAM policy 文件（7805 个候选配置扫描，见 `Plan/20`），规则命中验证使用合成样本，未声称在真实业务策略上验证。
- M2（与 agent-sandbox 共用规则集）与 M3（多云映射）未实现，无真实需求证据不提前做。

## 9. 验证

```bash
npm run check   # 6 个源文件语法检查
npm test        # node --test，39 条断言全绿
```

端到端实测：`Plan/21` §5 记录了真实本机 JSON 拒绝档位、合成宽泛策略命中、三档退出码、掩码、幂等与目录批量汇总的命令与退出码。
