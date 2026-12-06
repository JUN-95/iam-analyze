# 提示词：IAM 策略最小权限分析器

> 定位：值得投入 · 痛点大，需调用云 CLI 或理解权限模型，但无账号/付费依赖
> 用法：把本文件全文复制给 AI 编码代理（Claude Code / Copilot / WorkBuddy 等）作为首条指令。
> 配套技术设计见 `TECH.md`；本文件是可直接执行的任务书，不是概念介绍。

## 1. 角色与目标

你是资深 Node.js 工具链开发者。请按本任务书从零实现一个名为 `iam-analyze` 的本地小工具。

一句话目标：输入 IAM policy JSON，标出过宽权限并给出可执行的收紧建议，用于 AI 生成 IaC 的提交前审查。

## 2. 背景与痛点

- AI 生成 IaC 时，"能跑通"优先于"权限最小"，策略里 Action/Resource 通配符频出。
- 通配符在代码评审里不显眼，合入后一路带到生产。
- 云厂商的 Access Analyzer 要账号、要授权，本地开发阶段用不上。

## 3. 为什么值得自造

云厂商分析器需账号且偏运行时；本地静态策略文件审查工具少，且缺少"给建议"这一步。

## 4. 任务范围

### 4.1 必须实现（MVP）

1. 输入单个 policy JSON 或策略目录，批量分析
1. 规则：Resource:"*"、Action:"*"、服务级通配符（s3:*）、缺 Condition、Principal:"*"、NotAction/NotResource 组合
1. 严重度分级 high / medium / low，附具体 Statement 索引
1. 给出收紧建议：把 * 替换为具体资源占位符、补 Condition 模板
1. --fail-on high 控制退出码

### 4.2 明确不做

- 不调用 AWS API
- 不自动改写策略文件
- 不做账号级可达性分析
- 不判定策略是否"正确"，只标宽泛

## 5. 技术栈与硬约束

1. Node.js 18+，CommonJS，与 FormatHub 同构；零常驻服务，单条命令完成一个任务
1. 本地优先：不上传文件/配置/密钥；网络访问仅限用户显式指定的云 CLI
1. 编排而非重写：调用已有 CLI（terraform / aws / gcloud / k8s 工具），自身只做解析、判断、展示
1. Windows 兼容：路径一律 path.join / path.resolve；.bat/.cmd 用 shell 模式；禁用硬编码本机绝对路径
1. 依赖纪律：默认零新增依赖；确需引入须在 TECH.md 写明理由、许可证与审查结论，并精确锁定版本
1. 验证纪律：沿用 FormatHub 教训——"检测可用 ≠ 能跑"，任何外部命令必须真实样本实跑

## 6. 数据契约

| 结构 | 职责 | 字段 |
| --- | --- | --- |
| Statement | 一条策略语句 | sid, effect, action[], resource[], condition, principal, notAction, notResource |
| Finding | 一条问题 | rule, severity, statementIndex, path, suggestion |
| AuditReport | 整体结果 | file, findings[], counts{}, exitCode |

## 7. 接口契约

```text
iamaudit <policy.json|dir> --format md|json --fail-on high|medium|low
iamaudit rules --list
exit 0 = 低于阈值；exit 1 = 达到或超过阈值；exit 2 = 输入错误
```

## 8. 核心算法

1. 解析 JSON，兼容 Statement 为对象或数组两种形态
1. 逐条 Statement 跑规则：Action 含 "*" 或形如 "s3:*" → high/medium；Resource "*" → high
1. 有 Allow 但无 Condition 且含写动作 → medium；Principal "*" → high
1. NotAction/NotResource 存在时单独提示"黑名单语义，需人工确认"
1. 生成建议文本：按 action 前缀推断资源类型占位符（如 s3 → arn:aws:s3:::BUCKET_NAME/*）
1. 按 severity 排序，计算退出码

## 9. 失败模式与处置

每一条失败必须落到明确档位：拒绝（阻断并报错）、放行 + 标记（产出中显著标注）、汇总上报（统一报告列出）。

| 失败场景 | 处置动作 |
| --- | --- |
| JSON 语法错误 | 拒绝该文件，继续处理目录内其他文件，汇总上报 |
| 非 IAM policy 结构（缺 Statement） | 拒绝并提示 |
| Statement 为空数组 | 放行+标记 empty-policy |
| 未知 action 服务前缀 | 放行+标记 unknown-service，建议仍给出通用占位符 |

## 10. 安全边界

- 纯本地分析，不上传策略文件
- 报告中账号 ID 可配置掩码（--mask-account），默认开启
- 不输出策略外的任何云资源信息

## 11. 测试与验收

### 11.1 必须覆盖的用例

| 用例 | 预期 |
| --- | --- |
| Action:"*" + Resource:"*" | 两条 high 命中，建议含具体占位符 |
| 合规策略（具体 action/resource + Condition） | 无 finding，退出码 0 |
| s3:* 服务级通配符 | medium 命中 |
| NotAction 黑名单 | 标记需人工确认，不误判为 high |
| 目录中一个文件损坏 | 其余文件仍分析，损坏文件汇总上报 |

### 11.2 验收标准

1. 对一份真实 AI 生成的宽泛策略，命中全部已知通配符
1. 建议文本可直接复制修改使用
1. --fail-on 三档退出码均有测试

### 11.3 验证方式

- 单元测试：Node 内置 `node --test`，与 FormatHub 的 `test/*.test.js` 同构。
- 真实样本：至少一条基于真实输入（真实 `.env` / plan JSON / 日志等）的端到端用例；禁止只用自造的最小样本。
- 静态检查：`node --check` 全部源文件；新增依赖须 `npm audit` 无高危。
- 无证据不算完成：交付时给出命令 + 退出码 + 输出摘要。

## 12. 交付物清单

- `src/parse.js` — 解析 policy JSON，兼容单 Statement 与数组
- `src/rules.js` — 过宽权限规则集
- `src/suggest.js` — 基于动作与资源类型生成建议文本
- `src/report.js` — md / json 输出
- `test/iam-analyze.test.js` — 覆盖第 11.1 节全部用例
- `README.md` — 安装、命令示例、退出码、已知限制
- `TECH.md` 中"已知限制"逐条与本实现核对，不得宣称未实现的能力

## 13. 禁止事项

- 禁止把敏感值写进日志、stdout 或报告（除非用户显式传入 --show-values 并有警告）
- 禁止静默吞异常：每条失败必须有明确处置（拒绝 / 放行+标记 / 汇总上报）
- 禁止自动修改用户文件：写回必须显式参数 + 备份，默认只读
- 禁止臆测：信息不足时保持沉默并标注 unknown，不猜测语言、字段或资源类型
- 禁止过度设计：不为"未来可能"引入框架、插件机制或抽象层

## 14. 资料来源

- 本会话上一轮「云计算开发效率工具栈」与「自造小工具机会矩阵」结论（2026-12-01）
- FormatHub 项目约定：本地优先、零账号、检测可用 ≠ 能跑（真实样本实跑验收）
- 行业资料（外部检索，2026-12-01 访问，博客类来源仅作方向参考，非权威统计）：
-   - devhunt.org/free-alternatives：付费工具与开源替代对照
-   - ossalt.com/blog/open-source-devops-stack-complete-guide-2026：开源 DevOps 栈
-   - wpnews.pro/news/agentic-ai-security-starts-before-production：AI Agent 云访问调查摘要
-   - blog.nearsmarter.com/ai-infrastructure-debt-why-devops-teams-are-drowning-in-2026/：IaC 审查与成本治理数据
-   - techresolve.blog/2026/03/09/whats-your-biggest-pain-point-deploying-web-apps：环境变量漂移案例
-   - daily.dev/posts/why-it-worked-on-my-machine-still-happens-in-2026-wu83ivzac：环境漂移成本估算

## 15. 开始执行

1. 先按第 6、7 节冻结数据契约与接口，再写代码。
2. 按第 11.1 节先写失败用例（红灯），再实现（绿灯）。
3. 实现完成后按第 11.2 节逐条自检，并把命令与输出写进交付说明。
4. 若第 4.2 节"明确不做"中出现实现冲动，停下来向人类确认，不要自行扩大范围。
