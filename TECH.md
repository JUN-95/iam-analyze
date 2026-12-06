# 技术设计：IAM 策略最小权限分析器

> 定位：值得投入 · 痛点大，需调用云 CLI 或理解权限模型，但无账号/付费依赖
> 文档类型：技术设计文档 · 读者：开发者与维护者 · 语言：中文
> 提示词版本见 `PROMPT.md`。本文描述"怎么设计与验证"，提示词描述"让 AI 怎么实现"。

## 1. 概述

### 1.1 一句话目标

输入 IAM policy JSON，标出过宽权限并给出可执行的收紧建议，用于 AI 生成 IaC 的提交前审查。

### 1.2 痛点

- AI 生成 IaC 时，"能跑通"优先于"权限最小"，策略里 Action/Resource 通配符频出。
- 通配符在代码评审里不显眼，合入后一路带到生产。
- 云厂商的 Access Analyzer 要账号、要授权，本地开发阶段用不上。

### 1.3 差异化来源

云厂商分析器需账号且偏运行时；本地静态策略文件审查工具少，且缺少"给建议"这一步。

## 2. 需求边界

### 2.1 必须实现（MVP）

1. 输入单个 policy JSON 或策略目录，批量分析
1. 规则：Resource:"*"、Action:"*"、服务级通配符（s3:*）、缺 Condition、Principal:"*"、NotAction/NotResource 组合
1. 严重度分级 high / medium / low，附具体 Statement 索引
1. 给出收紧建议：把 * 替换为具体资源占位符、补 Condition 模板
1. --fail-on high 控制退出码

### 2.2 非目标（明确不做）

- 不调用 AWS API
- 不自动改写策略文件
- 不做账号级可达性分析
- 不判定策略是否"正确"，只标宽泛

边界判定原则：任何写操作、联网上传、自动安装、自动执行生成物，都不在 MVP 内；需要时另立任务并先过安全确认。

## 3. 架构与模块

| 模块 | 职责 |
| --- | --- |
| src/parse.js | 解析 policy JSON，兼容单 Statement 与数组 |
| src/rules.js | 过宽权限规则集 |
| src/suggest.js | 基于动作与资源类型生成建议文本 |
| src/report.js | md / json 输出 |

架构约束：与 FormatHub 同构（Node.js 18+ / CommonJS / 单命令单任务）；模块之间只通过第 4 节的数据结构传递，不共享隐式全局状态。

## 4. 数据模型

| 结构 | 职责 | 字段 |
| --- | --- | --- |
| Statement | 一条策略语句 | sid, effect, action[], resource[], condition, principal, notAction, notResource |
| Finding | 一条问题 | rule, severity, statementIndex, path, suggestion |
| AuditReport | 整体结果 | file, findings[], counts{}, exitCode |

字段约定：
- 时间统一用 ISO 8601 字符串，带时区偏移；内部计算用 UTC。
- 路径统一用绝对路径字符串，由 `path.resolve` 生成，禁止拼接硬编码盘符。
- 任何可能含敏感值的字段都标记为 sensitive，渲染层负责遮蔽（见第 8 节）。

## 5. 接口设计

```text
iamaudit <policy.json|dir> --format md|json --fail-on high|medium|low
iamaudit rules --list
exit 0 = 低于阈值；exit 1 = 达到或超过阈值；exit 2 = 输入错误
```

接口纪律：
- 退出码语义固定：0 成功、1 有命中/有违规、2 输入或环境错误。
- stdout 只输出结构化结果；警告、进度、人工审批提示一律走 stderr。
- 支持 `--format json` 的机器可读输出，字段与第 4 节一致。

## 6. 关键算法

1. 解析 JSON，兼容 Statement 为对象或数组两种形态
1. 逐条 Statement 跑规则：Action 含 "*" 或形如 "s3:*" → high/medium；Resource "*" → high
1. 有 Allow 但无 Condition 且含写动作 → medium；Principal "*" → high
1. NotAction/NotResource 存在时单独提示"黑名单语义，需人工确认"
1. 生成建议文本：按 action 前缀推断资源类型占位符（如 s3 → arn:aws:s3:::BUCKET_NAME/*）
1. 按 severity 排序，计算退出码

算法纪律：不臆测缺失信息；信息不足时返回 unknown 并在报告中标注，禁止用默认值静默填充后当作事实。

## 7. 失败模式与处置

| 失败场景 | 处置档位与动作 |
| --- | --- |
| JSON 语法错误 | 拒绝该文件，继续处理目录内其他文件，汇总上报 |
| 非 IAM policy 结构（缺 Statement） | 拒绝并提示 |
| Statement 为空数组 | 放行+标记 empty-policy |
| 未知 action 服务前缀 | 放行+标记 unknown-service，建议仍给出通用占位符 |

档位定义：
- **拒绝**：阻断当前项并报错，不产出部分结果（用于语法错误、缺依赖、非法输入）。
- **放行 + 标记**：继续产出，但结果中显著标注，供下游消费（用于缺字段、超时、未知类型）。
- **汇总上报**：在报告末尾统一列出，不逐条中断流程（用于批量处理中的局部失败）。

禁止：整批因单条失败静默中止；全部降级为警告而无"拒绝"档。

## 8. 安全与隐私

- 纯本地分析，不上传策略文件
- 报告中账号 ID 可配置掩码（--mask-account），默认开启
- 不输出策略外的任何云资源信息

威胁面小结：本工具处理的文件/日志/配置可能含凭据；主要风险是"输出侧泄露"与"越权写操作"。缓解手段是默认只读、默认掩码、写操作显式授权与二次确认。

## 9. 测试策略

### 9.1 必测用例

| 用例 | 预期 |
| --- | --- |
| Action:"*" + Resource:"*" | 两条 high 命中，建议含具体占位符 |
| 合规策略（具体 action/resource + Condition） | 无 finding，退出码 0 |
| s3:* 服务级通配符 | medium 命中 |
| NotAction 黑名单 | 标记需人工确认，不误判为 high |
| 目录中一个文件损坏 | 其余文件仍分析，损坏文件汇总上报 |

### 9.2 分层验证

1. 单元测试：纯函数（解析、归一、规则判定、渲染）用 `node --test` 覆盖正常态与异常态。
2. 集成测试：真实输入文件 → 命令执行 → 退出码与输出断言。
3. 边界/反例：至少一条"看起来像命中但不该命中"的反例，防止规则过宽。
4. 幂等：写回类命令重复执行结果一致；只读类命令重复执行输出一致。
5. 全量回归：与 FormatHub 同仓库时须跑 `npm test` 与 `npm run check`，确认无新增失败。

## 10. 路线图

| 阶段 | 范围 |
| --- | --- |
| M0 | 单文件 + Action/Resource 通配符规则 |
| M1 | 目录批量 + 建议生成 + md/json |
| M2 | 与 agent-sandbox 共用规则集，生成时即校验 |
| M3 | 多云厂商策略映射（仅在确有需求时） |

M0 是可验证最小闭环；后续阶段必须在前一阶段有真实使用证据后才启动。插件化、多厂商扩展等"未来可能"不得提前实现。

## 11. 已知限制

- 静态分析无法判断策略在实际账号中的可达性
- 建议是占位符模板，需人工填入真实资源名
- 不覆盖 SCP、Permission Boundary 等账号级控制

限制必须在 README 中逐条披露，禁止在 UI 或输出中宣称未实现的能力。

## 12. 资料来源

- 本会话上一轮「云计算开发效率工具栈」与「自造小工具机会矩阵」结论（2026-12-01）
- FormatHub 项目约定：本地优先、零账号、检测可用 ≠ 能跑（真实样本实跑验收）
- 行业资料（外部检索，2026-12-01 访问，博客类来源仅作方向参考，非权威统计）：
-   - devhunt.org/free-alternatives：付费工具与开源替代对照
-   - ossalt.com/blog/open-source-devops-stack-complete-guide-2026：开源 DevOps 栈
-   - wpnews.pro/news/agentic-ai-security-starts-before-production：AI Agent 云访问调查摘要
-   - blog.nearsmarter.com/ai-infrastructure-debt-why-devops-teams-are-drowning-in-2026/：IaC 审查与成本治理数据
-   - techresolve.blog/2026/03/09/whats-your-biggest-pain-point-deploying-web-apps：环境变量漂移案例
-   - daily.dev/posts/why-it-worked-on-my-machine-still-happens-in-2026-wu83ivzac：环境漂移成本估算

资料性质声明：行业调查与博客数据仅用于说明痛点方向与优先级，不作为本工具功能正确性的依据；本设计的所有功能判据以第 2、6、7、9 节为准。
