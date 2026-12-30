# DSH Evidence Sandbox

**给 DeepSeek Harness（DSH）的代码执行与沙箱验证套件：让模型先在隔离环境中跑出结果，再回答你。**

本仓库包含一个 Windows 原生沙箱插件和一个配套的 Agent 预设：

| 组件 | 位置 | 作用 |
| --- | --- | --- |
| `dsh-code-sandbox` | 仓库根目录 | 向模型注册 `run_python`、`run_node`、`run_shell`，在按会话隔离的 Windows AppContainer 中执行 Python、Node.js 与受限 `cmd.exe` 命令 |
| 实证模式（`evidence`） | [`presets/evidence-mode/`](presets/evidence-mode/README.md) | Agent 预设：涉及计算、逻辑验证、代码或脚本方案时，强制先实测再作答，并在回复末尾附上真实验证依据 |

当前验证基线：Windows · DeepSeek Harness `0.3.0-rc.4` · Node.js `>= 22`。

## 它解决什么问题

- **不靠直觉下结论**：工具 `description` 和共享引导规则明确要求，数值计算、统计分析、正则匹配、格式转换和代码正确性验证必须先调用沙箱实测；`exitCode !== 0` 时须根据 `stderr` 修正并重跑。
- **不只是一个临时目录**：每次执行使用私有 AppContainer SID、按会话隔离的工作区和 Job Object，默认断网、清理环境变量、限制超时与输出长度。
- **结果可复核**：三个工具统一返回 `exitCode`、`stdout`、`stderr`、`durationMs`、`timedOut`、`changedFiles`，以及截断/取消标记。
- **把规则变成预设**：「实证模式」把“先实测、再回答、附验证依据”写进 Agent 的系统提示，适用于 CMD 计算、代码审查、脚本方案等场景。

## 工作方式

```mermaid
flowchart TB
    U[用户任务] --> M[模型 / Agent]
    M --> P[实证模式预设<br/>先实测、后作答]
    P --> M
    M --> T[run_python · run_node · run_shell]
    T --> S[dsh-code-sandbox]
    S --> A[Windows AppContainer<br/>每会话 SID + 私有工作区]
    S --> J[Job Object<br/>超时 / 取消时强杀进程树]
    S --> R[只读运行时副本<br/>Python / Node.js]
    A --> W[(会话工作区<br/>产物留在沙箱内)]
```

沙箱内的代码看不到宿主 Shell、宿主环境变量或宿主工作目录。宿主只负责校验并把当前工作目录内显式声明的 `script` / `inputFiles` **复制**到沙箱；三工具共享同一会话的沙箱工作区，新会话会得到全新的工作区。

## 工具与返回格式

| 工具 | 用途 | 主要参数 |
| --- | --- | --- |
| `run_python` | 执行 Python 3 代码或 `.py` 脚本 | `code` / `script` 二选一；可选 `args`、`inputFiles`、`timeoutMs` |
| `run_node` | 执行 JavaScript / TypeScript 代码或脚本 | `code` / `script` 二选一；可选 `language`（`js` / `ts`）、`args`、`inputFiles`、`timeoutMs` |
| `run_shell` | 在沙箱工作区运行受限 Windows `cmd.exe` 命令 | `command`；可选 `inputFiles`、`timeoutMs` |

统一的结构化结果示例：

```json
{
  "exitCode": 0,
  "stdout": "{\"count\": 5, \"mean\": 12.9}\n",
  "stderr": "",
  "durationMs": 120,
  "timedOut": false,
  "changedFiles": ["summary.json"]
}
```

实际结果还包含 `stdoutTruncated`、`stderrTruncated`、`aborted`。参数错误、越界路径等前置错误会以 `[code-sandbox]` 工具错误返回；程序自身失败则表现为 `exitCode !== 0` 和 `stderr`；超时表现为 `timedOut: true`，模型应修正后重跑，不能把失败或超时当作验证通过。

## 快速开始

前提：Windows、可用的 DSH 安装，以及 DSH 自带的 Python / Node.js 运行时（或通过配置提供等效运行时）。插件本身没有 npm 依赖，运行时使用的 Koffi 由 DSH 宿主提供。

```powershell
git clone https://github.com/xuxi-jinlin/dsh-evidence-sandbox.git
```

1. 在 DSH 的插件管理器中以本地目录方式安装代码沙箱插件：选择刚克隆的仓库**根目录**。
2. 如需「实证模式」，再以本地目录方式安装 [`presets/evidence-mode/`](presets/evidence-mode/README.md)，并确保代码沙箱 bundle 也处于启用状态。
3. 应用 profile 的插件配置；如管理界面提示需要重启，则重启 DSH 后生效。之后新建（或切换）Agent 会话，选择「实证模式」即可。

只想获得沙箱工具时，只安装第一步即可；不选择「实证模式」预设的普通对话不会继承它的强制验证提示。

### 试一试

安装后在 DSH 中选择「实证模式」，可以让它处理类似任务：

> 读取 `numbers.csv`，用加权平均计算这组数据的中心值，并断言权重之和。必须实际运行后给出结果，末尾附验证依据。

也可以附上仓库中的 [`examples/acceptance/`](examples/acceptance/README.md) 作为手工验收样例（其中的 `host-only-secret.txt` 是明确标注的假哨兵，用来验证没有显式传入的宿主文件不会被沙箱读到）。

## 验证

本次发布前在 Windows + DSH `0.3.0-rc.4` 环境中使用 DSH 自带 Node.js 运行：

```powershell
& "$HOME\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe" --test tests/plugin.test.mjs tests/sandbox.test.mjs
& "$HOME\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe" scripts/smoke.mjs
```

- 13 项测试全部通过（0 失败）。
- `scripts/smoke.mjs` 的 Python、Node.js、Shell 三项调用均返回 `exitCode: 0`，`stderr` 为空。
- 自动化测试覆盖：工具注册与 schema、自查引导文本、Python 统计、Node.js 读写 JSON、Shell 查看产物、非零退出与 `stderr`、TypeScript 类型剥离、超时强杀后恢复、宿主秘密环境变量不泄漏、宿主外部文件读取被拒、越界/符号链接输入被拒、默认禁网、输出截断、非法参数拒绝。

详细设计、配置和完整安全边界见 **[代码沙箱插件文档](docs/code-sandbox.md)**；预设的规则、组成和格式示例见 **[实证模式说明](presets/evidence-mode/README.md)**。

## 安全边界速览

- **文件**：每个 DSH Agent 会话对应私有 AppContainer SID，只能访问插件为该会话授权的私有目录和只读运行时副本；不会授权宿主工作目录、用户 profile 或其他会话目录。
- **路径**：`script` / `inputFiles` 只解析宿主当前工作区内路径，拒绝绝对路径、`..` 越界、符号链接和联接点逃逸；宿主输入以复制方式进入沙箱。
- **环境变量**：子进程环境变量采用白名单重建，不继承 API Key、Token、SSH Agent、云凭据等宿主变量。
- **网络**：默认不添加任何网络 capability；仅显式设置 `allowNetwork: true` 才添加 `internetClient`。
- **超时与输出**：默认超时 30 秒，可在 100–120000 ms 范围内调整；超时或取消时用 Job Object 强杀整棵进程树。`stdout` / `stderr` 各自有字节上限（默认 32 KiB）。
- **清理**：正常释放时删除会话目录和 AppContainer profile。

> **重要**：这是基于 Windows AppContainer、文件 ACL 和 Job Object 的进程沙箱，**不是硬件虚拟机**。它旨在为本地 Agent 提供可行的隔离执行与验证环境，不应被当作运行恶意内核代码或不受信任的多租户工作负载的唯一防线。安全性依赖系统、DSH 和运行时的补丁级别。

完整说明（包括 `allowNetwork` 的边界、数据目录与运行时位置）见 [docs/code-sandbox.md](docs/code-sandbox.md)。

## 配置速览

在 DSH profile 的 `cordis.patch.yml` 中覆盖 `code-sandbox` 的 `config`：

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `allowNetwork` | `false` | 设为 `true` 时为沙箱 token 添加 `internetClient` capability |
| `defaultTimeoutMs` | `30000` | 默认单次执行超时（ms） |
| `maxTimeoutMs` | `120000` | `timeoutMs` 的硬上限（ms） |
| `maxOutputBytes` | `32768` | 输出字节上限 |
| `maxInputBytes` | `104857600` | `inputFiles` 总大小上限（100 MiB） |
| `dataDir` | `%LOCALAPPDATA%\dsh-code-sandbox` | 会话与运行时缓存目录 |
| `runtimeRoot` | 自动发现 | 自定义 `dependencies` 根目录；优先读取 `DSH_CODE_SANDBOX_RUNTIME_DEPS` |

## 已知限制

- **仅支持 Windows**：依赖 AppContainer；当前 Linux/macOS 不使用降级沙箱。
- **`run_shell` 是受限的 `cmd.exe`**：不是 bash/PowerShell，也不是 POSIX 工具集。由于 AppContainer 对盘符根目录的遍历限制，`dir` 等命令可能报 `Access is denied`；查看已知文件请用 `type`，列目录、批量处理或删除文件建议用 `run_python` / `run_node`。
- **沙箱产物不会自动同步回宿主**：只能通过 `changedFiles` 发现并通过后续沙箱调用读取；这是有意的隔离边界。
- **TypeScript 支持限于 Node.js 内置类型剥离**：支持常见类型注解，但不运行完整的 TypeScript 编译器，装饰器、路径别名等需要额外配置的特性不保证可用。
- **预设约束依赖模型遵守提示词，并用实际输出作证**：如果工具不可用或已超时/截断，应如实说明，不能把未验证的内容宣称为已验证。

## 仓库结构

```text
.
├─ README.md                      # 套件总览（本文件）
├─ docs/code-sandbox.md           # 沙箱插件完整文档
├─ index.js                       # DSH 插件入口、工具定义与自查引导
├─ src/                           # 会话管理、输入校验、AppContainer / Job Object 原生实现
├─ tests/                         # 单元测试与 Windows 沙箱集成测试
├─ scripts/                       # smoke 与 shell 诊断脚本
├─ examples/acceptance/           # 手工验收输入与假哨兵
├─ presets/evidence-mode/         # 「实证模式」Agent 预设及说明
├─ package.json / cordis.patch.yml
├─ SECURITY.md
└─ LICENSE
```

## 许可

[MIT](LICENSE) © 2026 xuxi-jinlin
