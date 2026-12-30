# dsh-code-sandbox

> 所属套件：[DSH Evidence Sandbox](../README.md) · 配套预设：[实证模式](../presets/evidence-mode/README.md)

给 DeepSeek Harness（DSH）的「代码执行与沙箱验证」插件。为模型注册三个工具：`run_python`、`run_node`、`run_shell`。每次执行都发生在按会话隔离的 Windows AppContainer 中，而不是宿主工作目录或宿主 Shell。

## 能力

| 工具 | 作用 | 参数 |
| --- | --- | --- |
| `run_python` | 执行 Python 3 代码字符串或 `.py` 脚本 | `code` / `script` 二选一；可选 `args`、`inputFiles`、`timeoutMs` |
| `run_node` | 执行 JS/TS 代码字符串或 `.js/.mjs/.cjs/.ts/.mts/.cts` 脚本 | `code` / `script` 二选一；可选 `language`（`js`/`ts`）、`args`、`inputFiles`、`timeoutMs` |
| `run_shell` | 在沙箱工作区运行受限 Windows `cmd.exe` 命令 | `command`；可选 `inputFiles`、`timeoutMs` |

- `script` 与 `inputFiles` 都相对宿主当前工作目录，且必须位于该目录内；绝对路径、`..` 越界、符号链接/联接点会被拒绝。输入以复制方式进入会话沙箱，原宿主文件不会被运行中的代码直接读到或改写。
- `args` 是放在代码/脚本名后的命令行参数，全部以独立字符串传递。
- `run_node` 支持 Node 内置 TypeScript 类型剥离（`--experimental-transform-types`），不依赖宿主安装 `typescript` 包，也不支持需要额外配置的装饰器/路径别名等特性。
- 三个工具共享同一会话的私人工作区：前一次运行产生的文件，后一次工具调用可读写。新会话拥有新的隔离工作区。
- 产物留在沙箱中，不会自动写回宿主目录；`changedFiles` 返回新建/修改文件的相对路径，需要内容时可在后续沙箱调用里读取或通过 stdout 输出。

## 统一返回

三个工具都有 canonical JSON 输出 schema，模型看到的是格式化的 JSON：

```json
{
  "exitCode": 0,
  "stdout": "...",
  "stderr": "...",
  "durationMs": 123,
  "timedOut": false,
  "changedFiles": ["result.json"],
  "stdoutTruncated": false,
  "stderrTruncated": false,
  "aborted": false
}
```

- `exitCode`：进程退出码；非 0 即失败。
- `stdout` / `stderr`：UTF-8 捕获，默认各自最多 32 KiB；达到上限时追加 `...[output truncated]...`，对应 `*Truncated=true`。
- `timedOut`：超过期限、Job Object 强杀整棵进程树后为 `true`，`stderr` 带 `[sandbox] timedOut=true` 提示。
- `aborted`：调用方取消（`AbortSignal`）时为 `true`，同样终止进程树。
- `changedFiles`：按执行前后快照对比得到的变更列表（不包含内部临时 runner 文件）。

工具 `description` 和共享的 `TOOLS_SDK` 引导段都要求模型：遇到数值计算、统计分析、正则匹配、格式转换或代码正确性验证时必须先调用沙箱实测，不得仅凭直觉作答；`exitCode` 非 0 时要依据 `stderr` 分析、修改并重跑；超时结果不得当作完整通过。

## 隔离与安全边界

1. **Windows AppContainer**：每个 DSH Agent 会话创建一个私有 AppContainer SID 与自己的 `workspace/`、`tmp/`、`home/`。宿主用户与普通进程不能靠文件 ACL 进入该工作区；子进程的 AppContainer token 也没有宿主用户权限。
2. **默认拒绝文件访问**：只给私有会话目录和一份只读运行时副本授予当前包 SID 权限，并将可写目录标为 Low Integrity。`C:\Users\*`、`~/.ssh`、宿主工作目录、其他会话目录都不在可访问范围。`run_*` 的 `cwd` 永远是隔离工作区；宿主工作目录只用于宿主侧「解析并复制明确声明的输入」。
3. **输入路径校验**：宿主侧拒绝工作目录外路径、目录穿越、文件/目录符号链接；复制时防联接点逃逸；脚本与代码大小、参数数量、文件数量/总大小有限额（默认 100 MiB）。
4. **环境变量白名单**：子进程环境从空对象重新构造，只含 `SystemRoot`、`ComSpec`、必要 `PATH`、`TEMP/TMP`（指向会话沙箱内）、`HOME/USERPROFILE`（会话内）、区域设置等。`OPENAI_API_KEY`、DeepSeek/API Key、Token、SSH agent、云凭据、宿主 `HOME`、`NODE_OPTIONS` 等宿主变量一律不继承。`~/.ssh` 没有 ACL 授权，即使代码猜到路径也打不开。
5. **默认无网络**：不向 token 添加 `internetClient`/`privateNetworkClientServer` capability。实测默认联网失败（`EACCES`）。只有显式把插件配置 `allowNetwork` 设为 `true` 才会添加 `internetClient`（SID `S-1-15-3-1`）；这不等于完整的网络策略管理，建议仅在确有网络测试需求时启用。
6. **超时与进程树**：每次子进程放入独立 Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`），超时或取消时用 `TerminateJobObject` 强杀整棵树。超时默认 30 s，传入值被夹在 100–120000 ms；配置可进一步降低 `maxTimeoutMs`。
7. **输出有界**：native 侧与返回层都做 UTF-8 字节上限控制，避免海量日志撑爆内存或上下文。
8. **运行时副本**：Python 与 Node 从 DSH 自带/配置的 runtime 复制到插件私有目录，只读授权给 AppContainer；不会被授予宿主可执行目录或用户 profile 的访问权。首次运行每个 runtime 会复制一次并缓存。
9. **清理**：释放插件/会话时删除 AppContainer profile 与会话目录；扫描/删除树时不跟随符号链接。

边界说明：这是基于操作系统 token/ACL/Job Object 的进程沙箱，不是硬件虚拟机；安全性依赖 Windows AppContainer 与运行时的完整补丁级别。不要在插件中运行不受信任的内核驱动、虚拟机监控器，也不要在同一宿主上把 `runtimeRoot` 指向可被沙箱写入的目录。插件不提供把沙箱产物自动同步回宿主的功能，这是有意为之。

### `run_shell` 的已知限制

它是沙箱里的 `cmd.exe`，不是宿主 bash/PowerShell，也不是 POSIX 工具集。常用路径使用反斜杠；`type file` 可读取已知文件，`echo` 等基础命令可用。AppContainer 对盘符根目录没有遍历权限，因此部分依赖枚举/遍历 `C:\` 的工具或 `dir` 可能报 `Access is denied`；实测 `del` 也可能因权限限制失败。请以退出码和 `stderr` 为准，查看已知路径优先用 `type`，列目录/批量处理/文件删除请用 `run_python` 或 `run_node`。`run_shell` 的 PATH 含沙箱内 Python 与 Node。

## 配置

在 DSH profile 的 `cordis.patch.yml` 中覆盖 `code-sandbox` 行的 `config`（bundle 默认如下）：

```yaml
- id: code-sandbox
  config:
    allowNetwork: false
    # 可选：defaultTimeoutMs: 30000（100..120000）
    # 可选：maxTimeoutMs: 120000
    # 可选：maxOutputBytes: 32768（1024..4194304）
    # 可选：maxInputBytes: 104857600
    # 可选：dataDir: 'C:\sandbox-data'
    # 可选：runtimeRoot: 'C:\dsh-runtime\dependencies'
```

默认数据目录：`%LOCALAPPDATA%\dsh-code-sandbox`（会话在 `sessions/`，缓存 runtime 在 `runtime/`）。运行时来源优先 `DSH_CODE_SANDBOX_RUNTIME_DEPS`，否则 `~/.dsh/dsh-runtimes/dsh-primary-runtime/dependencies`，或配置 `runtimeRoot`（其下应有 `python/python.exe` 与 `node/bin/node.exe`，DSH Windows 自带运行时布局）。这使插件复用宿主自带的 Python/Node，而无需访问宿主 runtime 目录。

## 安装、加载与卸载

插件通过 DSH bundle 机制挂载：`package.json` 的 `dsh.bundle.patch` 指向 `cordis.patch.yml`，后者插入 `code-sandbox` 行并解析包 `dsh-code-sandbox`。通过 DSH 的插件管理器安装本目录，然后把 bundle 设为启用即可；插件配置变更或源码更新后需要重新应用对应 profile 的插件配置（DSH 会在加载时重建 bundle 层；如管理界面报告需重启，则重启 DSH 后生效）。每次实际工具调用都走正在运行的宿主进程，不依赖浏览器 HMR。

卸载：在 DSH 插件管理器移除/禁用本 bundle。优雅关闭时会释放本插件创建的所有 AppContainer profile 和会话目录。进程被强杀时可能残留 `DSHCodeSandbox.*` profile 与会话目录；请先确认没有活动的 DSH 会话，再用 Windows 自带工具手动清理对应残留项。

## 本地验证

```powershell
# 宿主自带 Node（项目本身无 npm 依赖）
& "$HOME\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe" --test tests/plugin.test.mjs tests/sandbox.test.mjs

# 可选：最小烟测（依次运行 Python、Node.js、cmd.exe）
& "$HOME\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe" scripts/smoke.mjs
```

测试覆盖：三项工具的注册/描述/输出 schema、Python 读取工作目录输入并统计、Node 读取 JSON 写结果文件、Shell 查看已生成文件并验证退出码、非零退出与 stderr、TypeScript、超时强杀及会话继续可用、环境变量不泄漏、AppContainer 读到宿主外部文件被拒、输入路径越界、默认禁网、stdout/stderr 截断、非法参数。

## 文件结构

- `index.js`：DSH 插件入口、三个 ToolDefinition、JSON Schema、渲染、自查引导文本。
- `src/sandbox.js`：会话管理、输入校验/复制、运行时缓存、参数校验、结果归一化、变更快照。
- `src/native.js`：Koffi 调用的 Win32 AppContainer/Job Object/进程创建实现。
- `cordis.patch.yml`：bundle 挂载层。
- `docs/code-sandbox.md`：本插件的完整说明。
- `examples/acceptance/`：手工验收用的样例输入与哨兵文件（不是自动化测试的依赖）。
- `presets/evidence-mode/`：配套的「实证模式」Agent 预设。
- `tests/`：插件与 native 集成测试。
- `scripts/smoke.mjs`：三种工具的最小烟测；`scripts/shell-diag.mjs`：`cmd.exe` 已知限制的诊断脚本（非运行时必需）。

## 故障语义

参数校验、宿主输入路径越界等前置错误会让该次工具调用返回结构化失败（由 DSH 包装成工具错误，消息以 `[code-sandbox]` 开头）；沙箱内程序自身失败则是一份正常返回、`exitCode != 0`、`stderr` 有原因的结果。超时也是正常结构化结果（`timedOut: true`）。无论哪种情况，模型都应依据提示修正后重新验证。
