# 安全说明

`dsh-code-sandbox` 使用 Windows AppContainer、文件 ACL、环境变量白名单与 Job Object 隔离模型生成的代码。它面向**本地 Agent 的计算、文件处理与验证任务**，不是硬件虚拟机，也不是面向不受信任多租户的托管执行平台。

## 安全边界

- 当前只支持 Windows AppContainer；其他平台会拒绝创建沙箱会话。
- 沙箱工作目录按 DSH Agent 会话隔离。`inputFiles` 与 `script` 只允许宿主当前工作目录内的普通文件/目录，并拒绝绝对路径、目录穿越、符号链接或联接点逃逸。
- 宿主敏感环境变量不会传入沙箱；子进程环境从白名单重建。
- 默认不授予网络 capability。`allowNetwork: true` 会为沙箱 token 添加 `internetClient`，这不等同于精细的网络出口策略；仅在确有需要时启用。
- 超时与取消通过 Job Object 终止整棵进程树；输出在 native 与返回层均做有界截断。
- 安全性依赖 Windows、DSH、Node.js/Python 运行时与宿主机 Koffi 的补丁级别。不要运行不受信任的内核代码，也不要把 `runtimeRoot` 或 `dataDir` 指向沙箱可写入的目录。

完整的隔离设计与已知限制见 [docs/code-sandbox.md](docs/code-sandbox.md)。

## 报告问题

如果你发现可以突破上述边界的问题，请优先通过本仓库 GitHub 的 **Security → Report a vulnerability** 私密报告（若该功能不可用，请先只提交不含利用细节的说明以建立私密联系）。请不要在公开 issue 中粘贴可直接利用的 payload、真实密钥或个人数据。

报告时请附：DSH 版本、Windows 版本、Node.js 版本、最小复现步骤、实际结果与预期结果。不要包含真实 API Key、Token 或私有文件内容。
