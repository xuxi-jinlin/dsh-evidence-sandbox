/**
 * DSH tools for running Python, Node.js and restricted shell commands inside a
 * per-session Windows AppContainer. The host workspace is never the cwd: only
 * explicit inputFiles/script inputs are copied into the disposable sandbox.
 */
import { CodeSandbox } from './src/sandbox.js'

export const name = 'code-sandbox'
export const inject = ['tools', 'workingDirectory']

const SELF_CHECK_RULE = [
  '自查闭环（强制）：遇到数值计算、统计分析、正则匹配、格式转换或代码正确性验证时，必须先调用本沙箱工具实测，根据实际输出作答，禁止仅凭直觉或心算下结论。',
  '如果 exitCode !== 0，必须根据 stderr 分析原因、修改代码或输入后重新执行，直到验证通过；不要把失败运行说成通过。',
  '如果 timedOut === true，进程树已被强制终止，结果不完整；应缩小任务/输入或合理调整 timeoutMs 后重试。',
  '若 changedFiles 含预期产物，请再用 run_shell 或脚本验证产物。结果中的 stdout/stderr 可能被截断（见 stdoutTruncated/stderrTruncated）。',
].join('\n')

const OUTPUT_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['exitCode', 'stdout', 'stderr', 'durationMs', 'timedOut', 'changedFiles', 'stdoutTruncated', 'stderrTruncated', 'aborted'],
  properties: {
    exitCode: { type: 'integer', description: 'Process exit code; non-zero means the run failed.' },
    stdout: { type: 'string', description: 'Captured standard output (bounded, UTF-8).' },
    stderr: { type: 'string', description: 'Captured standard error (bounded, UTF-8).' },
    durationMs: { type: 'integer', description: 'Wall-clock duration in milliseconds.' },
    timedOut: { type: 'boolean', description: 'True when the time limit was exceeded and the process tree was force-terminated.' },
    changedFiles: { type: 'array', items: { type: 'string' }, description: 'Files created or modified in the sandbox workspace, as workspace-relative POSIX paths.' },
    stdoutTruncated: { type: 'boolean', description: 'True when stdout hit the output cap.' },
    stderrTruncated: { type: 'boolean', description: 'True when stderr hit the output cap.' },
    aborted: { type: 'boolean', description: 'True when the caller cancelled execution.' },
  },
}

const COMMON_PROPERTIES = {
  inputFiles: {
    type: 'array',
    items: { type: 'string' },
    description: 'Optional workspace-relative files or directories from the host working directory to copy into the sandbox before running. Absolute paths and symlinks are rejected.',
  },
  timeoutMs: {
    type: 'integer',
    description: 'Optional timeout in milliseconds. Default 30000; runtime clamps it to 100..120000. On timeout the process tree is force-terminated and timedOut=true.',
  },
}

const GUIDANCE = {
  section: 'tool:code-sandbox',
  order: 'TOOLS_SDK',
  text: `## 代码执行与沙箱验证（run_python / run_node / run_shell）
${SELF_CHECK_RULE}
三个工具共享按会话隔离的工作区；仅 inputFiles 和 script 指明的宿主工作目录文件会复制进去。用 changedFiles 发现新产物，用 inputFiles 带入输入。run_shell 仅在沙箱工作区运行，不是宿主 Shell；默认无外网，宿主密钥环境变量不会传入。`,
  retirement: '代码沙箱工具当前不可用；若仍需实测验证，请检查 code-sandbox 插件是否已启用。',
}

function textRenderer(_args, value) {
  return [{ type: 'text', text: JSON.stringify(value, null, 2) }]
}

function schemaWith(properties, required) {
  return { type: 'object', additionalProperties: false, properties, required }
}

function createDefinitions(sandbox, workingDirectory) {
  const description = (specific) => `${specific}\n\n${SELF_CHECK_RULE}`

  const run = async (kind, args, exec) => {
    try {
      // The host working directory is the only source of input files. We only
      // resolve it here; the sandbox itself copies allow-listed inputs and runs
      // in its private per-session workspace.
      const hostRootPromise = Promise.resolve().then(() => workingDirectory.ensure(exec.agent, exec.signal))
      return await sandbox.run(kind, args, exec, hostRootPromise)
    } catch (error) {
      if (error instanceof Error) throw error
      throw new Error(`[code-sandbox] ${String(error)}`)
    }
  }

  const definitions = [
    {
      name: 'run_python',
      description: description('在隔离沙箱中用 Python 3 执行 code 字符串，或用 script 执行宿主工作目录内的 .py 脚本。可带 args 和 inputFiles；文件产物在会话沙箱工作区内，通过 changedFiles 返回。适合数值计算、数据分析、文件处理与算法验证。运行环境是离线 AppContainer，仅可访问自己的会话工作区与只读运行时；不是宿主 Python 环境。必须恰好提供 code 或 script 之一。'),
      parameters: schemaWith({
        ...COMMON_PROPERTIES,
        code: { type: 'string', description: 'Python source code to execute. Provide exactly one of code or script.' },
        script: { type: 'string', description: 'Workspace-relative path to a .py file in the host working directory. It is copied into the sandbox and executed there.' },
        args: { type: 'array', items: { type: 'string' }, description: 'Optional command-line arguments placed after the source/script name.' },
      }, []),
      output: { schema: OUTPUT_SCHEMA, render: textRenderer },
      guidance: GUIDANCE,
      execute: (args, exec) => run('python', args, exec),
    },
    {
      name: 'run_node',
      description: description('在隔离沙箱中用 Node.js 执行 code（language="js" 默认，或 "ts" 使用 Node 内置类型剥离）或用 script 执行宿主工作目录内的 JS/TS 文件（.js/.mjs/.cjs/.ts/.mts/.cts）。可带 args、inputFiles；适合 JSON/文件处理与自查。使用相对 import/require 时先通过 inputFiles 带入依赖；沙箱没有宿主环境变量且默认无外网。必须恰好提供 code 或 script 之一。'),
      parameters: schemaWith({
        ...COMMON_PROPERTIES,
        code: { type: 'string', description: 'JavaScript or TypeScript source to execute. Provide exactly one of code or script.' },
        script: { type: 'string', description: 'Workspace-relative path to a JS/TS file in the host working directory. It is copied into the sandbox and executed there.' },
        language: { type: 'string', enum: ['js', 'ts'], description: 'Inline code language (default js). Ignored for script files, whose extension selects the mode.' },
        args: { type: 'array', items: { type: 'string' }, description: 'Optional command-line arguments placed after the source/script name.' },
      }, []),
      output: { schema: OUTPUT_SCHEMA, render: textRenderer },
      guidance: GUIDANCE,
      execute: (args, exec) => run('node', args, exec),
    },
    {
      name: 'run_shell',
      description: description('在隔离沙箱工作区内运行受限的 Windows cmd.exe Shell 命令（command 为必填字符串）。可带 inputFiles；适合在沙箱中跑测试、查看/处理文本、检查文件与验证退出码。交互式程序、宿主绝对路径和宿主环境不可用；默认无外网。请用 `type result.json` 查看已知路径的文件；许多 POSIX 命令（ls/cat/grep）在此 Windows 沙箱中不可用，可改用 Python/Node 或内置 cmd 命令。长任务用 timeoutMs（默认 30000，最大 120000）。'),
      parameters: schemaWith({
        ...COMMON_PROPERTIES,
        command: { type: 'string', description: 'Windows cmd.exe command line to run inside the private sandbox workspace. File paths are relative to the sandbox cwd.' },
      }, ['command']),
      output: { schema: OUTPUT_SCHEMA, render: textRenderer },
      guidance: GUIDANCE,
      execute: (args, exec) => run('shell', args, exec),
    },
  ]
  return definitions
}

export function apply(ctx, config = {}) {
  const sandbox = new CodeSandbox(config ?? {})
  const definitions = createDefinitions(sandbox, ctx.workingDirectory)
  const disposers = definitions.map((definition) => ctx.tools.register(definition))
  let disposed = false
  ctx.on('dispose', async () => {
    if (disposed) return
    disposed = true
    for (const dispose of disposers) {
      try { dispose?.() } catch { /* registry is already going away */ }
    }
    try { await sandbox.dispose() } catch { /* disposal must not wedge shutdown */ }
  })
}
