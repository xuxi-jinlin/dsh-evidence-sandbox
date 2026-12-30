import { CodeSandbox } from '../src/sandbox.js'

const sb = new CodeSandbox({ maxOutputBytes: 2048 })
const exec = { agent: { id: 'standalone-smoke' }, signal: new AbortController().signal }
try {
  for (const [kind, args] of [
    ['python', { code: 'import sys, os\nprint("hello-python", sys.version_info[:3])\nprint(os.getcwd())\nprint(os.listdir("."))' }],
    ['node', { code: 'console.log("hello-node", process.version); console.log(process.cwd(), require("fs").readdirSync("."))' }],
    ['shell', { command: 'echo hello-shell & echo SHELL_OK' }],
  ]) {
    // hostRoot 只用于解析 inputFiles / script；本次烟测不传入宿主文件。
    const result = await sb.run(kind, args, exec, Promise.resolve(process.cwd()))
    console.log(kind, JSON.stringify(result))
  }
} finally {
  await sb.dispose()
}
