import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { CodeSandbox } from '../src/sandbox.js'

const hostRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-code-sandbox-host-'))
const outsideSecret = path.join(path.dirname(hostRoot), `dsh-sandbox-outside-${Date.now()}.txt`)
const SECRET_MARKER = `HOST_SECRET_${Date.now()}_MUST_NOT_LEAK`
fs.mkdirSync(path.join(hostRoot, 'fixtures'), { recursive: true })
fs.writeFileSync(path.join(hostRoot, 'fixtures', 'numbers.csv'), 'value\n12.5\n7.25\n9\n14.75\n21\n', 'utf8')
fs.writeFileSync(path.join(hostRoot, 'data.json'), JSON.stringify({
  orders: [
    { id: 'A', amount: 12.5, paid: true },
    { id: 'B', amount: 8, paid: false },
    { id: 'C', amount: 21.25, paid: true },
    { id: 'D', amount: 4.75, paid: true },
  ],
}), 'utf8')
fs.writeFileSync(outsideSecret, SECRET_MARKER, 'utf8')

const sandbox = new CodeSandbox({ maxOutputBytes: 4096 })
const signal = new AbortController().signal
const exec = { agent: { id: `standalone-integration-${Date.now()}` }, signal }
const run = (kind, args) => sandbox.run(kind, args, exec, Promise.resolve(hostRoot))
const numeric = /-?\d+(?:\.\d+)?/

test.after(async () => {
  await sandbox.dispose()
  fs.rmSync(hostRoot, { recursive: true, force: true })
  fs.rmSync(outsideSecret, { force: true })
})

test('run_python computes statistics from a nested input directory and detects its output file', async () => {
  const code = [
    'import csv, json, statistics',
    'with open("fixtures/numbers.csv", newline="", encoding="utf-8") as f:',
    '    values = [float(row["value"]) for row in csv.DictReader(f)]',
    'summary = {"count": len(values), "sum": round(sum(values), 6),',
    '           "mean": round(statistics.mean(values), 6),',
    '           "pstdev": round(statistics.pstdev(values), 6)}',
    'with open("summary.json", "w", encoding="utf-8") as f:',
    '    json.dump(summary, f)',
    'print(json.dumps(summary, sort_keys=True))',
  ].join('\n')
  const result = await run('python', { code, inputFiles: ['fixtures'] })
  assert.equal(result.exitCode, 0, result.stderr)
  assert.equal(result.timedOut, false)
  assert.deepEqual(JSON.parse(result.stdout.trim()), { count: 5, mean: 12.9, pstdev: 4.823381, sum: 64.5 })
  assert.deepEqual(result.changedFiles, ['summary.json'])
  assert.equal(fs.existsSync(path.join(hostRoot, 'summary.json')), false, 'outputs stay inside the sandbox')
})

test('run_node reads JSON, writes a temporary result file, and exposes it to the same session', async () => {
  const code = [
    'const fs = require("node:fs");',
    'const data = JSON.parse(fs.readFileSync("data.json", "utf8"));',
    'const paid = data.orders.filter((order) => order.paid);',
    'const result = { paidCount: paid.length, paidTotal: Number(paid.reduce((n, o) => n + o.amount, 0).toFixed(2)) };',
    'fs.writeFileSync("result.json", JSON.stringify(result));',
    'console.log(JSON.stringify(result));',
  ].join('\n')
  const result = await run('node', { code, inputFiles: ['data.json'] })
  assert.equal(result.exitCode, 0, result.stderr)
  assert.deepEqual(JSON.parse(result.stdout.trim()), { paidCount: 3, paidTotal: 38.5 })
  assert.deepEqual(result.changedFiles, ['result.json'])

  const shell = await run('shell', { command: 'type result.json & echo. & echo SHELL_VIEW_OK' })
  assert.equal(shell.exitCode, 0, shell.stderr)
  assert.match(shell.stdout, /"paidCount":3/)
  assert.match(shell.stdout, /SHELL_VIEW_OK/)
  assert.deepEqual(shell.changedFiles, [])
})

test('a failing script returns a structured nonzero result with its stderr', async () => {
  const result = await run('python', { code: 'raise ValueError("intentional-marker-731")' })
  assert.notEqual(result.exitCode, 0)
  assert.equal(result.timedOut, false)
  assert.match(result.stderr, /ValueError: intentional-marker-731/)
  assert.deepEqual(result.changedFiles, [])
  assert.equal(typeof result.durationMs, 'number')
})

test('run_node supports inline TypeScript', async () => {
  const code = 'const add = (a: number, b: number): number => a + b;\ninterface Item { name: string }\nconst item: Item = { name: "ts-ok" };\nconsole.log(add(20, 22), item.name);'
  const result = await run('node', { code, language: 'ts' })
  assert.equal(result.exitCode, 0, result.stderr)
  assert.match(result.stdout, /42 ts-ok/)
})

test('timeout terminates the whole process tree and the session stays usable', async () => {
  const code = [
    'import subprocess, sys, time',
    'child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])',
    'print(child.pid, flush=True)',
    'time.sleep(60)',
  ].join('\n')
  const result = await run('python', { code, timeoutMs: 1500 })
  assert.equal(result.timedOut, true)
  assert.notEqual(result.exitCode, 0)
  assert.match(result.stderr, /timedOut=true/)
  assert.match(result.stdout, /^\d+/m)
  assert.ok(result.durationMs < 8000, `timed out in ${result.durationMs} ms`)
  const childPid = Number(result.stdout.trim().split(/\s+/)[0])
  await new Promise((resolve) => setTimeout(resolve, 400))
  let alive = false
  try { process.kill(childPid, 0); alive = true } catch { /* ESRCH = gone */ }
  assert.equal(alive, false, `spawned child ${childPid} survived the timeout`)

  const after = await run('node', { code: 'console.log("still-usable")' })
  assert.equal(after.exitCode, 0, after.stderr)
  assert.match(after.stdout, /still-usable/)
})

test('host environment variables, including secrets, never reach the sandbox', async () => {
  process.env.DSH_CODE_SANDBOX_TEST_SECRET = SECRET_MARKER
  try {
    const code = [
      'import json, os',
      'found = any(v == ' + JSON.stringify(SECRET_MARKER) + ' for v in os.environ.values())',
      'print("LEAKED" if found else "NO_SECRET")',
      'print(json.dumps(sorted(os.environ.keys())))',
    ].join('\n')
    const result = await run('python', { code })
    assert.equal(result.exitCode, 0, result.stderr)
    assert.match(result.stdout, /^NO_SECRET/m)
    assert.equal(result.stdout.includes(SECRET_MARKER), false)
    assert.equal(result.stdout.includes('DSH_CODE_SANDBOX_TEST_SECRET'), false)
  } finally {
    delete process.env.DSH_CODE_SANDBOX_TEST_SECRET
  }
})

test('reading a host file outside the granted sandbox is denied', async () => {
  const code = `open(${JSON.stringify(outsideSecret)}, "r", encoding="utf-8").read()\n`
  const result = await run('python', { code })
  assert.notEqual(result.exitCode, 0)
  assert.match(result.stderr, /PermissionError|Access is denied|WinError 5/i)
  assert.equal(result.stdout.includes(SECRET_MARKER), false)
})

test('host path traversal through script, args, and inputFiles is rejected', async () => {
  const parentTraversal = `../${path.basename(outsideSecret)}`
  const a = await run('python', { code: 'print(123)', inputFiles: [parentTraversal] })
  assert.notEqual(a.exitCode, 0)
  assert.match(a.stderr, /outside the host working directory and was rejected/)
  assert.doesNotMatch(a.stdout, /123/)

  const b = await run('python', { script: outsideSecret })
  assert.notEqual(b.exitCode, 0)
  assert.match(b.stderr, /outside the host working directory and was rejected/)

  const c = await run('node', { script: 'data.json' })
  assert.notEqual(c.exitCode, 0)
  assert.match(c.stderr, /must have a \.js, \.mjs, \.cjs, \.ts, \.mts or \.cts extension/)
})

test('network access is denied by default', async () => {
  const code = [
    'import socket',
    's = socket.socket()',
    's.settimeout(1500)',
    'try:',
    '    s.connect(("1.1.1.1", 80))',
    '    print("CONNECTED")',
    'except Exception as e:',
    '    print("BLOCKED", type(e).__name__, getattr(e, "winerror", None))',
  ].join('\n')
  const result = await run('python', { code })
  assert.equal(result.exitCode, 0, result.stderr)
  assert.doesNotMatch(result.stdout, /CONNECTED/)
  assert.match(result.stdout, /BLOCKED/)
})

test('stdout and stderr are capped with an explicit truncation marker', async () => {
  const r1 = await run('python', { code: 'print("A" * 30000)\nimport sys; print("B" * 30000, file=sys.stderr)' })
  assert.equal(r1.stdoutTruncated, true)
  assert.equal(r1.stderrTruncated, true)
  assert.ok(Buffer.byteLength(r1.stdout, 'utf8') <= 4096)
  assert.ok(Buffer.byteLength(r1.stderr, 'utf8') <= 4096)
  assert.match(r1.stdout, /\[output truncated\]/)
  assert.match(r1.stderr, /\[output truncated\]/)
})

test('invalid tool arguments are rejected before any sandbox process starts', async () => {
  await assert.rejects(run('python', {}), /requires exactly one of code or script/)
  await assert.rejects(run('python', { code: 'print(1)', script: 'x.py' }), /requires exactly one of code or script/)
  await assert.rejects(run('node', { code: 'console.log(1)', language: 'ruby' }), /language must be 'js' or 'ts'/)
  await assert.rejects(run('shell', { command: '   ' }), /requires a non-empty command/)
})
