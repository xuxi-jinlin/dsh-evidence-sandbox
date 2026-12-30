/**
 * Per-session Windows AppContainer sandboxes for code execution tools.
 *
 * Threat model: executed code is untrusted. Files outside the per-session
 * workspace are protected by the AppContainer token (a distinct package SID
 * with no host-user rights), a minimal explicit environment, no network
 * capability by default, a Job object, and a hard timeout.
 */

'use strict'

import fs from 'node:fs'
import fsp from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import {
  createProfile, deleteProfile, spawnAndWait,
} from './native.js'

const ALL_APPLICATION_PACKAGES = 'S-1-15-2-1'
const INTERNET_CLIENT = 'S-1-15-3-1'
const INTEGRITY_LOW = 'L'
const MAX_TIMEOUT = 120_000
const MIN_TIMEOUT = 100
const DEFAULT_OUTPUT = 32 * 1024
const DEFAULT_MAX_INPUT_BYTES = 100 * 1024 * 1024
const MAX_INPUT_FILES = 20_000
const RUNTIME_SOURCE = Object.freeze({
  python: 'python',
  node: 'node',
})

function normalizeConfig(config = {}) {
  const positiveInt = (value, fallback, min, max) => {
    if (!Number.isFinite(value)) return fallback
    return Math.min(max, Math.max(min, Math.trunc(value)))
  }
  const dataDir = typeof config.dataDir === 'string' && config.dataDir.trim()
    ? path.resolve(config.dataDir)
    : path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local'), 'dsh-code-sandbox')
  return {
    dataDir,
    defaultTimeoutMs: positiveInt(config.defaultTimeoutMs ?? config.timeoutMs, 30_000, MIN_TIMEOUT, MAX_TIMEOUT),
    maxTimeoutMs: positiveInt(config.maxTimeoutMs, MAX_TIMEOUT, MIN_TIMEOUT, MAX_TIMEOUT),
    maxOutputBytes: positiveInt(config.maxOutputBytes, DEFAULT_OUTPUT, 1024, 4 * 1024 * 1024),
    allowNetwork: config.allowNetwork === true,
    maxInputBytes: positiveInt(config.maxInputBytes, DEFAULT_MAX_INPUT_BYTES, 1024 * 1024, 1024 * 1024 * 1024),
    runtimeRoot: typeof config.runtimeRoot === 'string' && config.runtimeRoot.trim() ? path.resolve(config.runtimeRoot) : null,
  }
}

function appError(message) {
  return new Error(`[code-sandbox] ${message}`)
}

function randomId(bytes = 8) {
  return crypto.randomBytes(bytes).toString('hex')
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true })
}

function safeUnlinkFile(file) {
  try { fs.unlinkSync(file) } catch (error) { if (error?.code !== 'ENOENT') throw error }
}

/**
 * Remove a tree without ever recursing through a symlink or junction.
 * This is used on sandbox directories that untrusted code could modify.
 */
function safeRemoveTree(target) {
  let st
  try { st = fs.lstatSync(target) } catch (error) { if (error?.code === 'ENOENT') return; throw error }
  if (st.isSymbolicLink()) {
    try { fs.unlinkSync(target) } catch (error) { if (error?.code !== 'ENOENT') fs.rmdirSync(target) }
    return
  }
  if (st.isDirectory()) {
    for (const name of fs.readdirSync(target)) safeRemoveTree(path.join(target, name))
    try { fs.rmdirSync(target) } catch (error) { if (error?.code !== 'ENOENT') throw error }
    return
  }
  try { fs.unlinkSync(target) } catch (error) { if (error?.code !== 'ENOENT') throw error }
}

function runIcacls(args) {
  const r = spawnSync('icacls.exe', args, {
    encoding: 'utf8', windowsHide: true, timeout: 60_000, maxBuffer: 1024 * 1024,
  })
  if (r.error) throw appError(`icacls could not start: ${r.error.message}`)
  if (r.status !== 0) {
    const output = `${r.stdout ?? ''}\n${r.stderr ?? ''}`.trim()
    throw appError(`icacls failed (${r.status}) for ${args[0]}: ${output.slice(0, 2000)}`)
  }
}

function grantSid(target, sid, rights, recursive = true) {
  const args = [target, '/grant', `*${sid}:${rights}`, '/C', '/Q']
  if (recursive) args.push('/T')
  runIcacls(args)
}

function markLowIntegrity(target) {
  runIcacls([target, '/setintegritylevel', '(OI)(CI)L', '/T', '/C', '/Q'])
}

function runCopy(source, destination) {
  return new Promise((resolve, reject) => {
    // Robocopy has non-zero success statuses 0-7.
    const child = spawn('robocopy.exe', [
      source, destination, '/E', '/R:1', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP', '/MT:8',
    ], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
    let output = ''
    child.stdout.on('data', (chunk) => { if (output.length < 6000) output += chunk.toString('utf8') })
    child.stderr.on('data', (chunk) => { if (output.length < 6000) output += chunk.toString('utf8') })
    child.on('error', reject)
    child.on('close', (code) => {
      if (code !== null && code < 8) resolve()
      else reject(appError(`Could not copy runtime (${code}): ${output.slice(0, 2000)}`))
    })
  })
}

function isWithin(root, candidate) {
  const rel = path.relative(root, candidate)
  return rel === '' || (!rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel))
}

function toPosix(p) {
  return p.split(path.sep).join('/')
}

function resolveHostPath(hostRoot, userPath) {
  if (typeof userPath !== 'string' || !userPath.trim()) throw appError('inputFiles/script paths must be non-empty strings')
  if (userPath.includes('\0')) throw appError('A path contains a NUL byte')
  const rootReal = fs.realpathSync.native(hostRoot)
  const candidate = path.resolve(rootReal, userPath)
  let real
  try { real = fs.realpathSync.native(candidate) } catch (error) {
    throw appError(`Host workspace path does not exist: ${userPath}`)
  }
  if (!isWithin(rootReal, real)) {
    throw appError(`Path is outside the host working directory and was rejected: ${userPath}`)
  }
  const relative = path.relative(rootReal, real)
  return { host: real, rootReal, relative, relativePosix: toPosix(relative) }
}

function assertNoLinkPath(root, candidate, { allowMissing = false } = {}) {
  const rel = path.relative(root, candidate)
  if (!isWithin(root, candidate)) throw appError('Destination escaped the sandbox workspace')
  let current = root
  const rootStat = fs.lstatSync(root)
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) throw appError('Sandbox workspace is no longer a real directory; refusing host I/O')
  if (rel === '') return
  for (const part of rel.split(path.sep)) {
    current = path.join(current, part)
    let st
    try { st = fs.lstatSync(current) } catch (error) {
      if (error?.code === 'ENOENT') {
        if (allowMissing) return
        continue
      }
      throw error
    }
    if (st.isSymbolicLink()) {
      throw appError(`Sandbox link/reparse point blocks host access: ${toPosix(path.relative(root, current))}`)
    }
    if (current !== candidate && !st.isDirectory()) {
      throw appError(`Sandbox path component is not a directory: ${toPosix(path.relative(root, current))}`)
    }
  }
}

function ensureSafeParentDirectories(root, destination) {
  const rel = path.relative(root, destination)
  if (!isWithin(root, destination)) throw appError('Destination escaped the sandbox workspace')
  const parts = rel === '' ? [] : rel.split(path.sep)
  parts.pop() // destination itself is created by the caller
  let current = root
  const rootStat = fs.lstatSync(root)
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) throw appError('Sandbox workspace is no longer a real directory; refusing host I/O')
  for (const part of parts) {
    current = path.join(current, part)
    let st = null
    try { st = fs.lstatSync(current) } catch (error) { if (error?.code !== 'ENOENT') throw error }
    if (st) {
      if (st.isSymbolicLink()) throw appError(`Sandbox link/reparse point blocks host access: ${toPosix(path.relative(root, current))}`)
      if (!st.isDirectory()) throw appError(`Sandbox path component is not a directory: ${toPosix(path.relative(root, current))}`)
    } else {
      fs.mkdirSync(current)
    }
  }
}

function hostInputSizeAndCount(root, maxBytes) {
  let bytes = 0
  let files = 0
  const walk = (p) => {
    const st = fs.lstatSync(p)
    if (st.isSymbolicLink()) throw appError(`Symbolic links are not allowed in sandbox input files: ${p}`)
    if (st.isDirectory()) {
      for (const name of fs.readdirSync(p)) walk(path.join(p, name))
      return
    }
    if (!st.isFile()) throw appError(`Unsupported input file type: ${p}`)
    files += 1
    bytes += st.size
    if (files > MAX_INPUT_FILES) throw appError(`Too many input files (limit ${MAX_INPUT_FILES})`)
    if (bytes > maxBytes) throw appError(`Input files exceed the configured limit of ${maxBytes} bytes`)
  }
  walk(root)
  return { bytes, files }
}

/**
 * Copy an already-validated host file/directory into the workspace.
 * Destination components are checked for links before every host write so
 * code previously run in the sandbox cannot turn a later copy into a host
 * file overwrite through a junction.
 */
function copyInputTree(source, destination, workspaceRoot, rel = '') {
  const st = fs.lstatSync(source)
  if (st.isSymbolicLink()) throw appError(`Symbolic links are not allowed in sandbox input files: ${rel || source}`)
  ensureSafeParentDirectories(workspaceRoot, destination)
  assertNoLinkPath(workspaceRoot, destination)
  if (st.isDirectory()) {
    let dstStat = null
    try { dstStat = fs.lstatSync(destination) } catch (error) { if (error?.code !== 'ENOENT') throw error }
    if (dstStat) {
      if (!dstStat.isDirectory()) throw appError(`Cannot copy directory over an existing file: ${rel || '.'}`)
    } else {
      fs.mkdirSync(destination)
    }
    for (const name of fs.readdirSync(source)) {
      copyInputTree(path.join(source, name), path.join(destination, name), workspaceRoot, rel ? `${rel}/${name}` : name)
    }
    return
  }
  if (!st.isFile()) throw appError(`Unsupported input file type: ${rel || source}`)
  assertNoLinkPath(workspaceRoot, destination)
  fs.copyFileSync(source, destination)
}

function scanWorkspace(root) {
  const result = new Map()
  const walk = (dir, rel) => {
    let entries
    try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch (error) { return }
    for (const entry of entries) {
      const full = path.join(dir, entry.name)
      const childRel = rel ? `${rel}/${entry.name}` : entry.name
      let st
      try { st = fs.lstatSync(full, { bigint: true }) } catch { continue }
      if (st.isSymbolicLink()) continue
      if (st.isDirectory()) walk(full, childRel)
      else if (st.isFile()) result.set(childRel, { size: st.size, mtimeNs: st.mtimeNs })
    }
  }
  walk(root, '')
  return result
}

function diffSnapshots(before, after, ignored = new Set()) {
  const changed = []
  for (const [rel, value] of after) {
    if (ignored.has(rel)) continue
    const prior = before.get(rel)
    if (!prior || prior.size !== value.size || prior.mtimeNs !== value.mtimeNs) changed.push(rel)
  }
  return changed.sort()
}

function truncateStream(text, alreadyTruncated, maxBytes) {
  const marker = '\n...[output truncated]...\n'
  const raw = Buffer.from(text, 'utf8')
  if (!alreadyTruncated && raw.length <= maxBytes) return { text, truncated: false }
  const markerBytes = Buffer.from(marker, 'utf8')
  const room = Math.max(0, maxBytes - markerBytes.length)
  let prefix = raw.subarray(0, room).toString('utf8')
  while (Buffer.byteLength(prefix, 'utf8') + markerBytes.length > maxBytes) prefix = prefix.slice(0, -1)
  return { text: prefix + marker, truncated: true }
}

function pythonImportsEsm(code) {
  // For Node snippets only: decide .mjs vs .cjs-style inline execution.
  return /(?:^|[\r\n])\s*(?:import\s+(?:[\s{*'"]|[\w$]+\s+from)|export\s+(?:default|const|let|var|function|class|async|\{|\*))/.test(code)
}

function buildEnvironment(session, kind, runtimeDirs) {
  const systemRoot = process.env.SystemRoot || 'C:\\Windows'
  const system32 = path.join(systemRoot, 'System32')
  const pythonDir = runtimeDirs.python
  const nodeDir = runtimeDirs.node
  const preferred = []
  if (kind === 'python' && pythonDir) preferred.push(pythonDir, path.join(pythonDir, 'Scripts'), path.join(pythonDir, 'Library', 'bin'))
  if ((kind === 'node' || kind === 'shell') && nodeDir) preferred.push(nodeDir)
  if (kind === 'shell') {
    if (pythonDir) preferred.push(pythonDir, path.join(pythonDir, 'Scripts'), path.join(pythonDir, 'Library', 'bin'))
    if (nodeDir) preferred.push(nodeDir)
  }
  const pathParts = [...new Set([...preferred, system32, systemRoot, path.join(system32, 'Wbem')])]
  const env = {
    SystemRoot: systemRoot,
    WINDIR: systemRoot,
    SYSTEMDRIVE: path.parse(systemRoot).root.replace(/\\$/, ''),
    ComSpec: path.join(system32, 'cmd.exe'),
    PATHEXT: '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC',
    PATH: pathParts.join(';'),
    OS: 'Windows_NT',
    PROCESSOR_ARCHITECTURE: process.env.PROCESSOR_ARCHITECTURE || 'AMD64',
    NUMBER_OF_PROCESSORS: process.env.NUMBER_OF_PROCESSORS || '4',
    TEMP: session.tmp,
    TMP: session.tmp,
    HOME: session.home,
    USERPROFILE: session.home,
    APPDATA: path.join(session.home, 'AppData', 'Roaming'),
    LOCALAPPDATA: path.join(session.home, 'AppData', 'Local'),
    USERNAME: 'sandbox',
    USERDOMAIN: 'SANDBOX',
    COMPUTERNAME: 'SANDBOX',
    LANG: 'en_US.UTF-8',
    LC_ALL: 'en_US.UTF-8',
    PYTHONIOENCODING: 'utf-8',
    PYTHONUTF8: '1',
    PYTHONUNBUFFERED: '1',
    PYTHONDONTWRITEBYTECODE: '1',
    PYTHONNOUSERSITE: '1',
    // Let `node script.js` also start without lstat() on the protected C:\ root.
    NODE_OPTIONS: '--preserve-symlinks --preserve-symlinks-main',
    NO_COLOR: '1',
    TERM: 'dumb',
  }
  return env
}

class CodeSandbox {
  constructor(config = {}) {
    this.config = normalizeConfig(config)
    this.baseDir = this.config.dataDir
    this.sessionsDir = path.join(this.baseDir, 'sessions')
    this.runtimeDir = path.join(this.baseDir, 'runtime')
    this.sessions = new Map()
    this.runtimePromises = new Map()
    this.disposed = false
    this.baseReady = false
  }

  ensureBase() {
    if (this.baseReady) return
    ensureDir(this.baseDir)
    for (const dir of [this.sessionsDir, this.runtimeDir]) {
      ensureDir(dir)
      grantSid(dir, ALL_APPLICATION_PACKAGES, '(X)', false)
    }
    // Traverse-only (no inheritance) on the common root, so a package SID
    // can reach its own named session directory without listing others.
    grantSid(this.baseDir, ALL_APPLICATION_PACKAGES, '(X)', false)
    this.baseReady = true
  }

  sourceRuntime(kind) {
    if (process.platform !== 'win32') throw appError('The code sandbox currently requires Windows AppContainer isolation')
    const deps = process.env.DSH_CODE_SANDBOX_RUNTIME_DEPS
      || path.join(process.env.USERPROFILE || os.homedir(), '.dsh', 'dsh-runtimes', 'dsh-primary-runtime', 'dependencies')
    if (this.config.runtimeRoot) {
      if (kind === 'python') return { root: path.join(this.config.runtimeRoot, 'python'), exe: path.join(this.config.runtimeRoot, 'python', 'python.exe') }
      return { root: path.join(this.config.runtimeRoot, 'node'), exe: path.join(this.config.runtimeRoot, 'node', 'bin', 'node.exe') }
    }
    if (kind === 'python') return { root: path.join(deps, 'python'), exe: path.join(deps, 'python', 'python.exe') }
    return { root: path.join(deps, 'node'), exe: path.join(deps, 'node', 'bin', 'node.exe') }
  }

  async ensureRuntime(kind) {
    if (this.runtimePromises.has(kind)) return this.runtimePromises.get(kind)
    const promise = this._ensureRuntime(kind)
    this.runtimePromises.set(kind, promise)
    try { return await promise } catch (error) { this.runtimePromises.delete(kind); throw error }
  }

  async _ensureRuntime(kind) {
    this.ensureBase()
    const source = this.sourceRuntime(kind)
    if (!fs.existsSync(source.exe)) throw appError(`Bundled ${kind} runtime not found at ${source.exe}`)
    const dest = path.join(this.runtimeDir, kind)
    const exeRel = kind === 'python' ? 'python.exe' : path.join('bin', 'node.exe')
    const marker = path.join(this.runtimeDir, `.${kind}.ready-${randomId(4)}`)
    const markerData = JSON.stringify({ source: source.root, exe: source.exe })
    const existingMarker = path.join(this.runtimeDir, `.${kind}.ready`)
    if (fs.existsSync(path.join(dest, exeRel)) && fs.existsSync(existingMarker)
      && fs.readFileSync(existingMarker, 'utf8') === markerData) {
      return { dir: kind === 'python' ? dest : path.join(dest, 'bin'), exe: path.join(dest, exeRel), root: dest }
    }
    const staging = path.join(this.runtimeDir, `.${kind}.staging-${randomId(6)}`)
    try {
      await runCopy(source.root, staging)
      const stagedExe = path.join(staging, exeRel)
      if (!fs.existsSync(stagedExe)) throw appError(`Runtime copy did not produce ${exeRel}`)
      grantSid(staging, ALL_APPLICATION_PACKAGES, '(OI)(CI)RX', true)
      safeRemoveTree(dest)
      fs.renameSync(staging, dest)
      fs.writeFileSync(existingMarker, markerData, 'utf8')
      return { dir: kind === 'python' ? dest : path.join(dest, 'bin'), exe: path.join(dest, exeRel), root: dest }
    } catch (error) {
      try { safeRemoveTree(staging) } catch { /* best effort */ }
      throw error instanceof Error ? error : new Error(String(error))
    }
  }

  sessionKey(exec) {
    const id = exec?.agent?.id
    if (typeof id === 'string' && id) return id
    return 'default'
  }

  async getSession(exec) {
    if (this.disposed) throw appError('The code sandbox plugin is disposed')
    const key = this.sessionKey(exec)
    let pending = this.sessions.get(key)
    if (!pending) {
      pending = this.createSession()
      this.sessions.set(key, pending)
      pending.catch(() => { if (this.sessions.get(key) === pending) this.sessions.delete(key) })
    }
    return pending
  }

  async createSession() {
    if (process.platform !== 'win32') throw appError('The code sandbox currently requires Windows AppContainer isolation')
    this.ensureBase()
    const name = `DSHCodeSandbox.${randomId(8)}`
    const root = path.join(this.sessionsDir, name)
    const workspace = path.join(root, 'workspace')
    const tmp = path.join(root, 'tmp')
    const home = path.join(root, 'home')
    let profile = null
    try {
      fs.mkdirSync(root)
      for (const dir of [workspace, tmp, home, path.join(home, 'AppData', 'Roaming'), path.join(home, 'AppData', 'Local')]) {
        fs.mkdirSync(dir, { recursive: true })
      }
      profile = createProfile(name)
      grantSid(root, profile.sidString, '(RX)', false)
      for (const dir of [workspace, tmp, home]) {
        grantSid(dir, profile.sidString, '(OI)(CI)F', true)
        markLowIntegrity(dir)
      }
      return {
        key: name, root, workspace, tmp, home, profile,
        lock: Promise.resolve(), disposed: false,
      }
    } catch (error) {
      if (profile) { try { deleteProfile(profile) } catch { /* best effort */ } }
      try { safeRemoveTree(root) } catch { /* best effort */ }
      throw error
    }
  }

  async dispose() {
    this.disposed = true
    const entries = [...this.sessions.values()]
    this.sessions.clear()
    for (const p of entries) {
      try {
        const session = await p
        await session.lock
        session.disposed = true
        deleteProfile(session.profile)
        try { safeRemoveTree(session.root) } catch { /* best effort */ }
      } catch { /* a failed session creation has already cleaned up */ }
    }
  }

  async run(kind, rawArgs, exec, hostRootPromise) {
    if (this.disposed) throw appError('The code sandbox plugin is disposed')
    const args = validateArgs(kind, rawArgs)
    const timeoutMs = Math.min(this.config.maxTimeoutMs, args.timeoutMs ?? this.config.defaultTimeoutMs)
    const hostRoot = await hostRootPromise
    const runtimeKinds = kind === 'shell' ? ['python', 'node'] : [kind]
    const runtimes = {}
    const runtimeEntries = await Promise.all(runtimeKinds.map(async (rk) => [rk, await this.ensureRuntime(rk)]))
    for (const [rk, rt] of runtimeEntries) runtimes[rk] = rt
    const session = await this.getSession(exec)
    const job = session.lock.then(() => this._runLocked(kind, args, exec, hostRoot, timeoutMs, session, runtimes))
    session.lock = job.catch(() => {})
    return job
  }

  async _runLocked(kind, args, exec, hostRoot, timeoutMs, session, runtimes) {
    if (this.disposed || session.disposed) throw appError('The code sandbox plugin is disposed')
    const started = Date.now()
    const workspace = session.workspace
    const runnerFiles = []
    let before = null
    try {
      assertNoLinkPath(workspace, workspace)
      // Resolve and validate every host input first, then copy. Rejecting all
      // links keeps host-side copies from traversing outside the workspace.
      const resolvedInputs = []
      for (const item of args.inputFiles ?? []) {
        const info = resolveHostPath(hostRoot, item)
        hostInputSizeAndCount(info.host, this.config.maxInputBytes)
        resolvedInputs.push(info)
      }
      let scriptInfo = null
      if (args.script !== undefined) {
        scriptInfo = resolveHostPath(hostRoot, args.script)
        const st = fs.lstatSync(scriptInfo.host)
        if (st.isSymbolicLink()) throw appError('Symbolic-link scripts are not supported')
        if (!st.isFile()) throw appError('The script path must identify a regular file')
        hostInputSizeAndCount(scriptInfo.host, this.config.maxInputBytes)
      }
      for (const info of resolvedInputs) {
        const destination = path.join(workspace, info.relative)
        copyInputTree(info.host, destination, workspace, info.relativePosix)
      }
      if (scriptInfo) {
        copyInputTree(scriptInfo.host, path.join(workspace, scriptInfo.relative), workspace, scriptInfo.relativePosix)
      }

      const env = buildEnvironment(session, kind, {
        python: runtimes.python?.dir ?? null,
        node: runtimes.node?.dir ?? null,
      })
      let executable
      let processArgs
      let ignoreRunner = null
      if (kind === 'python') {
        executable = runtimes.python.exe
        if (args.script !== undefined) {
          const scriptRel = scriptInfo.relativePosix
          if (!/\.py[cw]?$/i.test(scriptRel)) throw appError('run_python script must have a .py extension')
          processArgs = ['-B', '-u', scriptRel, ...(args.args ?? [])]
        } else {
          const runner = `.dsh-inline-${randomId(8)}.py`
          const file = path.join(workspace, runner)
          fs.writeFileSync(file, args.code.replace(/^\uFEFF/, ''), { encoding: 'utf8', flag: 'wx', mode: 0o600 })
          runnerFiles.push(file)
          ignoreRunner = runner
          processArgs = ['-B', '-u', runner, ...(args.args ?? [])]
        }
      } else if (kind === 'node') {
        executable = runtimes.node.exe
        if (args.script !== undefined) {
          const scriptRel = scriptInfo.relativePosix
          if (!/\.(?:js|mjs|cjs|ts|mts|cts)$/i.test(scriptRel)) {
            throw appError('run_node script must have a .js, .mjs, .cjs, .ts, .mts or .cts extension')
          }
          processArgs = [
            // Node's entry-point resolver otherwise calls lstat("C:\\") while
            // canonicalising the script path. The AppContainer deliberately has
            // no access to the host drive root, so skip that symlink resolution.
            '--preserve-symlinks', '--preserve-symlinks-main',
            ...(/(?:\.ts|\.mts|\.cts)$/i.test(scriptRel) ? ['--experimental-transform-types'] : []),
            scriptRel, ...(args.args ?? []),
          ]
        } else {
          const ts = args.language === 'ts'
          const esm = pythonImportsEsm(args.code)
          const ext = ts ? (esm ? 'mts' : 'cts') : (esm ? 'mjs' : 'cjs')
          const runner = `.dsh-inline-${randomId(8)}.${ext}`
          const file = path.join(workspace, runner)
          fs.writeFileSync(file, args.code, { encoding: 'utf8', flag: 'wx', mode: 0o600 })
          runnerFiles.push(file)
          ignoreRunner = runner
          processArgs = [
            '--preserve-symlinks', '--preserve-symlinks-main',
            ...(ts ? ['--experimental-transform-types'] : []),
            runner, ...(args.args ?? []),
          ]
        }
      } else {
        executable = env.ComSpec
        const runner = `.dsh-shell-${randomId(8)}.cmd`
        const file = path.join(workspace, runner)
        fs.writeFileSync(file, `@echo off\r\nchcp 65001 >NUL\r\n${args.command}\r\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 })
        runnerFiles.push(file)
        ignoreRunner = runner
        processArgs = ['/d', '/s', '/c', runner]
      }

      before = scanWorkspace(workspace)
      if (exec.signal?.aborted) {
        return this.finalize({
          exitCode: 130, stdout: '', stderr: 'Execution was aborted before starting.',
          durationMs: Date.now() - started, timedOut: false, stdoutTruncated: false,
          stderrTruncated: false, aborted: true,
        }, [], timeoutMs, Date.now() - started)
      }
      const capabilitySids = this.config.allowNetwork ? [INTERNET_CLIENT] : []
      const nativeResult = await spawnAndWait({
        executable, args: processArgs, cwd: workspace, env,
        packageSid: session.profile.sid, capabilitySids,
        timeoutMs, maxOutputBytes: this.config.maxOutputBytes, signal: exec.signal,
      })
      const changed = before ? diffSnapshots(before, scanWorkspace(workspace), new Set(ignoreRunner ? [ignoreRunner] : [])) : []
      return this.finalize(nativeResult, changed, timeoutMs, Date.now() - started)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      let changed = []
      try { if (before) changed = diffSnapshots(before, scanWorkspace(workspace), new Set(runnerFiles.map((f) => path.basename(f)))) } catch { /* ignore */ }
      return this.finalize({
        exitCode: 1, stdout: '', stderr: `Sandbox execution error: ${message}`,
        durationMs: Date.now() - started, timedOut: false, stdoutTruncated: false,
        stderrTruncated: false, aborted: false,
      }, changed, timeoutMs, Date.now() - started)
    } finally {
      for (const file of runnerFiles) {
        try { safeUnlinkFile(file) } catch { /* runner cleanup is best effort */ }
      }
    }
  }

  finalize(nativeResult, changedFiles, timeoutMs, wallDurationMs) {
    const max = this.config.maxOutputBytes
    let rawStdout = nativeResult.stdout ?? ''
    let rawStderr = nativeResult.stderr ?? ''
    let stdoutTruncated = nativeResult.stdoutTruncated === true
    let stderrTruncated = nativeResult.stderrTruncated === true
    if (nativeResult.timedOut) {
      rawStderr = `[sandbox] timedOut=true: execution exceeded ${timeoutMs} ms and the process tree was terminated.${rawStderr ? `\n${rawStderr}` : ''}`
    }
    if (nativeResult.aborted && !nativeResult.timedOut) {
      rawStderr = `[sandbox] Execution was aborted; the process tree was terminated.${rawStderr ? `\n${rawStderr}` : ''}`
    }
    const so = truncateStream(rawStdout, stdoutTruncated, max)
    const se = truncateStream(rawStderr, stderrTruncated, max)
    return {
      exitCode: typeof nativeResult.exitCode === 'number' ? nativeResult.exitCode : 1,
      stdout: so.text,
      stderr: se.text,
      durationMs: Math.max(0, Math.trunc(wallDurationMs ?? nativeResult.durationMs ?? 0)),
      timedOut: nativeResult.timedOut === true,
      changedFiles: [...new Set(changedFiles)].sort(),
      stdoutTruncated: so.truncated,
      stderrTruncated: se.truncated,
      aborted: nativeResult.aborted === true,
    }
  }
}

function expectString(value, name, { optional = false, max = 1_000_000 } = {}) {
  if (value === undefined && optional) return undefined
  if (typeof value !== 'string') throw appError(`${name} must be a string`)
  if (value.length > max) throw appError(`${name} is too large (limit ${max} characters)`)
  return value
}

function expectStringArray(value, name, { optional = true, maxItems = 500, itemMax = 4096 } = {}) {
  if (value === undefined && optional) return undefined
  if (!Array.isArray(value)) throw appError(`${name} must be an array of strings`)
  if (value.length > maxItems) throw appError(`${name} has too many entries (limit ${maxItems})`)
  return value.map((item, i) => expectString(item, `${name}[${i}]`, { max: itemMax }))
}

function validateArgs(kind, raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw appError('Tool arguments must be an object')
  const a = raw
  const inputFiles = expectStringArray(a.inputFiles, 'inputFiles')
  let timeoutMs
  if (a.timeoutMs !== undefined) {
    if (typeof a.timeoutMs !== 'number' || !Number.isFinite(a.timeoutMs)) throw appError('timeoutMs must be a positive number')
    timeoutMs = Math.max(MIN_TIMEOUT, Math.trunc(a.timeoutMs))
  }
  if (kind === 'shell') {
    if (typeof a.command !== 'string' || !a.command.trim()) throw appError('run_shell requires a non-empty command string')
    if (a.command.length > 100_000) throw appError('command is too large (limit 100000 characters)')
    if (a.command.includes('\0')) throw appError('command contains a NUL byte')
    return { command: a.command, inputFiles: inputFiles ?? [], timeoutMs }
  }
  const hasCode = a.code !== undefined
  const hasScript = a.script !== undefined
  if (hasCode === hasScript) throw appError(`${kind === 'python' ? 'run_python' : 'run_node'} requires exactly one of code or script`)
  if (hasCode) {
    const code = expectString(a.code, 'code', { max: 1_000_000 })
    if (!code.trim()) throw appError('code must not be empty')
    if (code.includes('\0')) throw appError('code contains a NUL byte')
    const args = expectStringArray(a.args, 'args') ?? []
    if (kind === 'node' && a.language !== undefined && a.language !== 'js' && a.language !== 'ts') {
      throw appError("language must be 'js' or 'ts'")
    }
    return { code, args, inputFiles: inputFiles ?? [], timeoutMs, language: kind === 'node' ? (a.language ?? 'js') : undefined }
  }
  const script = expectString(a.script, 'script', { max: 4096 })
  const args = expectStringArray(a.args, 'args') ?? []
  return { script, args, inputFiles: inputFiles ?? [], timeoutMs }
}

export {
  CodeSandbox, normalizeConfig, scanWorkspace, safeRemoveTree, truncateStream,
  validateArgs, resolveHostPath, copyInputTree, isWithin,
}
