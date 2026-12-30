/**
 * Windows AppContainer process launcher for the code sandbox.
 *
 * The process is created suspended with an explicit environment, an
 * AppContainer security-capability list, and a three-handle stdio list. It is
 * then assigned to a kill-on-close Job object before its initial thread runs.
 */

'use strict'

import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)

let cachedKoffi
let cachedBindings
const fatal = new Map()

function candidateKoffiPaths() {
  const candidates = ['koffi']
  if (typeof process.resourcesPath === 'string' && process.resourcesPath) {
    candidates.push(path.join(process.resourcesPath, 'app.asar.unpacked', 'dsh', 'node_modules', 'koffi', 'index.cjs'))
    candidates.push(path.join(process.resourcesPath, 'app.asar.unpacked', 'node_modules', 'koffi', 'index.cjs'))
  }
  // An out-of-tree plugin cannot resolve DSH's bundled native addon by bare
  // package name. Follow the running installation instead of a machine folder.
  const installDir = process.env.DSH_INSTALL_DIR
  if (typeof installDir === 'string' && installDir) {
    const unpacked = installDir.replace(/app\.asar(?=[\\/]|$)/i, 'app.asar.unpacked')
    candidates.push(path.resolve(unpacked, '..', '..', 'koffi', 'index.cjs'))
  }
  return candidates
}

function loadKoffi() {
  if (cachedKoffi) return cachedKoffi
  const failures = []
  for (const candidate of candidateKoffiPaths()) {
    try {
      if (candidate !== 'koffi' && !fs.existsSync(candidate)) continue
      const loaded = require(candidate)
      cachedKoffi = loaded.default ?? loaded
      return cachedKoffi
    } catch (error) {
      failures.push(`${candidate}: ${error?.message ?? error}`)
    }
  }
  throw new Error(`Unable to load the bundled Koffi native bridge.\n${failures.join('\n')}`)
}

function lastErrorText(b, code) {
  try {
    const buf = Buffer.alloc(2048)
    const n = b.formatMessageW(0x1000 | 0x200, null, code >>> 0, 0, buf, buf.length / 2, null)
    if (n > 0) return buf.subarray(0, n * 2).toString('utf16le').trim()
  } catch {
    // Fall through to the numeric error below.
  }
  return `Win32 error ${code >>> 0}`
}

function win32Error(b, name, detail = '') {
  const code = b.getLastError()
  return new Error(`${name} failed (${code}): ${lastErrorText(b, code)}${detail ? ` [${detail}]` : ''}`)
}

function ptrValue(koffi, ptr) {
  if (ptr === null || ptr === undefined || ptr === 0 || ptr === 0n) return null
  return ptr
}

function makeBindings() {
  if (cachedBindings) return cachedBindings
  const koffi = loadKoffi()
  const PVOID = koffi.pointer('void')
  const PPVOID = koffi.pointer(PVOID)
  const PU32 = koffi.pointer('uint32')

  // Keep type names unique in this Node process.
  const STARTUPINFOEXW = koffi.struct('CSBX_STARTUPINFOEXW', {
    cb: 'uint32', lpReserved: PVOID, lpDesktop: PVOID, lpTitle: PVOID,
    dwX: 'uint32', dwY: 'uint32', dwXSize: 'uint32', dwYSize: 'uint32',
    dwXCountChars: 'uint32', dwYCountChars: 'uint32', dwFillAttribute: 'uint32',
    dwFlags: 'uint32', wShowWindow: 'uint16', cbReserved2: 'uint16', lpReserved2: PVOID,
    hStdInput: PVOID, hStdOutput: PVOID, hStdError: PVOID, lpAttributeList: PVOID,
  })
  const PROCESS_INFORMATION = koffi.struct('CSBX_PROCESS_INFORMATION', {
    hProcess: PVOID, hThread: PVOID, dwProcessId: 'uint32', dwThreadId: 'uint32',
  })
  const SECURITY_CAPABILITIES = koffi.struct('CSBX_SECURITY_CAPABILITIES', {
    AppContainerSid: PVOID, Capabilities: PVOID, CapabilityCount: 'uint32', Reserved: 'uint32',
  })
  const SID_AND_ATTRIBUTES = koffi.struct('CSBX_SID_AND_ATTRIBUTES', {
    Sid: PVOID, Attributes: 'uint32',
  })
  const HANDLE_LIST = koffi.struct('CSBX_HANDLE_LIST', {
    h0: PVOID, h1: PVOID, h2: PVOID,
  })

  for (const [type, expected] of [
    [STARTUPINFOEXW, 112], [PROCESS_INFORMATION, 24], [SECURITY_CAPABILITIES, 24],
    [SID_AND_ATTRIBUTES, 16], [HANDLE_LIST, 24],
  ]) {
    if (type.size !== expected) {
      throw new Error(`Win32 ABI layout mismatch: ${type.name} is ${type.size} bytes, expected ${expected}`)
    }
  }

  const kernel32 = koffi.load('kernel32.dll')
  const advapi32 = koffi.load('advapi32.dll')
  const userenv = koffi.load('userenv.dll')
  const bind = (lib, name, result, args) => lib.func('__stdcall', name, result, args)

  const b = {
    koffi, PVOID, PPVOID, PU32, STARTUPINFOEXW, PROCESS_INFORMATION,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, HANDLE_LIST,
    closeHandle: bind(kernel32, 'CloseHandle', 'int', [PVOID]),
    getLastError: bind(kernel32, 'GetLastError', 'uint32', []),
    localFree: bind(kernel32, 'LocalFree', PVOID, [PVOID]),
    formatMessageW: bind(kernel32, 'FormatMessageW', 'uint32', [
      'uint32', PVOID, 'uint32', 'uint32', PVOID, 'uint32', PVOID,
    ]),
    createPipe: bind(kernel32, 'CreatePipe', 'int', [PPVOID, PPVOID, PVOID, 'uint32']),
    setHandleInformation: bind(kernel32, 'SetHandleInformation', 'int', [PVOID, 'uint32', 'uint32']),
    createProcessW: bind(kernel32, 'CreateProcessW', 'int', [
      'str16', 'str16', PVOID, PVOID, 'int', 'uint32', PVOID, 'str16',
      koffi.pointer(STARTUPINFOEXW), koffi.pointer(PROCESS_INFORMATION),
    ]),
    readFile: bind(kernel32, 'ReadFile', 'int', [PVOID, PVOID, 'uint32', PU32, PVOID]),
    peekNamedPipe: bind(kernel32, 'PeekNamedPipe', 'int', [PVOID, PVOID, 'uint32', PU32, PU32, PU32]),
    waitForSingleObject: bind(kernel32, 'WaitForSingleObject', 'uint32', [PVOID, 'uint32']),
    getExitCodeProcess: bind(kernel32, 'GetExitCodeProcess', 'int', [PVOID, PU32]),
    createJobObjectW: bind(kernel32, 'CreateJobObjectW', PVOID, [PVOID, 'str16']),
    setInformationJobObject: bind(kernel32, 'SetInformationJobObject', 'int', [PVOID, 'int', PVOID, 'uint32']),
    assignProcessToJobObject: bind(kernel32, 'AssignProcessToJobObject', 'int', [PVOID, PVOID]),
    resumeThread: bind(kernel32, 'ResumeThread', 'uint32', [PVOID]),
    terminateProcess: bind(kernel32, 'TerminateProcess', 'int', [PVOID, 'uint32']),
    terminateJobObject: bind(kernel32, 'TerminateJobObject', 'int', [PVOID, 'uint32']),
    initializeProcThreadAttributeList: bind(kernel32, 'InitializeProcThreadAttributeList', 'int', [
      PVOID, 'uint32', 'uint32', PPVOID,
    ]),
    updateProcThreadAttribute: bind(kernel32, 'UpdateProcThreadAttribute', 'int', [
      PVOID, 'uint32', 'uintptr_t', PVOID, 'uintptr_t', PVOID, PVOID,
    ]),
    deleteProcThreadAttributeList: bind(kernel32, 'DeleteProcThreadAttributeList', 'void', [PVOID]),
    createAppContainerProfile: bind(userenv, 'CreateAppContainerProfile', 'int32', [
      'str16', 'str16', 'str16', PVOID, 'uint32', PVOID,
    ]),
    deleteAppContainerProfile: bind(userenv, 'DeleteAppContainerProfile', 'int32', ['str16']),
    convertSidToStringSidW: bind(advapi32, 'ConvertSidToStringSidW', 'int', [PVOID, PVOID]),
    convertStringSidToSidW: bind(advapi32, 'ConvertStringSidToSidW', 'int', ['str16', PVOID]),
    freeSid: bind(advapi32, 'FreeSid', PVOID, [PVOID]),
  }
  cachedBindings = b
  return b
}

function close(b, handle) {
  if (ptrValue(b.koffi, handle) !== null) {
    try { b.closeHandle(handle) } catch { /* best effort cleanup */ }
  }
}

function allocSlot(b, type) {
  return b.koffi.alloc(type, 1)
}

function createPipeChecked(b, label) {
  const readSlot = allocSlot(b, b.PPVOID)
  const writeSlot = allocSlot(b, b.PPVOID)
  try {
    if (!b.createPipe(readSlot, writeSlot, null, 0)) throw win32Error(b, `CreatePipe(${label})`)
    const read = b.koffi.decode(readSlot, b.PVOID)
    const write = b.koffi.decode(writeSlot, b.PVOID)
    if (ptrValue(b.koffi, read) === null || ptrValue(b.koffi, write) === null) {
      throw new Error(`CreatePipe(${label}) returned a null handle`)
    }
    return { read, write }
  } finally {
    b.koffi.free(readSlot)
    b.koffi.free(writeSlot)
  }
}

function createJob(b) {
  const job = b.createJobObjectW(null, null)
  if (ptrValue(b.koffi, job) === null) throw win32Error(b, 'CreateJobObjectW')
  try {
    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION (144 bytes on x64):
    // LimitFlags at +16, ActiveProcessLimit at +40.
    // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS.
    const info = Buffer.alloc(144)
    info.writeUInt32LE(0x2000 | 0x0008, 16)
    info.writeUInt32LE(64, 40)
    if (!b.setInformationJobObject(job, 9, info, info.length)) {
      throw win32Error(b, 'SetInformationJobObject')
    }
    return job
  } catch (error) {
    close(b, job)
    throw error
  }
}

function quoteArg(argument) {
  if (argument === '') return '""'
  if (!/[\s"]/u.test(argument)) return argument
  let quoted = '"'
  for (let i = 0; i < argument.length; i++) {
    let backslashes = 0
    while (i < argument.length && argument[i] === '\\') { backslashes++; i++ }
    if (i === argument.length) {
      quoted += '\\'.repeat(backslashes * 2)
    } else if (argument[i] === '"') {
      quoted += '\\'.repeat(backslashes * 2 + 1) + '"'
    } else {
      quoted += '\\'.repeat(backslashes) + argument[i]
    }
  }
  return quoted + '"'
}

function buildCommandLine(program, args) {
  return [program, ...args].map(quoteArg).join(' ')
}

function encodeEnvironment(env) {
  const entries = Object.entries(env).sort(([a], [c]) => {
    const x = a.toUpperCase()
    const y = c.toUpperCase()
    return x < y ? -1 : x > y ? 1 : 0
  })
  return Buffer.from(`${entries.map(([k, v]) => `${k}=${v}`).join('\0')}\0\0`, 'utf16le')
}

function createProfile(name) {
  const b = makeBindings()
  const ptrSlot = allocSlot(b, b.PPVOID)
  let sid = null
  try {
    const hr = b.createAppContainerProfile(name, name, 'DSH Code Sandbox', null, 0, ptrSlot)
    if (hr !== 0) {
      throw new Error(`CreateAppContainerProfile failed: HRESULT 0x${(hr >>> 0).toString(16)}`)
    }
    sid = b.koffi.decode(ptrSlot, b.PVOID)
    if (ptrValue(b.koffi, sid) === null) throw new Error('CreateAppContainerProfile returned a null SID')
    const strSlot = allocSlot(b, b.PPVOID)
    try {
      if (!b.convertSidToStringSidW(sid, strSlot)) throw win32Error(b, 'ConvertSidToStringSidW')
      const strPtr = b.koffi.decode(strSlot, b.PVOID)
      let sidString = ''
      try {
        // Koffi's decode() expects a concrete scalar type and an explicit
        // length for zero-terminated UTF-16 pointers ('str16' is for params).
        const units = b.koffi.decode(strPtr, 'uint16', 256)
        for (const unit of units) {
          if (unit === 0) break
          sidString += String.fromCharCode(unit)
        }
      } finally {
        b.localFree(strPtr)
      }
      if (!sidString) throw new Error('ConvertSidToStringSidW returned an empty SID')
      return { name, sid, sidString }
    } finally {
      b.koffi.free(strSlot)
    }
  } catch (error) {
    if (ptrValue(b.koffi, sid) !== null) b.freeSid(sid)
    throw error
  } finally {
    b.koffi.free(ptrSlot)
  }
}

function deleteProfile(profile) {
  if (!profile) return
  const b = makeBindings()
  try {
    const hr = b.deleteAppContainerProfile(profile.name)
    if (hr !== 0 && (hr >>> 0) !== 0x80070002) {
      // ERROR_FILE_NOT_FOUND is harmless for an already-removed profile.
      // Keep cleanup best-effort; the sandbox directory is removed separately.
    }
  } finally {
    if (ptrValue(b.koffi, profile.sid) !== null) b.freeSid(profile.sid)
  }
}

function allocateCapability(b, sidString) {
  const slot = allocSlot(b, b.PPVOID)
  try {
    if (!b.convertStringSidToSidW(sidString, slot)) throw win32Error(b, 'ConvertStringSidToSidW')
    return b.koffi.decode(slot, b.PVOID)
  } finally {
    b.koffi.free(slot)
  }
}

function makeStartupInfo(b, stdio, attrList) {
  const si = b.koffi.alloc(b.STARTUPINFOEXW, 1)
  b.koffi.encode(si, b.STARTUPINFOEXW, {
    cb: b.STARTUPINFOEXW.size,
    dwFlags: 0x00000100 | 0x00000001, // STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW
    wShowWindow: 0,
    hStdInput: stdio.stdinRead,
    hStdOutput: stdio.stdoutWrite,
    hStdError: stdio.stderrWrite,
    lpAttributeList: attrList,
  })
  return si
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * Create an AppContainer process and wait for it, with hard timeout and output caps.
 * @param {object} options
 * @param {string} options.executable absolute executable path
 * @param {string[]} options.args arguments (quoted for CreateProcess)
 * @param {string} options.cwd existing sandbox directory
 * @param {Record<string,string>} options.env explicit child environment
 * @param {bigint|number} options.packageSid AppContainer package SID from createProfile
 * @param {string[]} [options.capabilitySids] optional capability SID strings
 * @param {number} [options.timeoutMs] hard timeout
 * @param {number} [options.maxOutputBytes] per-stream bytes retained
 * @param {AbortSignal} [options.signal] cancellation signal
 */
async function spawnAndWait(options) {
  const b = makeBindings()
  const koffi = b.koffi
  const timeoutMs = Math.max(1, Math.trunc(options.timeoutMs ?? 30000))
  const maxBytes = Math.max(0, Math.trunc(options.maxOutputBytes ?? 65536))
  const started = Date.now()
  let timedOut = false
  let aborted = false
  let exitCode = null
  let stdoutText = ''
  let stderrText = ''
  let stdoutTruncated = false
  let stderrTruncated = false
  let processHandle = null
  let job = null
  let hThread = null
  let attrList = null
  let si = null
  let secBuf = null
  let capBuf = null
  let capSid = null
  let handleListBuf = null
  let procInfo = null
  let stdinPipe = null
  let stdoutPipe = null
  let stderrPipe = null
  const parentToClose = []
  const attrsInitialized = { value: false }

  try {
    const commandLine = options.commandLine ?? buildCommandLine(options.executable, options.args ?? [])
    const envBuffer = encodeEnvironment(options.env ?? {})

    job = createJob(b)
    stdinPipe = createPipeChecked(b, 'stdin')
    stdoutPipe = createPipeChecked(b, 'stdout')
    stderrPipe = createPipeChecked(b, 'stderr')
    // Only the three child ends become inheritable. stdout.read/stderr.read
    // and stdin.write stay private to this launcher.
    for (const h of [stdinPipe.read, stdoutPipe.write, stderrPipe.write]) {
      if (!b.setHandleInformation(h, 1, 1)) throw win32Error(b, 'SetHandleInformation')
    }
    parentToClose.push(stdinPipe.write, stdinPipe.read, stdoutPipe.write, stderrPipe.write)

    // PROC_THREAD_ATTRIBUTE_HANDLE_LIST (0x20002): allow only these 3 handles.
    handleListBuf = koffi.alloc(b.HANDLE_LIST, 1)
    koffi.encode(handleListBuf, b.HANDLE_LIST, {
      h0: stdinPipe.read, h1: stdoutPipe.write, h2: stderrPipe.write,
    })

    // PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES (0x20009).
    const caps = options.capabilitySids ?? []
    const capPointers = []
    for (const cap of caps) {
      const s = allocateCapability(b, cap)
      capPointers.push(s)
    }
    if (capPointers.length > 1) throw new Error('At most one optional network capability is supported')
    if (capPointers.length === 1) {
      capBuf = koffi.alloc(b.SID_AND_ATTRIBUTES, 1)
      koffi.encode(capBuf, b.SID_AND_ATTRIBUTES, { Sid: capPointers[0], Attributes: 0x00000004 })
      capSid = capPointers[0]
    }
    secBuf = koffi.alloc(b.SECURITY_CAPABILITIES, 1)
    koffi.encode(secBuf, b.SECURITY_CAPABILITIES, {
      AppContainerSid: options.packageSid,
      Capabilities: capPointers.length === 1 ? capBuf : null,
      CapabilityCount: capPointers.length,
      Reserved: 0,
    })

    const sizeSlot = allocSlot(b, 'uintptr_t')
    try {
      // Expected to report ERROR_INSUFFICIENT_BUFFER while filling sizeSlot.
      b.initializeProcThreadAttributeList(null, 2, 0, sizeSlot)
      const attrBytes = Number(koffi.decode(sizeSlot, 'uintptr_t'))
      if (!Number.isFinite(attrBytes) || attrBytes <= 0) throw new Error('InitializeProcThreadAttributeList returned invalid size')
      attrList = koffi.alloc('uint8', attrBytes)
      if (!b.initializeProcThreadAttributeList(attrList, 2, 0, sizeSlot)) throw win32Error(b, 'InitializeProcThreadAttributeList')
      attrsInitialized.value = true
      if (!b.updateProcThreadAttribute(attrList, 0, 0x20009, secBuf, koffi.sizeof(b.SECURITY_CAPABILITIES), null, null)) {
        throw win32Error(b, 'UpdateProcThreadAttribute(security capabilities)')
      }
      if (!b.updateProcThreadAttribute(attrList, 0, 0x20002, handleListBuf, koffi.sizeof(b.HANDLE_LIST), null, null)) {
        throw win32Error(b, 'UpdateProcThreadAttribute(handle list)')
      }
    } finally {
      koffi.free(sizeSlot)
    }

    si = makeStartupInfo(b, {
      stdinRead: stdinPipe.read, stdoutWrite: stdoutPipe.write, stderrWrite: stderrPipe.write,
    }, attrList)
    procInfo = koffi.alloc(b.PROCESS_INFORMATION, 1)
    const flags = 0x00000004 | 0x00000400 | 0x00080000 | 0x08000000
    // CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW
    if (!b.createProcessW(
      options.executable, commandLine, null, null, 1, flags, envBuffer, options.cwd, si, procInfo,
    )) {
      throw win32Error(b, 'CreateProcessW', `exe=${options.executable} cwd=${options.cwd}`)
    }
    const info = koffi.decode(procInfo, b.PROCESS_INFORMATION)
    processHandle = ptrValue(koffi, info.hProcess)
    hThread = ptrValue(koffi, info.hThread)
    if (processHandle === null || hThread === null) throw new Error('CreateProcessW returned null process/thread handles')

    // Parent copies of the child's ends are no longer needed after CreateProcess.
    while (parentToClose.length) close(b, parentToClose.pop())

    if (!b.assignProcessToJobObject(job, processHandle)) {
      throw win32Error(b, 'AssignProcessToJobObject')
    }
    if (b.resumeThread(hThread) === 0xffffffff) throw win32Error(b, 'ResumeThread')
    close(b, hThread)
    hThread = null
    // Attribute buffers can be released after process creation.
    if (attrList) { b.deleteProcThreadAttributeList(attrList); attrsInitialized.value = false; koffi.free(attrList); attrList = null }
    if (si) { koffi.free(si); si = null }
    if (secBuf) { koffi.free(secBuf); secBuf = null }
    if (capBuf) { koffi.free(capBuf); capBuf = null }
    if (handleListBuf) { koffi.free(handleListBuf); handleListBuf = null }
    if (capSid) { b.localFree(capSid); capSid = null }
    if (procInfo) { koffi.free(procInfo); procInfo = null }

    const deadline = started + timeoutMs
    const readSlot = allocSlot(b, 'uint32')
    const availSlot = allocSlot(b, 'uint32')
    const stdoutChunks = []
    const stderrChunks = []
    let stdoutBytes = 0
    let stderrBytes = 0
    const drainOne = (handle, chunks, state) => {
      while (true) {
        if (!b.peekNamedPipe(handle, null, 0, null, availSlot, null)) break
        const avail = koffi.decode(availSlot, 'uint32')
        if (!avail) break
        const want = Math.min(avail, 65536)
        const buf = Buffer.allocUnsafe(want)
        if (!b.readFile(handle, buf, want, readSlot, null)) break
        const n = koffi.decode(readSlot, 'uint32')
        if (!n) break
        const room = Math.max(0, maxBytes - state.bytes)
        if (room > 0) {
          const take = Math.min(room, n)
          chunks.push(Buffer.from(buf.subarray(0, take)))
          state.bytes += take
        }
        if (n > room) state.truncated = true
      }
    }
    const stdoutState = { bytes: 0, truncated: false }
    const stderrState = { bytes: 0, truncated: false }
    const drainBoth = () => {
      drainOne(stdoutPipe.read, stdoutChunks, stdoutState)
      drainOne(stderrPipe.read, stderrChunks, stderrState)
    }
    try {
      let exited = false
      for (;;) {
        drainBoth()
        const now = Date.now()
        if (options.signal?.aborted) { aborted = true; break }
        if (now >= deadline) { timedOut = true; break }
        const wait = Math.max(1, Math.min(25, deadline - now))
        const wr = b.waitForSingleObject(processHandle, wait)
        if (wr === 0) { exited = true; break }
        if (wr === 0xffffffff) throw win32Error(b, 'WaitForSingleObject')
      }
      if (!exited) {
        if (timedOut) {
          if (!b.terminateJobObject(job, 124)) b.terminateProcess(processHandle, 124)
          close(b, job); job = null
          b.waitForSingleObject(processHandle, 5000)
        } else {
          if (!b.terminateJobObject(job, 130)) b.terminateProcess(processHandle, 130)
          close(b, job); job = null
          b.waitForSingleObject(processHandle, 5000)
        }
      } else {
        // The main process exited; kill any descendants that inherited the
        // pipes so they cannot outlive the tool call.
        if (job) { b.terminateJobObject(job, 1); close(b, job); job = null }
      }
      // Flush pipe data that was already buffered before exit/termination.
      for (let i = 0; i < 8; i++) { drainBoth(); await sleep(8) }
      drainBoth()
      const exitSlot = allocSlot(b, 'uint32')
      try {
        if (!b.getExitCodeProcess(processHandle, exitSlot)) throw win32Error(b, 'GetExitCodeProcess')
        exitCode = koffi.decode(exitSlot, 'uint32')
      } finally {
        koffi.free(exitSlot)
      }
      if (timedOut) exitCode = 124
      if (aborted) exitCode = 130
      stdoutText = Buffer.concat(stdoutChunks).toString('utf8')
      stderrText = Buffer.concat(stderrChunks).toString('utf8')
      stdoutTruncated = stdoutState.truncated
      stderrTruncated = stderrState.truncated
    } finally {
      koffi.free(readSlot)
      koffi.free(availSlot)
    }
    return {
      exitCode, stdout: stdoutText, stderr: stderrText,
      timedOut, aborted, stdoutTruncated, stderrTruncated,
      durationMs: Date.now() - started,
    }
  } finally {
    if (attrsInitialized.value && attrList) {
      try { b.deleteProcThreadAttributeList(attrList) } catch { /* ignore */ }
    }
    for (const h of parentToClose) close(b, h)
    if (stdoutPipe) close(b, stdoutPipe.read)
    if (stderrPipe) close(b, stderrPipe.read)
    if (hThread) close(b, hThread)
    if (processHandle) close(b, processHandle)
    if (job) close(b, job)
    if (attrList) koffi.free(attrList)
    if (si) koffi.free(si)
    if (secBuf) koffi.free(secBuf)
    if (capBuf) koffi.free(capBuf)
    if (handleListBuf) koffi.free(handleListBuf)
    if (capSid) b.localFree(capSid)
    if (procInfo) koffi.free(procInfo)
  }
}

export {
  loadKoffi, makeBindings, createProfile, deleteProfile, spawnAndWait,
  buildCommandLine, quoteArg, lastErrorText,
}
