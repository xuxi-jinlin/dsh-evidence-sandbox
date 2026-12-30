import { CodeSandbox } from '../src/sandbox.js'

const sb = new CodeSandbox({ maxOutputBytes: 16384 })
const exec = { agent: { id: 'standalone-shell-diag' }, signal: new AbortController().signal }
const commands = [
  'echo abc>check.txt & type check.txt & echo TYPE_EXIT=%ERRORLEVEL%',
  'dir /b & echo DIR_EXIT=%ERRORLEVEL%',
  'dir /b . & echo DIRDOT_EXIT=%ERRORLEVEL%',
  'dir /b "%CD%" & echo DIRABS_EXIT=%ERRORLEVEL%',
  'for %F in (*) do @echo FILE=%F & echo FOR_EXIT=%ERRORLEVEL%',
  'findstr /n "." check.txt & echo FINDSTR_EXIT=%ERRORLEVEL%',
  'where /r . *.txt & echo WHERE_EXIT=%ERRORLEVEL%',
  'chcp 65001 >NUL & echo 中文UTF8 & type check.txt & echo UTF8_EXIT=%ERRORLEVEL%',
]
try {
  for (const command of commands) {
    const result = await sb.run('shell', { command }, exec, Promise.resolve(process.cwd()))
    console.log('CMD:', command)
    console.log(JSON.stringify(result))
  }
} finally { await sb.dispose() }
