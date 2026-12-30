import test from 'node:test'
import assert from 'node:assert/strict'
import { apply, inject, name } from '../index.js'

test('registers the three sandbox tools with shared self-check guidance and canonical output schema', async () => {
  const definitions = new Map()
  const listeners = new Map()
  const ctx = {
    tools: { register(definition) { definitions.set(definition.name, definition); return () => definitions.delete(definition.name) } },
    workingDirectory: { async ensure() { throw new Error('not called in this metadata test') } },
    on(event, callback) { listeners.set(event, callback) },
  }

  assert.equal(name, 'code-sandbox')
  assert.deepEqual(inject, ['tools', 'workingDirectory'])
  apply(ctx, { allowNetwork: false })
  assert.deepEqual([...definitions.keys()].sort(), ['run_node', 'run_python', 'run_shell'])

  for (const definition of definitions.values()) {
    assert.match(definition.description, /必须先调用本沙箱工具实测/)
    assert.match(definition.description, /exitCode !== 0/)
    assert.equal(definition.guidance.section, 'tool:code-sandbox')
    assert.equal(definition.guidance.text, definitions.get('run_python').guidance.text)
    assert.equal(definition.output.schema.type, 'object')
    assert.deepEqual(definition.output.schema.required, [
      'exitCode', 'stdout', 'stderr', 'durationMs', 'timedOut', 'changedFiles',
      'stdoutTruncated', 'stderrTruncated', 'aborted',
    ])
    assert.equal(definition.host, undefined, 'local sandbox tools must not claim remote host support')
  }
  assert.ok(definitions.get('run_shell').parameters.required.includes('command'))
  assert.deepEqual(definitions.get('run_python').parameters.required, [], 'code/script/args/inputFiles are optional at the JSON-schema layer; execute enforces code xor script')
  assert.deepEqual(definitions.get('run_node').parameters.required, [])
  assert.equal(definitions.get('run_python').parameters.properties.script.type, 'string')
  assert.equal(definitions.get('run_node').parameters.properties.language.enum.includes('ts'), true)

  await listeners.get('dispose')()
  assert.equal(definitions.size, 0)
})

test('invalid inline call is rejected with a clear error instead of starting untrusted code', async () => {
  const definitions = new Map()
  const ctx = {
    tools: { register(definition) { definitions.set(definition.name, definition); return () => {} } },
    workingDirectory: { async ensure() { return process.cwd() } },
    on() {},
  }
  apply(ctx, {})
  await assert.rejects(
    definitions.get('run_python').execute({}, { agent: { id: 'invalid-call-test' } }),
    /requires exactly one of code or script/,
  )
})
