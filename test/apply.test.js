// apply() wiring test against a minimal fake ctx (the real contract is one method deep).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { apply, name, inject } from '../src/index.js'

test('plugin declares tools injection and registers exactly one guard', () => {
  assert.equal(name, 'phm-guard')
  assert.deepEqual(inject, ['tools'])
  const registered = []
  apply({ tools: { guard: (g) => registered.push(g) }, logger: { info: () => {} } })
  assert.equal(registered.length, 1)
  // the registered guard vetoes a destructive call and passes a benign one
  const g = registered[0]
  assert.equal(g({ name: 'bash', arguments: { command: 'rm -rf /' } }).info.code, 'PHM-L1-DESTRUCTIVE')
  assert.equal(g({ name: 'read_file', arguments: { path: '/etc/passwd' } }), undefined)
})

test('guard survives empty/odd executions without throwing', () => {
  const registered = []
  apply({ tools: { guard: (g) => registered.push(g) } })
  const g = registered[0]
  assert.equal(g(undefined), undefined)
  assert.equal(g({}), undefined)
  assert.equal(g({ name: 'x', arguments: null }), undefined)
})
