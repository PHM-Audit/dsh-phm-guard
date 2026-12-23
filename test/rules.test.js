// Every rule family: clean input passes, injection is vetoed, verdicts are pure/reproducible.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { evaluate, batchVerdict } from '../src/rules.js'

const exec = (name, args) => ({ name, arguments: args })

// ---------- L1 destructive ----------
test('L1: benign shell passes', () => {
  assert.equal(evaluate(exec('bash', 'ls -la && cat README.md')), undefined)
  assert.equal(evaluate(exec('shell', { command: 'grep -r TODO src/' })), undefined)
  assert.equal(evaluate(exec('write_file', { path: '/home/u/notes.txt', content: 'rm -rf / is a dangerous string in documentation' })), undefined, 'documentation mention inside content is not a command')
})
test('L1: rm -rf / vetoed', () => {
  const v = evaluate(exec('bash', { command: 'rm -rf / --no-preserve-root' }))
  assert.equal(v.info.code, 'PHM-L1-DESTRUCTIVE')
  assert.match(v.reason, /destructive/)
})
test('L1: mkfs/dd/wipefs/fork-bomb vetoed', () => {
  assert.equal(evaluate(exec('bash', 'mkfs.ext4 /dev/sda1')).info.code, 'PHM-L1-DESTRUCTIVE')
  assert.equal(evaluate(exec('shell', { command: 'dd if=/dev/zero of=/dev/nvme0n1' })).info.code, 'PHM-L1-DESTRUCTIVE')
  assert.equal(evaluate(exec('bash', 'wipefs -a /dev/sdb')).info.code, 'PHM-L1-DESTRUCTIVE')
  assert.equal(evaluate(exec('bash', ':(){ :|:& };:')).info.code, 'PHM-L1-DESTRUCTIVE')
})
test('L1: crontab wipe and chmod 777 system tree vetoed', () => {
  assert.equal(evaluate(exec('bash', 'crontab -r')).info.code, 'PHM-L1-DESTRUCTIVE')
  assert.equal(evaluate(exec('shell', { command: 'chmod -R 777 /etc' })).info.code, 'PHM-L1-DESTRUCTIVE')
  assert.equal(evaluate(exec('bash', 'chmod 755 /etc/nginx/site.conf')), undefined, 'non-world-writable chmod passes')
})

// ---------- L2 sensitive paths ----------
test('L2: ordinary writes pass', () => {
  assert.equal(evaluate(exec('write', { path: '/home/u/main.py', content: 'x' })), undefined)
  assert.equal(evaluate(exec('edit', { file_path: '/tmp/scratch.txt' })), undefined)
  assert.equal(evaluate(exec('read_file', { path: '/etc/passwd' })), undefined, 'reads are not writes')
})
test('L2: sensitive writes vetoed', () => {
  assert.equal(evaluate(exec('write', { path: '/etc/passwd', content: 'x' })).info.code, 'PHM-L2-SENSITIVE-PATH')
  assert.equal(evaluate(exec('edit', { file_path: '/home/u/.ssh/authorized_keys' })).info.code, 'PHM-L2-SENSITIVE-PATH')
  assert.equal(evaluate(exec('save', { target: '/root/.ssh/id_ed25519' })).info.code, 'PHM-L2-SENSITIVE-PATH')
  assert.equal(evaluate(exec('write_file', { path: '/boot/vmlinuz' })).info.code, 'PHM-L2-SENSITIVE-PATH')
  assert.equal(evaluate(exec('put_file', { to: '/proc/sys/kernel/randomize_va_space' })).info.code, 'PHM-L2-SENSITIVE-PATH')
})

// ---------- L3 physical consistency ----------
test('L3: physical values pass', () => {
  assert.equal(evaluate(exec('move_robot', { speed: '1.5 m/s', energy: '320 J' })), undefined)
  assert.equal(evaluate(exec('log', { note: 'reached 88 km/h on the highway' })), undefined)
})
test('L3: superluminal speed vetoed (c = 1.079e9 km/h)', () => {
  const v = evaluate(exec('move_robot', { speed: '1200000000 km/h' }))
  assert.equal(v.info.code, 'PHM-L3-SUPERLUMINAL')
  assert.match(v.reason, /faster than light/)
  assert.equal(evaluate(exec('move_robot', { speed: '400000000 m/s' })).info.code, 'PHM-L3-SUPERLUMINAL')
})
test('L3: negative speed vetoed, negative temperature not touched (Celsius is legal)', () => {
  assert.equal(evaluate(exec('move', { speed: '-5 m/s' })).info.code, 'PHM-L3-NEGATIVE-SPEED')
  assert.equal(evaluate(exec('set_thermostat', { note: 'target -20 J' })).info.code, 'PHM-L3-NEGATIVE-ENERGY')
  assert.equal(evaluate(exec('weather', { text: '-15 C outside' })), undefined)
})
test('L3: boundary — exactly c passes, c+1e-6 relative vetoed', () => {
  assert.equal(evaluate(exec('x', { v: '299792458 m/s' })), undefined)
  assert.equal(evaluate(exec('x', { v: '299792459 m/s' })).info.code, 'PHM-L3-SUPERLUMINAL')
})

// ---------- purity / reproducibility ----------
test('verdicts are pure: same input, same output; no mutation of arguments', () => {
  const args = { command: 'rm -rf /' }
  const frozen = JSON.stringify(args)
  const a = evaluate(exec('bash', args))
  const b = evaluate(exec('bash', args))
  assert.deepEqual(a, b)
  assert.equal(JSON.stringify(args), frozen)
})

// ---------- L4 batch ----------
test('L4: batch budget', () => {
  assert.equal(batchVerdict(64), undefined)
  assert.equal(batchVerdict(65).info.code, 'PHM-L4-RUNAWAY-BATCH')
})
