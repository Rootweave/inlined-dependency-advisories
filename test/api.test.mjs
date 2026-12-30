import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { advisoriesFor, affects, checkLockfile, exportForOsvScanner } from '../dist/index.js'
import { appendToZip, readZip, EMPTY_ZIP } from '../dist/zip.js'

const rec = (id, name, ranges, versions = []) => ({ id, related: ['GHSA-x'], summary: id, affected: [{ package: { ecosystem: 'npm', name }, ranges, versions }] })
const all = [
  rec('x_IDA-1', 'vite', [{ type: 'SEMVER', events: [{ introduced: '8.0.0' }, { fixed: '8.0.5' }] }, { type: 'SEMVER', events: [{ introduced: '8.1.0' }, { last_affected: '8.1.3' }] }, { type: 'SEMVER', events: [{ introduced: '8.3.0' }] }]),
  rec('x_IDA-2', 'next', [], ['16.5.3'])
]

test('affects: fixed, last_affected and open ranges per line; explicit versions; other names', () => {
  assert.equal(affects(all[0], 'vite', '8.0.4'), true)
  assert.equal(affects(all[0], 'vite', '8.0.5'), false)
  assert.equal(affects(all[0], 'vite', '8.1.3'), true)
  assert.equal(affects(all[0], 'vite', '8.1.4'), false)
  assert.equal(affects(all[0], 'vite', '8.2.0'), false)
  assert.equal(affects(all[0], 'vite', '8.4.6'), true)
  assert.equal(affects(all[0], 'vite', '7.9.9'), false)
  assert.equal(affects(all[1], 'next', '16.5.3'), true)
  assert.equal(affects(all[1], 'next', '16.5.2'), false)
  assert.equal(affects(all[0], 'vitest', '8.0.1'), false)
  assert.deepEqual(advisoriesFor('vite', '8.0.1', all).map((r) => r.id), ['x_IDA-1'])
})

test('checkLockfile: pinned bundling packages with records; not a lockfile -> null', () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/vite': { version: '8.0.1', dev: true }, 'node_modules/next': { version: '16.5.2' }, 'node_modules/ws': { version: '8.0.0' } } })
  assert.deepEqual(checkLockfile('package-lock.json', lock, all).map((f) => `${f.name}@${f.version}:${f.records.map((r) => r.id)}`), ['vite@8.0.1:x_IDA-1'])
  assert.equal(checkLockfile('package-lock.json', 'nope', all), null)
})

test('export: appends to an existing all.zip, not twice; zip stays readable', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ida-adv-'))
  mkdirSync(join(dir, 'osv-scalibr', 'npm'), { recursive: true })
  const base = appendToZip(EMPTY_ZIP, [{ name: 'GHSA-aaaa.json', data: Buffer.from('{"id":"GHSA-aaaa"}') }])
  writeFileSync(join(dir, 'osv-scalibr', 'npm', 'all.zip'), base)
  const r1 = await exportForOsvScanner(dir, { records: all })
  assert.deepEqual([r1.existing, r1.added, r1.alreadyThere], [true, 2, 0])
  const r2 = await exportForOsvScanner(dir, { records: all })
  assert.deepEqual([r2.added, r2.alreadyThere], [0, 2])
  const names = [...readZip(new Uint8Array(readFileSync(join(dir, 'osv-scalibr', 'npm', 'all.zip'))))].map((e) => e.name).sort()
  assert.deepEqual(names, ['GHSA-aaaa.json', 'x_IDA-1.json', 'x_IDA-2.json'])
  // No existing archive: the download is used.
  const dir2 = mkdtempSync(join(tmpdir(), 'ida-adv-'))
  const r3 = await exportForOsvScanner(dir2, { records: all, download: async () => base })
  assert.deepEqual([r3.existing, r3.added], [false, 2])
})
