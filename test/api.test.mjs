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
  const ids = [rec('x_IDA-000000000001', 'vite', [], ['8.0.0']), rec('x_IDA-000000000002', 'next', [], ['16.5.3'])]
  const r1 = await exportForOsvScanner(dir, { records: ids })
  assert.deepEqual([r1.existing, r1.added, r1.replaced], [true, 2, 0])
  // Again with one record changed and one withdrawn: replaced, not duplicated or kept.
  const changed = [{ ...ids[0], summary: 'changed' }]
  const r2 = await exportForOsvScanner(dir, { records: changed })
  assert.deepEqual([r2.added, r2.replaced], [1, 2])
  const entries = [...readZip(new Uint8Array(readFileSync(join(dir, 'osv-scalibr', 'npm', 'all.zip'))))]
  assert.deepEqual(entries.map((e) => e.name).sort(), ['GHSA-aaaa.json', 'x_IDA-000000000001.json'])
  assert.equal(JSON.parse(Buffer.from(entries.find((e) => e.name.startsWith('x_IDA')).data).toString()).summary, 'changed')
  // No existing archive: the download is used.
  const dir2 = mkdtempSync(join(tmpdir(), 'ida-adv-'))
  const r3 = await exportForOsvScanner(dir2, { records: ids, download: async () => base })
  assert.deepEqual([r3.existing, r3.added], [false, 2])
})

test('affects: OSV evaluation order - consecutive introduced events, unsorted events, ECOSYSTEM, introduced 0', () => {
  const r = (events, type = 'SEMVER') => ({ id: 'x', affected: [{ package: { ecosystem: 'npm', name: 'p' }, ranges: [{ type, events }] }] })
  assert.equal(affects(r([{ introduced: '1.0.0' }, { introduced: '2.0.0' }, { fixed: '2.1.0' }]), 'p', '1.5.0'), true)
  assert.equal(affects(r([{ fixed: '2.1.0' }, { introduced: '1.0.0' }]), 'p', '1.5.0'), true)
  assert.equal(affects(r([{ fixed: '2.1.0' }, { introduced: '1.0.0' }]), 'p', '2.1.0'), false)
  assert.equal(affects(r([{ introduced: '0' }, { last_affected: '1.2.3' }], 'ECOSYSTEM'), 'p', '0.0.1'), true)
  assert.equal(affects(r([{ introduced: '0' }, { last_affected: '1.2.3' }], 'ECOSYSTEM'), 'p', '1.2.4'), false)
  assert.equal(affects(r([{ introduced: '1.0.0' }], 'GIT'), 'p', '1.0.0'), false)
})

test('checkLockfile: an object without packages or dependencies is not a lockfile; an empty yarn.lock is', () => {
  assert.equal(checkLockfile('package-lock.json', '{}', all), null)
  assert.equal(checkLockfile('package-lock.json', '[1]', all), null)
  assert.deepEqual(checkLockfile('yarn.lock', '# yarn lockfile v1\n\n', all), [])
})

test('checkLockfile --production: development-only packages left out (npm lockfiles); other lockfiles -> null', () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/vite': { version: '8.0.1', dev: true }, 'node_modules/next': { version: '16.5.3' } } })
  assert.deepEqual(checkLockfile('package-lock.json', lock, all, { production: true }).map((f) => f.name), ['next'])
  assert.deepEqual(checkLockfile('package-lock.json', lock, all).map((f) => f.name), ['next', 'vite'])
  assert.equal(checkLockfile('yarn.lock', '# yarn lockfile v1\n', all, { production: true }), null)
})
