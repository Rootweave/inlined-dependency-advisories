import { test } from 'node:test'
import assert from 'node:assert/strict'
import { recordsFromIndex } from '../scripts/records.mjs'

const rows = [
  { name: 'host', version: '1.0.0', inlined: [{ name: 'ws', version: '8.0.0', how: ['versioned-path'] }] },
  { name: 'host', version: '1.1.0', inlined: [{ name: 'ws', version: '8.0.0', how: ['bundler-comment', 'upstream-lockfile'] }, { name: 'qs', version: null, candidates: ['6.0.0', '6.1.0'], how: ['bundler-comment'] }] },
  { name: 'host', version: '1.2.0', inlined: [{ name: 'ws', version: '8.17.1', how: ['versioned-path'] }] },
  { name: 'other', version: '2.0.0', inlined: [{ name: 'ws', version: '8.0.0', how: ['versioned-path'] }] },
  { name: 'broken', version: '1.0.0', error: 'tarball not read' }
]
const advisories = new Map([['ws@8.0.0', ['GHSA-ws']], ['ws@8.17.1', []]])

test('records: affected releases, first fixed release, candidates ignored, OSV shape', () => {
  const recs = recordsFromIndex(rows, advisories, '2026-12-30T00:00:00Z')
  assert.equal(recs.length, 2)
  const host = recs.find((r) => r.affected[0].package.name === 'host')
  assert.match(host.id, /^x_IDA-[0-9a-f]{12}$/)
  assert.deepEqual(host.related, ['GHSA-ws'])
  assert.deepEqual(host.affected[0].versions, ['1.0.0', '1.1.0'])
  assert.deepEqual(host.affected[0].ranges, [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] }])
  assert.deepEqual(host.affected[0].database_specific.examined, ['1.0.0', '1.1.0', '1.2.0'])
  const other = recs.find((r) => r.affected[0].package.name === 'other')
  assert.equal(other.affected[0].ranges, undefined)
  // Stable ids: the same input gives the same ids.
  assert.deepEqual(recordsFromIndex(rows, advisories, 'x').map((r) => r.id).sort(), recs.map((r) => r.id).sort())
})

test('records: a release that OSV already lists under the same advisory is not counted', () => {
  const adv = new Map([['ws@8.0.0', ['GHSA-ws']], ['host@1.0.0', ['GHSA-ws']], ['host@1.1.0', ['GHSA-ws']]])
  const recs = recordsFromIndex(rows.filter((r) => r.name === 'host'), adv, 'x')
  assert.equal(recs.length, 0)
})

test('records: partial copies are marked from presence shares', () => {
  const adv = new Map([['ws@8.0.0', ['GHSA-ws']]])
  const presence = new Map([['other@2.0.0>ws@8.0.0', { share: 0.05, matched: 3, total: 60 }]])
  const [rec] = recordsFromIndex(rows.filter((r) => r.name === 'other'), adv, 'x', presence)
  assert.equal(rec.affected[0].database_specific.partial, true)
  assert.match(rec.summary, /part of the code/)
})

test('records: a first affected release found earlier sets introduced', () => {
  const adv = new Map([['ws@8.0.0', ['GHSA-ws']], ['ws@8.17.1', []]])
  const first = { 'host\u0000ws\u0000GHSA-ws': { introduced: '0.9.0', bounded: true, checked: ['0.8.0:false', '0.9.0:true'] } }
  const [rec] = recordsFromIndex(rows.filter((r) => r.name === 'host'), adv, 'x', new Map(), first)
  assert.deepEqual(rec.affected[0].ranges[0].events, [{ introduced: '0.9.0' }, { fixed: '1.2.0' }])
  assert.equal(rec.affected[0].database_specific.first_affected.bounded, true)
})
