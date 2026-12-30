import { test } from 'node:test'
import assert from 'node:assert/strict'
import { recordsFromIndex } from '../scripts/records.mjs'

const rows = [
  { name: 'host', version: '1.0.0', inlined: [{ name: 'ws', version: '8.0.0', how: ['versioned-path'] }] },
  { name: 'host', version: '1.0.1', inlined: [{ name: 'ws', version: '8.0.0', how: ['bundler-comment', 'upstream-lockfile'] }, { name: 'qs', version: null, candidates: ['6.0.0', '6.1.0'], how: ['bundler-comment'] }] },
  { name: 'host', version: '1.0.2', inlined: [{ name: 'ws', version: '8.17.1', how: ['versioned-path'] }] },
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
  assert.deepEqual(host.affected[0].versions, ['1.0.0', '1.0.1'])
  assert.deepEqual(host.affected[0].ranges, [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.0.2' }] }])
  assert.deepEqual(host.affected[0].database_specific.examined, ['1.0.0', '1.0.1', '1.0.2'])
  const other = recs.find((r) => r.affected[0].package.name === 'other')
  assert.deepEqual(other.affected[0].ranges, [{ type: 'SEMVER', events: [{ introduced: '2.0.0' }, { last_affected: '2.0.0' }] }])
  // Stable ids: the same input gives the same ids.
  assert.deepEqual(recordsFromIndex(rows, advisories, 'x').map((r) => r.id).sort(), recs.map((r) => r.id).sort())
})

test('records: a release that OSV already lists under the same advisory is not counted', () => {
  const adv = new Map([['ws@8.0.0', ['GHSA-ws']], ['host@1.0.0', ['GHSA-ws']], ['host@1.0.1', ['GHSA-ws']]])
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

test('records: a first affected release found earlier in the same line sets introduced; other lines do not', () => {
  const r2 = [
    { name: 'h2', version: '2.5.3', inlined: [{ name: 'ws', version: '8.0.0', how: ['versioned-path'] }] },
    { name: 'h2', version: '2.5.4', inlined: [{ name: 'ws', version: '8.17.1', how: ['versioned-path'] }] }
  ]
  const adv = new Map([['ws@8.0.0', ['GHSA-ws']], ['ws@8.17.1', []]])
  const first = { 'h2\u0000ws\u0000GHSA-ws\u00002.5': { introduced: '2.5.1', bounded: true, checked: ['2.5.0:false', '2.5.1:true'] } }
  const [rec] = recordsFromIndex(r2, adv, 'x', new Map(), first)
  assert.deepEqual(rec.affected[0].ranges[0].events, [{ introduced: '2.5.1' }, { fixed: '2.5.4' }])
  const other = { 'h2\u0000ws\u0000GHSA-ws\u00002.5': { introduced: '2.4.9', bounded: true, checked: [] } }
  assert.deepEqual(recordsFromIndex(r2, adv, 'x', new Map(), other)[0].affected[0].ranges[0].events, [{ introduced: '2.5.3' }, { fixed: '2.5.4' }])
})

test('records: backport lines are judged separately (minor lines: 7.0.0 and 7.3.8 apart; 8.0 open)', () => {
  const r3 = [
    { name: 'v', version: '7.0.0', inlined: [{ name: 'sq', version: '1.8.0', how: ['versioned-path'] }] },
    { name: 'v', version: '7.3.8', inlined: [{ name: 'sq', version: '1.12.0', how: ['versioned-path'] }] },
    { name: 'v', version: '8.0.0', inlined: [{ name: 'sq', version: '1.8.0', how: ['versioned-path'] }] }
  ]
  const adv = new Map([['sq@1.8.0', ['GHSA-sq']], ['sq@1.12.0', []]])
  const [rec] = recordsFromIndex(r3, adv, 'x')
  assert.deepEqual(rec.affected[0].ranges.map((r) => r.events), [[{ introduced: '7.0.0' }, { last_affected: '7.0.0' }], [{ introduced: '8.0.0' }, { last_affected: '8.0.0' }]])
  // A non-newest line without a fix ends at its last affected release.
  // Within a minor line, a later patch release with a fixed copy is the fix.
  const r4 = [r3[0], { name: 'v', version: '7.0.1', inlined: [{ name: 'sq', version: '1.12.0', how: ['versioned-path'] }] }, r3[2]]
  assert.deepEqual(recordsFromIndex(r4, adv, 'x')[0].affected[0].ranges.map((r) => r.events), [[{ introduced: '7.0.0' }, { fixed: '7.0.1' }], [{ introduced: '8.0.0' }, { last_affected: '8.0.0' }]])
})

test('records: copies only in standalone builds are marked', () => {
  const r5 = [{ name: 's', version: '1.0.0', inlined: [{ name: 'ws', version: '8.0.0', how: ['sourcemap'], inEntryFiles: false }] }]
  const [rec] = recordsFromIndex(r5, new Map([['ws@8.0.0', ['GHSA-ws']]]), 'x')
  assert.equal(rec.affected[0].database_specific.standalone_only, true)
  assert.match(rec.summary, /only in standalone builds/)
})

test('records: releases with partial copies are listed when others are full', () => {
  const adv = new Map([['ws@8.0.0', ['GHSA-ws']], ['ws@8.17.1', []]])
  const presence = new Map([['host@1.0.0>ws@8.0.0', { share: 0.9, matched: 90, total: 100 }], ['host@1.0.1>ws@8.0.0', { share: 0.02, matched: 2, total: 100 }]])
  const [rec] = recordsFromIndex(rows.filter((r) => r.name === 'host'), adv, 'x', presence)
  assert.deepEqual(rec.affected[0].database_specific.partial_releases, ['1.0.1'])
  assert.equal(rec.affected[0].database_specific.partial, undefined)
  assert.match(rec.summary, /in some releases only part of it/)
})

test('records: an examined release in the middle of a line without the copy splits the range; unknown releases are not claimed', () => {
  const t = (v, inl) => ({ name: 't', version: v, inlined: inl })
  const pm = (v) => [{ name: 'picomatch', version: v, how: ['versioned-path'] }]
  const r6 = [
    t('8.2.0', pm('4.0.2')),
    t('8.2.1', [{ name: 'other', version: '1.0.0', how: ['versioned-path'] }]), // requires picomatch externally
    t('8.2.2', pm('4.0.2')),
    t('8.2.3', [{ name: 'picomatch', version: null, candidates: ['4.0.2', '4.0.3'], how: ['bundler-comment'] }]),
    t('8.2.4', pm('4.0.2'))
  ]
  const adv = new Map([['picomatch@4.0.2', ['GHSA-pm']]])
  const [rec] = recordsFromIndex(r6, adv, 'x')
  assert.deepEqual(rec.affected[0].ranges.map((r) => r.events), [
    [{ introduced: '8.2.0' }, { fixed: '8.2.1' }],
    [{ introduced: '8.2.2' }, { last_affected: '8.2.2' }],
    [{ introduced: '8.2.4' }, { last_affected: '8.2.4' }]
  ])
})
