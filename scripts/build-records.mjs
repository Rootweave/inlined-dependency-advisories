// OSV-format records from the index (ids "x_IDA-...": the OSV schema reserves unregistered prefixes to "x_"): per (bundling package P, inlined package X, advisory A of X), the releases of P
// whose inlined copy of X is affected by A, and the first later release whose copy is not (or that no longer inlines X
// while still naming what it inlines). Only exact versions count (stated in the files, single in the lockfile, or
// chosen by module comparison); candidate sets are left out. Only the releases in the index were examined: the record
// lists them (affected[].versions) and says so (database_specific.examined).
// Usage: node scripts/build-records.mjs INDEX.jsonl OUTDIR
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { recordsFromIndex } from './records.mjs'
const [indexFile, outDir] = process.argv.slice(2)
const rows = readFileSync(indexFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((r) => !r.error)

// OSV advisories of every exact inlined (name, version).
// (Also the bundling packages' own releases: advisories that already name them are not repeated.)
const pairs = [...new Set([...rows.flatMap((r) => r.inlined.filter((i) => i.version).map((i) => `${i.name}@${i.version}`)), ...rows.map((r) => `${r.name}@${r.version}`)])]
const advisories = new Map()
for (let k = 0; k < pairs.length; k += 500) {
  const chunk = pairs.slice(k, k + 500).map((p) => { const at = p.lastIndexOf('@'); return [p.slice(0, at), p.slice(at + 1)] })
  const res = await (await fetch('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: chunk.map(([name, version]) => ({ package: { name, ecosystem: 'npm' }, version })) }) })).json()
  if (!Array.isArray(res.results) || res.results.length !== chunk.length) throw new Error('OSV: short answer')
  chunk.forEach(([n, v], j) => advisories.set(`${n}@${v}`, (res.results[j].vulns ?? []).map((x) => x.id)))
}

// Presence: the share of each affected inlined version's code fingerprints found in the bundling release (from npm
// tarballs; inlined-dependency-audit's winnowing).
const presence = new Map()
if (!process.argv.includes('--no-presence')) {
  const { homedir } = await import('node:os')
  const { cachedFetcher } = await import('../../inlined-dependency-audit/dist/cache.js')
  const ida = await import('../../inlined-dependency-audit/dist/index.js')
  const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
  const printsOf = ida.packagePrints(cachedFetcher(globalThis.fetch, cache), ida.cachedBytes(join(cache, 'tarballs')), [])
  const draft = recordsFromIndex(rows, advisories, 'x')
  const keys = new Set()
  for (const r of draft) { const a = r.affected[0]; for (const [rv, vs] of Object.entries(a.database_specific.inlined.versions)) for (const v of vs) keys.add(`${a.package.name}@${rv}>${a.database_specific.inlined.name}@${v}`) }
  for (const k of keys) {
    const [host, inl] = k.split('>')
    const ha = host.lastIndexOf('@'); const ia = inl.lastIndexOf('@')
    const hp = await printsOf(host.slice(0, ha), host.slice(ha + 1))
    const ip = await printsOf(inl.slice(0, ia), inl.slice(ia + 1))
    // null: could not be computed (the record says so instead of looking complete).
    presence.set(k, hp && ip ? ida.containment(ip.prints, hp.prints, 1) : null)
  }
}
mkdirSync(outDir, { recursive: true })
// First affected releases found before the examined ones (scripts/first-affected.mjs), if computed.
const firstFile = join(indexFile, '..', 'first-affected.json')
let firstAffected = {}
try { firstAffected = JSON.parse(readFileSync(firstFile, 'utf8')) } catch {}
const built = recordsFromIndex(rows, advisories, new Date().toISOString().replace(/\.\d+Z$/, 'Z'), presence, firstAffected)
// Stable timestamps: a record keeps its `published`, and its `modified` unless its content changed (otherwise every
// build would rewrite every record).
let previous = new Map()
try { previous = new Map(JSON.parse(readFileSync(new URL('../data/records.json', import.meta.url), 'utf8')).map((r) => [r.id, r])) } catch {}
const content = (r) => JSON.stringify({ ...r, modified: undefined, published: undefined })
const records = built.map((r) => {
  const old = previous.get(r.id)
  if (old === undefined) return r
  return { ...r, published: old.published, modified: content(old) === content(r) ? old.modified : r.modified }
})
for (const r of records) writeFileSync(join(outDir, `${r.id}.json`), JSON.stringify(r, null, 1) + '\n')
// --package-data: also the files the npm package ships (data/records.json, data/info.json).
if (process.argv.includes('--package-data')) {
  const sorted = [...records].sort((a, b) => (a.id < b.id ? -1 : 1))
  writeFileSync(new URL('../data/records.json', import.meta.url), JSON.stringify(sorted) + '\n')
  const pkgs = [...new Set(rows.map((r) => r.name))].sort()
  writeFileSync(new URL('../data/info.json', import.meta.url), JSON.stringify({
    built: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    index: indexFile.replace(/^.*\//, ''),
    packages: pkgs.length,
    releases: rows.length,
    records: sorted.length,
    partial: sorted.filter((r) => r.affected[0].database_specific.partial).length,
    standaloneOnly: sorted.filter((r) => r.affected[0].database_specific.standalone_only).length
  }, null, 1) + '\n')
}
// Records whose first affected release is the earliest examined one: older releases may be affected too (index them
// with build-index --older).
// A line is open when no search found an unaffected release (or the line's start) before its first affected one.
const open = records.filter((r) => Object.values(r.affected[0].database_specific.lines).some((l) => l.first_affected?.bounded !== true && l.runs[0].introduced === r.affected[0].database_specific.examined.find((v) => v.split('.').slice(0, 2).join('.') === l.runs[0].introduced.split('.').slice(0, 2).join('.'))))
const unbounded = records.filter((r) => Object.values(r.affected[0].database_specific.lines).some((l) => l.first_affected !== undefined && l.first_affected.bounded !== true))
console.log(`${records.length} records (${records.filter((r) => r.affected[0].database_specific.partial).length} partial) from ${rows.length} releases; ${open.length} with a line not searched yet, ${unbounded.length} with a search that stopped early (packages: ${[...new Set([...open, ...unbounded].map((r) => r.affected[0].package.name))].join(', ')})`)
