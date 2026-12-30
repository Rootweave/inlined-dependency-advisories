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

mkdirSync(outDir, { recursive: true })
const records = recordsFromIndex(rows, advisories, new Date().toISOString().replace(/\.\d+Z$/, 'Z'))
for (const r of records) writeFileSync(join(outDir, `${r.id}.json`), JSON.stringify(r, null, 1) + '\n')
// Records whose first affected release is the earliest examined one: older releases may be affected too (index them
// with build-index --older).
const open = records.filter((r) => r.affected[0].versions[0] === r.affected[0].database_specific.examined[0])
console.log(`${records.length} records from ${rows.length} releases; ${open.length} with the earliest examined release affected (packages: ${[...new Set(open.map((r) => r.affected[0].package.name))].join(', ')})`)
