// OSV-format records from the index (ids "x_IDA-...": the OSV schema reserves unregistered prefixes to "x_"): per (bundling package P, inlined package X, advisory A of X), the releases of P
// whose inlined copy of X is affected by A, and the first later release whose copy is not (or that no longer inlines X
// while still naming what it inlines). Only exact versions count (stated in the files, single in the lockfile, or
// chosen by module comparison); candidate sets are left out. Only the releases in the index were examined: the record
// lists them (affected[].versions) and says so (database_specific.examined).
// Usage: node scripts/build-records.mjs INDEX.jsonl OUTDIR
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const [indexFile, outDir] = process.argv.slice(2)
const cmp = (a, b) => { const pa = a.split('.').map(Number); const pb = b.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0) } return 0 }
const rows = readFileSync(indexFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((r) => !r.error)
const byPkg = new Map()
for (const r of rows) { const list = byPkg.get(r.name) ?? []; list.push(r); byPkg.set(r.name, list) }
for (const list of byPkg.values()) list.sort((a, b) => cmp(a.version, b.version))

// OSV advisories of every exact inlined (name, version).
const pairs = [...new Set(rows.flatMap((r) => r.inlined.filter((i) => i.version).map((i) => `${i.name}@${i.version}`)))]
const advisories = new Map()
for (let k = 0; k < pairs.length; k += 500) {
  const chunk = pairs.slice(k, k + 500).map((p) => { const at = p.lastIndexOf('@'); return [p.slice(0, at), p.slice(at + 1)] })
  const res = await (await fetch('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: chunk.map(([name, version]) => ({ package: { name, ecosystem: 'npm' }, version })) }) })).json()
  if (!Array.isArray(res.results) || res.results.length !== chunk.length) throw new Error('OSV: short answer')
  chunk.forEach(([n, v], j) => advisories.set(`${n}@${v}`, (res.results[j].vulns ?? []).map((x) => x.id)))
}

mkdirSync(outDir, { recursive: true })
const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z')
let count = 0
for (const [pkg, releases] of byPkg) {
  // (X, A) -> releases of pkg affected, with X's versions there.
  const affected = new Map()
  for (const r of releases) {
    for (const i of r.inlined) {
      if (!i.version) continue
      for (const a of advisories.get(`${i.name}@${i.version}`) ?? []) {
        const key = `${i.name}\u0000${a}`
        const e = affected.get(key) ?? { inlined: i.name, advisory: a, releases: new Map() }
        const vs = e.releases.get(r.version) ?? new Set()
        vs.add(i.version)
        e.releases.set(r.version, vs)
        affected.set(key, e)
      }
    }
  }
  for (const e of affected.values()) {
    const affectedVersions = [...e.releases.keys()].sort(cmp)
    const last = affectedVersions[affectedVersions.length - 1]
    // First examined release after the last affected one whose copy of X is exact and not affected by A, or that
    // names inlined packages but not X.
    const fixed = releases.find((r) => {
      if (cmp(r.version, last) <= 0) return false
      const copies = r.inlined.filter((i) => i.name === e.inlined)
      if (copies.length === 0) return r.inlined.length > 0
      return copies.every((i) => i.version && !(advisories.get(`${i.name}@${i.version}`) ?? []).includes(e.advisory))
    })
    const id = `x_IDA-${createHash('sha256').update(`${pkg}\u0000${e.inlined}\u0000${e.advisory}`).digest('hex').slice(0, 12)}`
    const inlinedVersions = [...new Set([...e.releases.values()].flatMap((s) => [...s]))].sort(cmp)
    const record = {
      schema_version: '1.6.0',
      id,
      modified: now,
      published: now,
      related: [e.advisory],
      summary: `${pkg} inlines ${e.inlined} ${inlinedVersions.join(', ')}, affected by ${e.advisory}`,
      details: `Releases of the npm package ${pkg} ship a copy of ${e.inlined} (${inlinedVersions.join(', ')}) inside their own files, without declaring it as a dependency, so lockfile-based scanners do not report ${e.advisory} for projects that install ${pkg}. ${fixed ? `${pkg} ${fixed.version} is the first examined release whose copy is not affected.` : `No examined release of ${pkg} ships a copy that is not affected.`} An affected version range of the inlined package does not mean that ${pkg} uses the vulnerable code in an exploitable way.`,
      affected: [{
        package: { ecosystem: 'npm', name: pkg, purl: `pkg:npm/${pkg.replace(/^@/, '%40')}` },
        ...(fixed ? { ranges: [{ type: 'SEMVER', events: [{ introduced: affectedVersions[0] }, { fixed: fixed.version }] }] } : {}),
        versions: affectedVersions,
        database_specific: {
          inlined: { name: e.inlined, versions: Object.fromEntries([...e.releases].map(([rv, s]) => [rv, [...s].sort(cmp)])) },
          examined: releases.map((r) => r.version),
          evidence: Object.fromEntries(releases.filter((r) => e.releases.has(r.version)).map((r) => [r.version, r.inlined.filter((i) => i.name === e.inlined && i.version).map((i) => i.how.join('+'))]))
        }
      }],
      references: [
        { type: 'ADVISORY', url: `https://osv.dev/vulnerability/${e.advisory}` },
        { type: 'WEB', url: 'https://github.com/Rootweave/inlined-dependency-advisories' }
      ],
      database_specific: { source: 'inlined-dependency-advisories', note: 'Only the releases listed in affected[0].database_specific.examined were examined; releases before the first of them may be affected too.' }
    }
    writeFileSync(join(outDir, `${id}.json`), JSON.stringify(record, null, 1) + '\n')
    count++
  }
}
console.log(`${count} records from ${rows.length} releases of ${byPkg.size} packages`)
