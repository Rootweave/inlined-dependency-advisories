// For records whose earliest examined release is affected (open lower bound): the first release of the bundling
// package P whose inlined copy of X is affected by advisory A, by binary search over P's releases before the earliest
// examined one. Assumes that once P ships an affected copy, it keeps shipping one until the examined releases (true
// for copies that are updated forward; a release whose copy cannot be told stops the search, keeping the answer
// verified so far). Output: JSON { "P\u0000X\u0000A": { introduced, checked: [...], bounded: true|false } }.
// Usage: node scripts/first-affected.mjs RECORDS_DIR OUT.json
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { compareVersions } from '../../inlined-dependency-audit/dist/index.js'
import { lineOf } from './records.mjs'
import { indexRelease, registryDoc } from './release.mjs'

const [dir, out] = process.argv.slice(2)
// Index rows of probed releases (same evidence as the index), advisories of inlined versions, releases.
const rowCache = new Map()
const docs = new Map()
const docOf = async (pkg) => { if (!docs.has(pkg)) docs.set(pkg, await registryDoc(pkg)); return docs.get(pkg) }
const rowAt = async (pkg, release) => {
  const key = `${pkg}@${release}`
  if (!rowCache.has(key)) rowCache.set(key, await indexRelease(pkg, release, (await docOf(pkg)).versions[release]))
  return rowCache.get(key)
}
const advCache = new Map()
const advisoriesOf = async (name, version) => {
  const key = `${name}@${version}`
  if (!advCache.has(key)) {
    const res = await fetch('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name, ecosystem: 'npm' }, version }) })
    if (!res.ok) throw new Error(`OSV: HTTP ${res.status}`)
    advCache.set(key, ((await res.json()).vulns ?? []).map((v) => v.id))
  }
  return advCache.get(key)
}
const releasesOf = async (pkg) => Object.keys((await docOf(pkg)).versions ?? {}).filter((v) => !v.includes('-')).sort(compareVersions)

// Resumable: results so far are read from OUT.json and written after each record; keys no record uses any more are
// dropped at the end.
const visited = new Set()
let result = {}
try { result = JSON.parse(readFileSync(out, 'utf8')) } catch {}
for (const f of readdirSync(dir).sort()) {
  const r = JSON.parse(readFileSync(join(dir, f), 'utf8'))
  const a = r.affected[0]
  const examined = a.database_specific.examined
  const pkg = a.package.name
  const inlined = a.database_specific.inlined.name
  const advisory = r.related[0]
  const all = await releasesOf(pkg)
  // Each release line whose first examined release is affected: search that line's earlier releases.
  for (const L of Object.keys(a.database_specific.lines ?? {})) {
  const examinedL = examined.filter((v) => lineOf(v) === L)
  const affectedL = a.versions.filter((v) => lineOf(v) === L)
  if (examinedL.length === 0 || affectedL[0] !== examinedL[0]) continue
  const key = `${pkg}\u0000${inlined}\u0000${advisory}\u0000${L}`
  visited.add(key)
  // Results are reused only while the line's first examined release (the anchor) is the same.
  if (result[key] !== undefined && result[key].anchor === examinedL[0]) continue
  const before = all.filter((v) => lineOf(v) === L && compareVersions(v, examinedL[0]) < 0)
  // affected(v): true, false, or null (cannot tell).
  // Exact evidence only, as in the records: a copy without an exact version, or a release that cannot be read, cannot
  // be told; no copy at all counts as unaffected only if the release names other inlined packages.
  const affected = async (v) => {
    const row = await rowAt(pkg, v)
    if (row.error !== undefined) return null
    const copies = row.inlined.filter((i) => i.name === inlined)
    if (copies.length === 0) return row.inlined.length > 0 ? false : null
    if (copies.some((i) => !i.version)) return null
    for (const c of copies) if ((await advisoriesOf(inlined, c.version)).includes(advisory)) return true
    return false
  }
  // Galloping back from the earliest examined release (1, 2, 4, ... releases before it) while releases are affected;
  // then a binary search between the last affected and the first unaffected one. Probes stay near the examined
  // releases, where the bundles still look alike (a release far back often cannot be told at all).
  const checked = []
  let stopped = false
  let hi = before.length // before[hi] (or examined[0]) is affected
  let lo = before.length
  for (let step = 1; ; step *= 2) {
    const idx = before.length - step
    if (idx < 0) { lo = 0; break }
    const res = await affected(before[idx])
    checked.push(`${before[idx]}:${res}`)
    if (res === true) { hi = idx; continue }
    if (res === null) stopped = true
    lo = idx + 1
    break
  }
  while (!stopped && lo < hi) {
    const mid = Math.floor((lo + hi) / 2)
    const res = await affected(before[mid])
    checked.push(`${before[mid]}:${res}`)
    if (res === true) hi = mid
    else if (res === false) lo = mid + 1
    else { stopped = true; break }
  }
  const introduced = before[hi] ?? examinedL[0]
  // Bounded: an unaffected release (or the line's first release) was found right before `introduced`.
  result[key] = { introduced, checked, bounded: !stopped && lo === hi, anchor: examinedL[0] }
  writeFileSync(out, JSON.stringify(result, null, 1) + '\n')
  console.log(`${pkg} > ${inlined} ${advisory} (${L}.x): introduced ${introduced}${stopped ? ' (search stopped: a release could not be told)' : ''} [${checked.length} probes]`)
  }
}
for (const k of Object.keys(result)) if (!visited.has(k)) delete result[k]
writeFileSync(out, JSON.stringify(result, null, 1) + '\n')
console.log(`${Object.keys(result).length} lower bounds`)
