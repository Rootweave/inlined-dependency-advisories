// For records whose earliest examined release is affected (open lower bound): the first release of the bundling
// package P whose inlined copy of X is affected by advisory A, by binary search over P's releases before the earliest
// examined one. Assumes that once P ships an affected copy, it keeps shipping one until the examined releases (true
// for copies that are updated forward; a release whose copy cannot be told stops the search, keeping the answer
// verified so far). Output: JSON { "P\u0000X\u0000A": { introduced, checked: [...], bounded: true|false } }.
// Usage: node scripts/first-affected.mjs RECORDS_DIR OUT.json
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../../inlined-dependency-audit/dist/cache.js'
import { cachedBytes, compareVersions, inlinedVersions } from '../../inlined-dependency-audit/dist/index.js'
import { lineOf } from './records.mjs'

const [dir, out] = process.argv.slice(2)
const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const fetcher = cachedFetcher(globalThis.fetch, cache)
const bytes = cachedBytes(join(cache, 'tarballs'))
const notes = []
const versionsCache = new Map()
const versionsAt = async (pkg, release, inlined) => {
  const key = `${pkg}@${release}>${inlined}`
  if (!versionsCache.has(key)) versionsCache.set(key, await inlinedVersions(pkg, release, inlined, fetcher, bytes, notes))
  return versionsCache.get(key)
}
const advCache = new Map()
const advisoriesOf = async (name, version) => {
  const key = `${name}@${version}`
  if (!advCache.has(key)) {
    const res = await (await fetch('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name, ecosystem: 'npm' }, version }) })).json()
    advCache.set(key, (res.vulns ?? []).map((v) => v.id))
  }
  return advCache.get(key)
}
const releasesCache = new Map()
const releasesOf = async (pkg) => {
  if (!releasesCache.has(pkg)) {
    const doc = await (await fetch(`https://registry.npmjs.org/${pkg.replace('/', '%2F')}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })).json()
    releasesCache.set(pkg, Object.keys(doc.versions ?? {}).filter((v) => !v.includes('-')).sort(compareVersions))
  }
  return releasesCache.get(pkg)
}

// Resumable: results so far are read from OUT.json and written after each record.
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
  if (result[key] !== undefined) continue
  const before = all.filter((v) => lineOf(v) === L && compareVersions(v, examinedL[0]) < 0)
  // affected(v): true, false, or null (cannot tell).
  const affected = async (v) => {
    const vs = await versionsAt(pkg, v, inlined)
    if (vs === null) return null
    if (vs.length === 0) return false
    for (const x of vs) if ((await advisoriesOf(inlined, x)).includes(advisory)) return true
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
  result[key] = { introduced, checked, bounded: !stopped && lo === hi }
  writeFileSync(out, JSON.stringify(result, null, 1) + '\n')
  console.log(`${pkg} > ${inlined} ${advisory} (${L}.x): introduced ${introduced}${stopped ? ' (search stopped: a release could not be told)' : ''} [${checked.length} probes]`)
  }
}
writeFileSync(out, JSON.stringify(result, null, 1) + '\n')
console.log(`${Object.keys(result).length} lower bounds; notes: ${notes.length}`)
