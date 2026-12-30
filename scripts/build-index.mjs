// Index: for each bundling package, the inlined packages (with versions) of each of its last N releases, from the npm
// tarballs, with inlined-dependency-audit's detection (exact sources, upstream lockfile at gitHead, module
// comparison; not fingerprints). Output: one JSON line per release.
// Usage: node scripts/build-index.mjs PACKAGES.txt N OUT.jsonl [--older]
// --older: the N releases before the earliest release already in OUT.jsonl (to find where a copy first appears).
// --popular: also the most-downloaded releases (npm's per-version weekly counts) until they cover 90% of the week's
// downloads, at most 40 - the versions projects actually install, not only the newest.
// (Temporary: imports inlined-dependency-audit from a sibling checkout until its npm release is approved.)
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { compareVersions } from '../../inlined-dependency-audit/dist/index.js'
import { indexRelease, registryDoc } from './release.mjs'

const [listFile, n, out, flag] = process.argv.slice(2)
const older = flag === '--older'
const popular = process.argv.includes('--popular')
const popularOf = async (name) => {
  const res = await fetch(`https://api.npmjs.org/versions/${encodeURIComponent(name)}/last-week`)
  if (!res.ok) { console.error(`${name}: download counts HTTP ${res.status}`); return [] }
  const counts = Object.entries((await res.json()).downloads ?? {}).filter(([v]) => !v.includes('-')).sort((a, b) => b[1] - a[1])
  const total = counts.reduce((n, [, c]) => n + c, 0)
  const out = []
  let acc = 0
  for (const [v, c] of counts) { if (out.length >= 40 || (total > 0 && acc / total >= 0.9)) break; out.push(v); acc += c }
  return out
}
const indexed = existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []
// Rows with an error are tried again (a transient failure must not drop a release for good).
const done = new Set(indexed.filter((r) => !r.error).map((r) => `${r.name}@${r.version}`))
for (const name of readFileSync(listFile, 'utf8').split('\n').filter(Boolean)) {
  const doc = await registryDoc(name)
  const all = Object.keys(doc.versions ?? {}).filter((v) => !v.includes('-')).sort(compareVersions)
  const mine = indexed.filter((r) => r.name === name).map((r) => r.version).sort(compareVersions)
  const newest = older && mine.length > 0
    ? all.filter((v) => compareVersions(v, mine[0]) < 0).slice(-Number(n))
    : all.slice(-Number(n))
  const releases = popular ? [...new Set([...newest, ...(await popularOf(name)).filter((v) => all.includes(v))])] : newest
  // Four releases at a time (tarball downloads dominate).
  const todo = releases.filter((v) => !done.has(`${name}@${v}`))
  let next = 0
  await Promise.all(Array.from({ length: Math.min(4, todo.length) }, async () => { while (next < todo.length) await one(todo[next++]) }))
  async function one (version) {
    appendFileSync(out, JSON.stringify(await indexRelease(name, version, doc.versions[version])) + '\n')
  }
}
