// Index: for each bundling package, the inlined packages (with versions) of each of its last N releases, from the npm
// tarballs, with inlined-dependency-audit's detection (exact sources, upstream lockfile at gitHead, module
// comparison; not fingerprints). Output: one JSON line per release.
// Usage: node scripts/build-index.mjs PACKAGES.txt N OUT.jsonl [--older]
// --older: the N releases before the earliest release already in OUT.jsonl (to find where a copy first appears).
// (Temporary: imports inlined-dependency-audit from a sibling checkout until its npm release is approved.)
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { compareVersions } from '../../inlined-dependency-audit/dist/index.js'
import { indexRelease, registryDoc } from './release.mjs'

const [listFile, n, out, flag] = process.argv.slice(2)
const older = flag === '--older'
const indexed = existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []
// Rows with an error are tried again (a transient failure must not drop a release for good).
const done = new Set(indexed.filter((r) => !r.error).map((r) => `${r.name}@${r.version}`))
for (const name of readFileSync(listFile, 'utf8').split('\n').filter(Boolean)) {
  const doc = await registryDoc(name)
  const all = Object.keys(doc.versions ?? {}).filter((v) => !v.includes('-')).sort(compareVersions)
  const mine = indexed.filter((r) => r.name === name).map((r) => r.version).sort(compareVersions)
  const releases = older && mine.length > 0
    ? all.filter((v) => compareVersions(v, mine[0]) < 0).slice(-Number(n))
    : all.slice(-Number(n))
  // Four releases at a time (tarball downloads dominate).
  const todo = releases.filter((v) => !done.has(`${name}@${v}`))
  let next = 0
  await Promise.all(Array.from({ length: Math.min(4, todo.length) }, async () => { while (next < todo.length) await one(todo[next++]) }))
  async function one (version) {
    appendFileSync(out, JSON.stringify(await indexRelease(name, version, doc.versions[version])) + '\n')
  }
}
