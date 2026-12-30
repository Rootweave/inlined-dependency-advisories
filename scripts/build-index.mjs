// Index: for each bundling package, the inlined packages (with versions) of each of its last N releases, from the npm
// tarballs, with inlined-dependency-audit's detection (exact sources, upstream lockfile at gitHead, module
// comparison; not fingerprints). Output: one JSON line per release.
// Usage: node scripts/build-index.mjs PACKAGES.txt N OUT.jsonl [--older]
// --older: the N releases before the earliest release already in OUT.jsonl (to find where a copy first appears).
// (Temporary: imports inlined-dependency-audit from a sibling checkout until its npm release is approved.)
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../../inlined-dependency-audit/dist/cache.js'
import { untar } from '../../inlined-dependency-audit/dist/fingerprint.js'
import { cachedBytes, chooseVersion, compareVersions, detectInlined, reachableFiles, upstreamLock } from '../../inlined-dependency-audit/dist/index.js'

const [listFile, n, out, flag] = process.argv.slice(2)
const older = flag === '--older'
const indexed = existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []
const done = new Set(indexed.map((r) => `${r.name}@${r.version}`))
const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const fetcher = cachedFetcher(globalThis.fetch, cache)
const bytes = cachedBytes(join(cache, 'tarballs'))
for (const name of readFileSync(listFile, 'utf8').split('\n').filter(Boolean)) {
  const doc = await (await fetch(`https://registry.npmjs.org/${name.replace('/', '%2F')}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })).json()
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
    const rec = { name, version }
    try {
      const meta = doc.versions[version]
      const tgz = await bytes(meta.dist.tarball)
      const files = new Map()
      for (const [f, d] of untar(tgz, 32 << 20)) { const rel = f.replace(/^[^/]+\//, ''); if (rel.includes('node_modules/')) continue; if (/\.(c|m)?js(\.map)?$|(^|\/)package\.json$/.test(rel)) files.set(rel, new TextDecoder().decode(d)) }
      let manifest = { name, version }
      try { manifest = JSON.parse(files.get('package.json')) } catch {}
      // With the files the entry points load: copies only in standalone builds are marked (inEntryFiles: false).
      const inlined = detectInlined(manifest, files, reachableFiles(manifest, files))
      const notes = []
      if (inlined.some((i) => i.version === null)) {
        const lock = await upstreamLock(name, version, fetcher, notes)
        rec.lockfile = lock ? `${lock.refKind}:${lock.file}` : null
        for (const i of inlined.filter((x) => x.version === null)) {
          const vs = [...(lock?.versions.get(i.name) ?? [])].sort(compareVersions)
          if (vs.length === 1) { i.version = vs[0]; i.evidence.push({ kind: 'upstream-lockfile', file: rec.lockfile }) } else if (vs.length > 1) {
            const modules = (i.modules ?? []).map((m) => ({ path: m.path, code: (files.get(m.file) ?? '').slice(m.start, m.end) }))
            const c = await chooseVersion(i.name, vs, modules, fetcher, bytes, notes)
            if (c.version) { i.version = c.version; i.evidence.push({ kind: 'module-comparison', file: '' }) } else i.candidates = c.remaining
          }
        }
      }
      rec.inlined = inlined.map((i) => ({ name: i.name, version: i.version, ...(i.candidates ? { candidates: i.candidates } : {}), how: [...new Set(i.evidence.map((e) => e.kind))], ...(i.inEntryFiles === false ? { inEntryFiles: false } : {}) }))
      if (notes.length) rec.notes = notes.slice(0, 5)
    } catch (e) { rec.error = String(e?.message ?? e).slice(0, 200) }
    appendFileSync(out, JSON.stringify(rec) + '\n')
  }
}
