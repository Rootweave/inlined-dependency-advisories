// The bundling packages to index: of the N npm packages with the most dependent packages (ecosyste.ms), those whose
// latest release names at least one inlined package (exact sources; inlined-dependency-audit's detection), and that
// have at least 10,000 downloads a week (the dependents ranking includes spam packages that depend on each other).
// Usage: node scripts/refresh-bundlers.mjs N OUT.txt   (keeps packages already in OUT.txt)
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { untar } from '../../inlined-dependency-audit/dist/fingerprint.js'
import { detectInlined, reachableFiles } from '../../inlined-dependency-audit/dist/index.js'
import { bytes, registryDoc } from './release.mjs'

const [n, out] = process.argv.slice(2)
const UA = { 'user-agent': 'inlined-dependency-advisories (+https://github.com/Rootweave/inlined-dependency-advisories)' }
const names = []
for (let page = 1; names.length < Number(n); page++) {
  const res = await fetch(`https://packages.ecosyste.ms/api/v1/registries/npmjs.org/packages?sort=dependent_packages_count&order=desc&per_page=100&page=${page}`, { headers: UA })
  if (!res.ok) throw new Error(`ecosyste.ms: HTTP ${res.status}`)
  const list = await res.json()
  if (!Array.isArray(list) || list.length === 0) break
  names.push(...list.map((p) => p.name))
}
const keep = new Set(existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean) : [])
let checked = 0
let k = 0
await Promise.all(Array.from({ length: 6 }, async () => {
  while (k < Math.min(names.length, Number(n))) {
    const name = names[k++]
    if (keep.has(name)) continue
    try {
      const doc = await registryDoc(name)
      const latest = doc['dist-tags']?.latest
      // Packages that publish only pre-releases are not indexed (build-index skips pre-releases).
      if (typeof latest !== 'string' || latest.includes('-')) continue
      const meta = latest ? doc.versions?.[latest] : undefined
      const tgz = meta ? await bytes(meta.dist.tarball) : null
      if (!tgz) continue
      const files = new Map()
      for (const [f, d] of untar(tgz, 32 << 20)) { const rel = f.replace(/^[^/]+\//, ''); if (rel.includes('node_modules/')) continue; if (/\.(c|m)?js(\.map)?$|(^|\/)package\.json$/.test(rel)) files.set(rel, new TextDecoder().decode(d)) }
      let manifest = { name }
      try { manifest = JSON.parse(files.get('package.json')) } catch {}
      if (detectInlined(manifest, files, reachableFiles(manifest, files)).length > 0) keep.add(name)
    } catch (e) { console.error(`${name}: ${e?.message ?? e}`) }
    checked++
  }
}))
// Downloads last week (npm's API), for every package kept (also those from an earlier list).
// null: not known (the API rate-limits: retried with a pause, then the package is kept rather than dropped).
const weekly = async (name) => {
  for (let attempt = 0; attempt < 4; attempt++) {
    const res = await fetch(`https://api.npmjs.org/downloads/point/last-week/${encodeURIComponent(name)}`)
    if (res.ok) return (await res.json()).downloads ?? 0
    if (res.status === 404) return 0
    await new Promise((resolve) => setTimeout(resolve, 5000 * (attempt + 1)))
  }
  return null
}
for (const name of [...keep]) {
  const d = await weekly(name)
  await new Promise((resolve) => setTimeout(resolve, 300))
  if (d !== null && d < 10000) { console.error(`${name}: ${d} downloads last week; left out`); keep.delete(name) }
}
writeFileSync(out, [...keep].sort().join('\n') + '\n')
console.log(`${checked} packages checked; ${keep.size} bundling packages in ${out}`)
