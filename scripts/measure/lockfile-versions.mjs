// Usage: node scripts/measure/lockfile-versions.mjs OUT.jsonl [N] (sibling checkouts of editor-extension-audit and
// inlined-dependency-audit, built).
// Sample records whose inlined version comes from an upstream lockfile; compare the bundling release's code with nearby
// releases of the inlined package (eea's checkVersion; whole-package fingerprints of the bundling release).
import { readFileSync, appendFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
const eea = await import('../../../editor-extension-audit/dist/index.js')
const ida = await import('../../../inlined-dependency-audit/dist/index.js')
const { cachedFetcher } = await import('../../../inlined-dependency-audit/dist/cache.js')
const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const fetcher = cachedFetcher(globalThis.fetch, cache)
const printsOf = ida.packagePrints(fetcher, ida.cachedBytes(join(cache, 'tarballs')), [])
const dir = new URL('../../data', import.meta.url).pathname
const rows = new Map(readFileSync(`${dir}/index.jsonl`, 'utf8').split('\n').filter(Boolean).map(JSON.parse).map((r) => [`${r.name}@${r.version}`, r]))
const records = JSON.parse(readFileSync(`${dir}/records.json`, 'utf8'))
const pairs = new Map()
for (const r of records) {
  const a = r.affected[0]; const x = a.database_specific.inlined.name
  for (const [rv, vs] of Object.entries(a.database_specific.inlined.versions)) {
    const row = rows.get(`${a.package.name}@${rv}`)
    const inl = row?.inlined.find((i) => i.name === x && vs.includes(i.version))
    if (inl?.how?.includes('upstream-lockfile')) pairs.set(`${a.package.name}@${rv}>${x}@${inl.version}`, { host: a.package.name, hv: rv, name: x, version: inl.version })
  }
}
// Deterministic sample: every k-th pair, one per (host, inlined name).
const seen = new Set(); const sample = []
for (const p of [...pairs.values()].sort((a, b) => (a.host + a.name + a.hv < b.host + b.name + b.hv ? -1 : 1))) { const k = `${p.host}>${p.name}`; if (!seen.has(k)) { seen.add(k); sample.push(p) } }
const out = process.argv[2]; writeFileSync(out, '')
console.log(`${pairs.size} lockfile-derived pairs, ${sample.length} (host, package) combinations`)
for (const p of sample.slice(0, Number(process.argv[3] ?? 40))) {
  try {
    const host = await printsOf(p.host, p.hv)
    if (host === null) { appendFileSync(out, JSON.stringify({ ...p, result: 'host-unreadable' }) + '\n'); continue }
    const line = await eea.releaseLine(p.name, p.version, fetcher)
    if (line === null) { appendFileSync(out, JSON.stringify({ ...p, result: 'no-line' }) + '\n'); continue }
    const fp = { fingerprints: () => host.prints, containment: ida.containment }
    const c = await eea.checkVersion(p.name, p.version, line, ['x'], fp, printsOf)
    appendFileSync(out, JSON.stringify({ ...p, ...c }) + '\n')
  } catch (e) { appendFileSync(out, JSON.stringify({ ...p, error: String(e) }) + '\n') }
}
console.log('done')
