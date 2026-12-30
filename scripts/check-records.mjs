// Independent check of records: for a sample, is the inlined package's code (at the stated version) in the bundling
// package's release by code fingerprints (inlined-dependency-audit's winnowing)? Usage: node scripts/check-records.mjs RECORDS_DIR [N]
import { readdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../../inlined-dependency-audit/dist/cache.js'
import { cachedBytes, containment, inBundleByFingerprints, packagePrints } from '../../inlined-dependency-audit/dist/index.js'

const [dir, n = '20'] = process.argv.slice(2)
const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const printsOf = packagePrints(cachedFetcher(globalThis.fetch, cache), cachedBytes(join(cache, 'tarballs')), [])
// Deterministic sample: every k-th record by id, one per (package, inlined name, version).
const files = readdirSync(dir).sort()
const seen = new Set()
const sample = []
for (const f of files) {
  const r = JSON.parse(readFileSync(join(dir, f), 'utf8'))
  const a = r.affected[0]
  const release = a.versions[a.versions.length - 1]
  const inl = a.database_specific.inlined
  const v = inl.versions[release][0]
  const key = `${a.package.name}@${release}>${inl.name}@${v}`
  if (!seen.has(key)) { seen.add(key); sample.push({ host: a.package.name, release, name: inl.name, version: v, how: a.database_specific.evidence[release] }) }
}
const step = Math.max(1, Math.floor(sample.length / Number(n)))
let ok = 0, no = 0, small = 0
for (const s of sample.filter((_, k) => k % step === 0).slice(0, Number(n))) {
  const host = await printsOf(s.host, s.release)
  const pkg = await printsOf(s.name, s.version)
  if (!host || !pkg) { console.log('unreadable', s); continue }
  const c = containment(pkg.prints, host.prints, 1)
  const verdict = c.total < 20 ? 'too small' : inBundleByFingerprints(c) ? 'confirmed' : 'not confirmed'
  if (verdict === 'confirmed') ok++; else if (verdict === 'too small') small++; else no++
  console.log(`${verdict.padEnd(13)} ${s.host}@${s.release} > ${s.name}@${s.version} share ${c.share.toFixed(3)} (${c.matched}/${c.total}) [${s.how}]`)
}
console.log(JSON.stringify({ confirmed: ok, notConfirmed: no, tooSmall: small, of: sample.length }))
