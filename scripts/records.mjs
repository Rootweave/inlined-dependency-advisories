// Records from an index (pure: no network). See build-records.mjs.
import { createHash } from 'node:crypto'

export const cmp = (a, b) => { const pa = a.split('.').map(Number); const pb = b.split('.').map(Number); for (let i = 0; i < 3; i++) { if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0) } return 0 }

/**
 * rows: index lines; advisories: Map "name@version" -> advisory ids (of inlined packages and, if known, of the
 * bundling packages' releases themselves); now: ISO timestamp. Returns OSV records. A release of the bundling package
 * that OSV already lists under the same advisory (multi-package advisories, such as launch-editor's, which names vite)
 * is not counted: the existing advisory covers it. presence (optional): Map "P@release>X@version" -> { share, matched,
 * total } from code fingerprints; a record whose copies all show little of the inlined version's code (at least 20
 * fingerprints, under 30% found and not 50 at 15%) is marked partial. firstAffected (optional, first-affected.mjs):
 * "P\u0000X\u0000A" -> { introduced, bounded, checked } - the first affected release found before the examined ones.
 */
export function recordsFromIndex (rows, advisories, now, presence = new Map(), firstAffected = {}) {
  const byPkg = new Map()
  for (const r of rows.filter((x) => !x.error)) { const list = byPkg.get(r.name) ?? []; list.push(r); byPkg.set(r.name, list) }
  for (const list of byPkg.values()) list.sort((a, b) => cmp(a.version, b.version))
  const out = []
  for (const [pkg, releases] of byPkg) {
    // (X, A) -> releases of pkg affected, with X's versions there.
    const affected = new Map()
    for (const r of releases) {
      for (const i of r.inlined) {
        if (!i.version) continue
        for (const a of advisories.get(`${i.name}@${i.version}`) ?? []) {
        if ((advisories.get(`${r.name}@${r.version}`) ?? []).includes(a)) continue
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
      const first = firstAffected[`${pkg}\u0000${e.inlined}\u0000${e.advisory}`]
      const introduced = first !== undefined && cmp(first.introduced, affectedVersions[0]) < 0 ? first.introduced : affectedVersions[0]
      const fixed = releases.find((r) => {
        if (cmp(r.version, last) <= 0) return false
        const copies = r.inlined.filter((i) => i.name === e.inlined)
        if (copies.length === 0) return r.inlined.length > 0
        return copies.every((i) => i.version && !(advisories.get(`${i.name}@${i.version}`) ?? []).includes(e.advisory))
      })
      const id = `x_IDA-${createHash('sha256').update(`${pkg}\u0000${e.inlined}\u0000${e.advisory}`).digest('hex').slice(0, 12)}`
      const inlinedVersions = [...new Set([...e.releases.values()].flatMap((s) => [...s]))].sort(cmp)
      const shares = [...e.releases].flatMap(([rv, vs]) => [...vs].map((v) => [`${rv}>${v}`, presence.get(`${pkg}@${rv}>${e.inlined}@${v}`)])).filter(([, p]) => p !== undefined)
      const full = (p) => p.total < 20 || p.share >= 0.3 || (p.matched >= 50 && p.share >= 0.15)
      const partial = shares.length > 0 && shares.every(([, p]) => !full(p))
      const maxShare = shares.length > 0 ? Math.max(...shares.map(([, p]) => p.share)) : null
      const record = {
        schema_version: '1.6.0',
        id,
        modified: now,
        published: now,
        related: [e.advisory],
        summary: `${pkg} includes ${partial ? 'part of the code' : 'code'} from ${e.inlined} ${inlinedVersions.join(', ')}, affected by ${e.advisory}`,
        details: `Releases of the npm package ${pkg} include code from ${e.inlined} (${inlinedVersions.join(', ')}) in their own files (bundled; possibly only the parts ${pkg} uses), without declaring it as a dependency, so lockfile-based scanners do not report ${e.advisory} for projects that install ${pkg}. ${fixed ? `${pkg} ${fixed.version} is the first examined release whose copy is not affected.` : `No examined release of ${pkg} ships a copy that is not affected.`} An affected version range of the inlined package does not mean that ${pkg} uses the vulnerable code in an exploitable way.`,
        affected: [{
          package: { ecosystem: 'npm', name: pkg, purl: `pkg:npm/${pkg.replace(/^@/, '%40')}` },
          ...(fixed ? { ranges: [{ type: 'SEMVER', events: [{ introduced }, { fixed: fixed.version }] }] } : {}),
          versions: affectedVersions,
          database_specific: {
            inlined: { name: e.inlined, versions: Object.fromEntries([...e.releases].map(([rv, s]) => [rv, [...s].sort(cmp)])) },
            examined: releases.map((r) => r.version),
            ...(first !== undefined ? { first_affected: { introduced: first.introduced, bounded: first.bounded, checked: first.checked } } : {}),
            ...(shares.length > 0 ? { presence: Object.fromEntries(shares.map(([k, p]) => [k, { share: Math.round(p.share * 1000) / 1000, matched: p.matched, total: p.total }])) } : {}),
            ...(partial ? { partial: true, partial_note: `At most ${Math.round((maxShare ?? 0) * 100)}% of the inlined version's code fingerprints are found in these releases: the vulnerable code may not be included.` } : {}),
            evidence: Object.fromEntries(releases.filter((r) => e.releases.has(r.version)).map((r) => [r.version, r.inlined.filter((i) => i.name === e.inlined && i.version).map((i) => i.how.join('+'))]))
          }
        }],
        references: [
          { type: 'ADVISORY', url: `https://osv.dev/vulnerability/${e.advisory}` },
          { type: 'WEB', url: 'https://github.com/Rootweave/inlined-dependency-advisories' }
        ],
        database_specific: { source: 'inlined-dependency-advisories', note: first?.bounded === true ? 'The releases listed in examined were indexed; the first affected release was found by a search over earlier releases (first_affected), assuming the copy stays affected from there on.' : 'Only the releases listed in affected[0].database_specific.examined (and first_affected.checked, if present) were examined; earlier releases may be affected too.' }
      }
      out.push(record)
    }
  }
  return out
}
