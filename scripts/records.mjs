// Records from an index (pure: no network). See build-records.mjs.
import { createHash } from 'node:crypto'

/**
 * The release line of a version: major.minor ("8.3" for 8.3.x). Packages publish patch releases of older minor lines
 * after newer ones (vite 8.1.7 after 8.2.0), so version order says nothing about time across minor lines.
 */
export const lineOf = (v) => { const [a = '', b = ''] = v.split('.'); return `${a}.${b}` }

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
  // One row per release (the last one written wins; rows with errors are not evidence).
  const latest = new Map()
  for (const r of rows) if (!r.error) latest.set(`${r.name}@${r.version}`, r)
  for (const r of latest.values()) { const list = byPkg.get(r.name) ?? []; list.push(r); byPkg.set(r.name, list) }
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
          // Loaded copies: any copy not marked as only in standalone builds that the entry points do not load.
          if (i.inEntryFiles !== false) e.loaded = true
          affected.set(key, e)
        }
      }
    }
    for (const e of affected.values()) {
      const affectedVersions = [...e.releases.keys()].sort(cmp)
      // Per release line (backport lines are published in parallel: version order across lines says nothing about
      // time): the first affected release (the first examined one, or an earlier one found by first-affected.mjs), and
      // the first examined release after the line's last affected one whose copy of X is exact and not affected by A,
      // or that names inlined packages but not X.
      // Each examined release: 'A' affected (an exact copy in A's range), 'F' fixed (exact copies, none in the range, or no
      // copy while the release names other inlined packages), 'U' unknown (a copy without an exact version, or nothing
      // named at all) - never claimed either way.
      const classify = (r) => {
        if (e.releases.has(r.version)) return 'A'
        const copies = r.inlined.filter((i) => i.name === e.inlined)
        if (copies.length === 0) return r.inlined.length > 0 ? 'F' : 'U'
        if (copies.some((i) => !i.version)) return 'U'
        return copies.some((i) => (advisories.get(`${i.name}@${i.version}`) ?? []).includes(e.advisory)) ? 'A' : 'F'
      }
      const lines = [...new Set(affectedVersions.map(lineOf))].sort((a, b) => cmp(`${a}.0`, `${b}.0`))
      // Per release line, the examined releases in order, cut into runs of affected ones: a run ends with "fixed" at the
      // next fixed release, else with "last_affected" at its last affected release (an unknown release, the end of the
      // examined releases). One SEMVER range per run (the OSV schema does not allow "fixed" and "last_affected" in one
      // range). The line's first run may start earlier, at a first affected release found by first-affected.mjs.
      const ranges = []
      const perLine = {}
      for (const L of lines) {
        const inLine = releases.filter((r) => lineOf(r.version) === L)
        const first = firstAffected[`${pkg}\u0000${e.inlined}\u0000${e.advisory}\u0000${L}`]
        const runs = []
        let run = null
        for (const r of inLine) {
          const k = classify(r)
          if (k === 'A') { if (run === null) { run = { introduced: r.version, last: r.version }; runs.push(run) } else run.last = r.version; continue }
          if (run !== null && k === 'F') run.fixed = r.version
          run = null
        }
        if (runs.length === 0) continue
        const firstRun = runs[0]
        // The search started at the line's first examined release; it applies only if that release opens the first run.
        if (first !== undefined && lineOf(first.introduced) === L && inLine[0]?.version === firstRun.introduced && cmp(first.introduced, firstRun.introduced) < 0) firstRun.introduced = first.introduced
        for (const x of runs) ranges.push({ type: 'SEMVER', events: [{ introduced: x.introduced }, x.fixed !== undefined ? { fixed: x.fixed } : { last_affected: x.last }] })
        perLine[L] = { runs: runs.map((x) => ({ introduced: x.introduced, ...(x.fixed !== undefined ? { fixed: x.fixed } : { last_affected: x.last }) })), ...(first !== undefined ? { first_affected: first } : {}) }
      }
      const fixedAll = ranges.flatMap((r) => r.events).filter((x) => x.fixed !== undefined).map((x) => x.fixed)
      const fixed = fixedAll.length > 0 ? { version: fixedAll.join(', ') } : undefined
      const id = `x_IDA-${createHash('sha256').update(`${pkg}\u0000${e.inlined}\u0000${e.advisory}`).digest('hex').slice(0, 12)}`
      const inlinedVersions = [...new Set([...e.releases.values()].flatMap((s) => [...s]))].sort(cmp)
      const pairs = [...e.releases].flatMap(([rv, vs]) => [...vs].map((v) => [`${rv}>${v}`, presence.get(`${pkg}@${rv}>${e.inlined}@${v}`)]))
      const presenceUnknown = pairs.some(([, p]) => p === null)
      const shares = pairs.filter(([, p]) => p !== undefined && p !== null)
      const full = (p) => p.total < 20 || p.share >= 0.3 || (p.matched >= 50 && p.share >= 0.15)
      const partial = shares.length > 0 && shares.every(([, p]) => !full(p))
      // Releases whose copy shows little of the inlined version's code (others may hold a full copy).
      const partialReleases = [...new Set(shares.filter(([, p]) => !full(p)).map(([k]) => k.split('>')[0]))].sort(cmp)
      const standaloneOnly = e.loaded !== true
      // Fewer than 20 fingerprints: presence cannot be judged (such copies are not called partial, and the record says so).
      const tooSmall = shares.length > 0 && shares.every(([, p]) => p.total < 20)
      const maxShare = shares.length > 0 ? Math.max(...shares.map(([, p]) => p.share)) : null
      const record = {
        schema_version: '1.6.0',
        id,
        modified: now,
        published: now,
        related: [e.advisory],
        summary: `${pkg} includes ${partial ? 'part of the code' : partialReleases.length > 0 ? 'code (in some releases only part of it)' : 'code'} from ${e.inlined} ${inlinedVersions.join(', ')}${standaloneOnly ? ' (only in standalone builds)' : ''}, affected by ${e.advisory}`,
        details: `Releases of the npm package ${pkg} include code from ${e.inlined} (${inlinedVersions.join(', ')}) in their own files (bundled; possibly only the parts ${pkg} uses), without declaring it as a dependency, so lockfile-based scanners do not report ${e.advisory} for projects that install ${pkg}. ${fixed ? `${pkg} ${fixed.version} is the first examined release whose copy is not affected.` : `No examined release of ${pkg} ships a copy that is not affected.`} An affected version range of the inlined package does not mean that ${pkg} uses the vulnerable code in an exploitable way.`,
        affected: [{
          package: { ecosystem: 'npm', name: pkg, purl: `pkg:npm/${pkg.replace(/^@/, '%40')}` },
          ranges,
          versions: affectedVersions,
          database_specific: {
            inlined: { name: e.inlined, versions: Object.fromEntries([...e.releases].map(([rv, s]) => [rv, [...s].sort(cmp)])) },
            examined: releases.map((r) => r.version),
            lines: perLine,
            ...(shares.length > 0 ? { presence: Object.fromEntries(shares.map(([k, p]) => [k, { share: Math.round(p.share * 1000) / 1000, matched: p.matched, total: p.total }])) } : {}),
            ...(presenceUnknown ? { presence_unknown: true } : {}),
            ...(tooSmall ? { presence_too_small: true } : {}),
            ...(standaloneOnly ? { standalone_only: true, standalone_note: `The copies are only in standalone builds (.min.js, UMD, IIFE) that ${pkg}'s entry points do not load; they matter where those files are served or loaded directly.` } : {}),
            ...(!partial && partialReleases.length > 0 ? { partial_releases: partialReleases } : {}),
            ...(partial ? { partial: true, partial_note: `At most ${Math.round((maxShare ?? 0) * 100)}% of the inlined version's code fingerprints are found in these releases: the vulnerable code may not be included.` } : {}),
            evidence: Object.fromEntries(releases.filter((r) => e.releases.has(r.version)).map((r) => [r.version, r.inlined.filter((i) => i.name === e.inlined && i.version).map((i) => i.how.join('+'))]))
          }
        }],
        references: [
          { type: 'ADVISORY', url: `https://osv.dev/vulnerability/${e.advisory}` },
          { type: 'WEB', url: 'https://github.com/Rootweave/inlined-dependency-advisories' }
        ],
        database_specific: { source: 'inlined-dependency-advisories', note: 'Per release line (affected[0].database_specific.lines): the releases listed in examined were indexed; an earlier first affected release may have been found by a search within the line (first_affected, bounded or not). Releases of a line before its introduced version may be affected too unless first_affected.bounded is true.' }
      }
      out.push(record)
    }
  }
  return out
}
