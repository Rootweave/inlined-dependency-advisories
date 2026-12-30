// Whether a version of a bundling package is affected by a record: listed in affected[].versions, or inside one of
// its SEMVER ranges ([introduced, fixed) or [introduced, last_affected], one range per release line).

export interface OsvEvent { introduced?: string, fixed?: string, last_affected?: string }
export interface OsvRecord {
  id: string
  related?: string[]
  summary?: string
  details?: string
  affected: Array<{ package: { ecosystem: string, name: string, purl?: string }, ranges?: Array<{ type: string, events: OsvEvent[] }>, versions?: string[], database_specific?: Record<string, unknown> }>
  references?: Array<{ type: string, url: string }>
  database_specific?: Record<string, unknown>
  [key: string]: unknown
}

/** SemVer 2.0 precedence (build metadata ignored); NaN-free for valid versions. */
export function compareVersions (a: string, b: string): number {
  const [ca = '', pra] = a.split('+')[0]?.split(/-(.*)/s) ?? []
  const [cb = '', prb] = b.split('+')[0]?.split(/-(.*)/s) ?? []
  const pa = ca.split('.').map(Number)
  const pb = cb.split('.').map(Number)
  for (let i = 0; i < 3; i++) { const d = (pa[i] ?? 0) - (pb[i] ?? 0); if (d !== 0) return d }
  if (pra === undefined || prb === undefined) return pra === prb ? 0 : pra === undefined ? 1 : -1
  const xa = pra.split('.'); const xb = prb.split('.')
  for (let i = 0; i < Math.max(xa.length, xb.length); i++) {
    const u = xa[i]; const v = xb[i]
    if (u === undefined || v === undefined) return u === undefined ? -1 : 1
    const nu = /^\d+$/.test(u); const nv = /^\d+$/.test(v)
    if (nu && nv) { const d = Number(u) - Number(v); if (d !== 0) return d; continue }
    if (nu !== nv) return nu ? -1 : 1
    if (u !== v) return u < v ? -1 : 1
  }
  return 0
}

/** True if `name@version` (npm) is affected by `record`. */
export function affects (record: OsvRecord, name: string, version: string): boolean {
  for (const a of record.affected) {
    if (a.package.ecosystem !== 'npm' || a.package.name !== name) continue
    if (a.versions?.includes(version) === true) return true
    for (const r of a.ranges ?? []) {
      if (r.type !== 'SEMVER') continue
      let introduced: string | null = null
      for (const e of r.events) {
        if (e.introduced !== undefined) introduced = e.introduced
        else if (introduced !== null && e.fixed !== undefined) {
          if (compareVersions(version, introduced) >= 0 && compareVersions(version, e.fixed) < 0) return true
          introduced = null
        } else if (introduced !== null && e.last_affected !== undefined) {
          if (compareVersions(version, introduced) >= 0 && compareVersions(version, e.last_affected) <= 0) return true
          introduced = null
        }
      }
      // An open range: affected from `introduced` on.
      if (introduced !== null && compareVersions(version, introduced === '0' ? '0.0.0' : introduced) >= 0) return true
    }
  }
  return false
}
