// @rootweave/inlined-dependency-advisories: OSV-format advisories for npm packages that inline vulnerable copies of
// other npm packages, derived release by release from their published files. Not released yet; see README.md.
import { records } from './data.js'
import { lockedVersions, productionVersions } from './lockfile.js'
import { affects, type OsvRecord } from './ranges.js'

export { info, records } from './data.js'
export { affects, compareVersions, type OsvEvent, type OsvRecord } from './ranges.js'
export { lockedVersions, productionVersions } from './lockfile.js'
export { exportForOsvScanner, type ExportResult } from './export.js'

/** The records that affect a release of a bundling package. */
export function advisoriesFor (name: string, version: string, all: OsvRecord[] = records()): OsvRecord[] {
  return all.filter((r) => affects(r, name, version))
}

export interface CheckFinding { name: string, version: string, records: OsvRecord[] }

/**
 * The packages pinned in a lockfile (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock; by
 * file name) that have records. Null if the text is not a lockfile of that kind.
 */
export function checkLockfile (file: string, text: string, all: OsvRecord[] = records(), options: { production?: boolean } = {}): CheckFinding[] | null {
  // production: only packages the lockfile does not mark as development-only (npm lockfiles v2/v3; null otherwise).
  const locked = options.production === true ? productionVersions(file, text) : lockedVersions(file, text)
  if (locked === null) return null
  const names = new Set(all.flatMap((r) => r.affected.map((a) => a.package.name)))
  const out: CheckFinding[] = []
  for (const [name, versions] of locked) {
    if (!names.has(name)) continue
    for (const version of [...versions].sort()) {
      const hit = advisoriesFor(name, version, all)
      if (hit.length > 0) out.push({ name, version, records: hit })
    }
  }
  return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
}
