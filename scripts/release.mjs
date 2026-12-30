// What one release of a package inlines, as the index records it: exact sources, then the upstream lockfile at the
// published commit (one version), then module comparison among several; undecided candidates stay candidates.
// Shared by build-index.mjs and first-affected.mjs, so that a search uses the same evidence as the records.
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../../inlined-dependency-audit/dist/cache.js'
import { untar } from '../../inlined-dependency-audit/dist/fingerprint.js'
import { cachedBytes, chooseVersion, compareVersions, detectInlined, reachableFiles, upstreamLock } from '../../inlined-dependency-audit/dist/index.js'

const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
export const fetcher = cachedFetcher(globalThis.fetch, cache)
export const bytes = cachedBytes(join(cache, 'tarballs'))

/** A registry document (abbreviated: versions with dist, dist-tags); throws on a failed answer. */
export async function registryDoc (name) {
  const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })
  if (!res.ok) throw new Error(`${name}: registry HTTP ${res.status}`)
  return await res.json()
}

/** The index row of name@version (meta: the version's registry metadata with dist.tarball). */
export async function indexRelease (name, version, meta) {
  const rec = { name, version }
  try {
    const tgz = await bytes(meta.dist.tarball)
    if (tgz === null) throw new Error('tarball not read')
    const files = new Map()
    for (const [f, d] of untar(tgz, 32 << 20)) { const rel = f.replace(/^[^/]+\//, ''); if (rel.includes('node_modules/')) continue; if (/\.(c|m)?js(\.map)?$|(^|\/)package\.json$/.test(rel)) files.set(rel, new TextDecoder().decode(d)) }
    let manifest = { name, version }
    try { manifest = JSON.parse(files.get('package.json')) } catch {}
    // With the files the entry points load: copies only in standalone builds are marked (inEntryFiles: false).
    const inlined = detectInlined(manifest, files, reachableFiles(manifest, files))
    const notes = []
    if (inlined.some((i) => i.version === null)) {
      const errors = []
      const lock = await upstreamLock(name, version, fetcher, notes, errors)
      if (errors.length > 0) throw new Error(errors[0])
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
  return rec
}
