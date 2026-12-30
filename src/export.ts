// Adds the records to osv-scanner's offline npm database (DIR/osv-scalibr/npm/all.zip, osv-scanner v2's layout): to an
// all.zip that is already there (osv-scanner's own download, or cve-package-advisories' export), else to OSV's all.zip
// downloaded; records of an earlier export of this package are replaced. Use with OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=DIR and --offline-vulnerabilities.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { records } from './data.js'
import type { OsvRecord } from './ranges.js'
import { appendToZip, readZip } from './zip.js'

export const OSV_NPM_ZIP = 'https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip'

export interface ExportResult { file: string, existing: boolean, entries: number, added: number, replaced: number }

// This package's records in an archive.
const MINE = /^x_IDA-[0-9a-f]{12}\.json$/

async function download (): Promise<Uint8Array> {
  const res = await fetch(OSV_NPM_ZIP, { headers: { 'user-agent': 'inlined-dependency-advisories' }, signal: AbortSignal.timeout(10 * 60_000) })
  if (!res.ok) throw new Error(`${OSV_NPM_ZIP}: HTTP ${res.status}`)
  return Buffer.from(await res.arrayBuffer())
}

export async function exportForOsvScanner (dir: string, options: { records?: OsvRecord[], download?: () => Promise<Uint8Array> } = {}): Promise<ExportResult> {
  const file = join(dir, 'osv-scalibr', 'npm', 'all.zip')
  const existing = existsSync(file)
  const zip = existing ? new Uint8Array(readFileSync(file)) : await (options.download ?? download)()
  let entries = 0
  let previous = 0
  for (const { name } of readZip(zip)) { entries++; if (MINE.test(name)) previous++ }
  if (entries === 0) throw new Error(`${existing ? file : OSV_NPM_ZIP} has no entries; not exporting`)
  const mine = options.records ?? records()
  // This package's records from an earlier export are replaced (changed and withdrawn records included).
  const out = appendToZip(zip, mine.map((r) => ({ name: `${r.id}.json`, data: Buffer.from(JSON.stringify(r), 'utf8') })), (name) => MINE.test(name))
  mkdirSync(join(dir, 'osv-scalibr', 'npm'), { recursive: true })
  // Written next to it and renamed: an interrupted export never leaves a truncated all.zip.
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, out)
  renameSync(tmp, file)
  return { file, existing, entries, added: mine.length, replaced: previous }
}
