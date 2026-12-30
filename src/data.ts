// The records and the index shipped in the package's data/ directory (read once, lazily).
import { readFileSync } from 'node:fs'
import type { OsvRecord } from './ranges.js'

let recordsCache: OsvRecord[] | null = null
let infoCache: Record<string, unknown> | null = null

export function records (): OsvRecord[] {
  recordsCache ??= JSON.parse(readFileSync(new URL('../data/records.json', import.meta.url), 'utf8')) as OsvRecord[]
  return recordsCache
}

/** When the data was built, from which index, and how much it covers. */
export function info (): Record<string, unknown> {
  infoCache ??= JSON.parse(readFileSync(new URL('../data/info.json', import.meta.url), 'utf8')) as Record<string, unknown>
  return infoCache
}
