#!/usr/bin/env node
// inlined-dependency-advisories check LOCKFILE... | advisories NAME@VERSION | export --osv-scanner DIR | info
import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import { advisoriesFor, checkLockfile, exportForOsvScanner, info } from './index.js'

const USAGE = `usage: inlined-dependency-advisories check LOCKFILE... [--json] [--production]
       inlined-dependency-advisories advisories NAME@VERSION [--json]
       inlined-dependency-advisories export --osv-scanner DIR
       inlined-dependency-advisories info
check: the packages pinned in package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock that
       inline a vulnerable copy of another package (exit status 1 if any, 2 on errors).
advisories: the records for one release (exit status 1 if any).
export: adds the records to osv-scanner's offline npm database in DIR (to an existing all.zip, else to OSV's
       downloaded); then OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=DIR osv-scanner scan --offline-vulnerabilities ...`

async function main (argv: string[]): Promise<number> {
  const json = argv.includes('--json')
  const production = argv.includes('--production')
  const args = argv.filter((a) => a !== '--json' && a !== '--production')
  const [cmd, ...rest] = args
  if (cmd === undefined || cmd === '-h' || cmd === '--help') { console.log(USAGE); return cmd === undefined ? 2 : 0 }
  if (cmd === 'info') { console.log(JSON.stringify(info(), null, 1)); return 0 }
  if (cmd === 'advisories') {
    const spec = rest[0] ?? ''
    const at = spec.lastIndexOf('@')
    if (at <= 0) { console.error(USAGE); return 2 }
    const found = advisoriesFor(spec.slice(0, at), spec.slice(at + 1))
    if (json) console.log(JSON.stringify(found, null, 1))
    else for (const r of found) console.log(`${r.id}: ${r.summary ?? ''}`)
    return found.length > 0 ? 1 : 0
  }
  if (cmd === 'check') {
    if (rest.length === 0) { console.error(USAGE); return 2 }
    let status = 0
    const all: Array<{ file: string, findings: ReturnType<typeof checkLockfile> }> = []
    for (const file of rest) {
      let text: string
      try { text = readFileSync(file, 'utf8') } catch { console.error(`${file}: not readable`); status = 2; continue }
      const findings = checkLockfile(basename(file), text, undefined, { production })
      if (findings === null) { console.error(production ? `${file}: --production needs a package-lock.json or npm-shrinkwrap.json (v2/v3), which marks development packages` : `${file}: not a package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock or bun.lock`); status = 2; continue }
      all.push({ file, findings })
      if (findings.length > 0 && status === 0) status = 1
      if (!json) {
        for (const f of findings) {
          console.log(`${file}: ${f.name}@${f.version}`)
          for (const r of f.records) console.log(`  ${r.id} (${(r.related ?? []).join(', ')}): ${r.summary ?? ''}`)
        }
      }
    }
    if (json) console.log(JSON.stringify(all, null, 1))
    else console.log(`${all.reduce((n, x) => n + (x.findings?.length ?? 0), 0)} pinned packages inline vulnerable copies (data of ${String(info().built ?? '?')})`)
    return status
  }
  if (cmd === 'export') {
    const i = rest.indexOf('--osv-scanner')
    const dir = i >= 0 ? rest[i + 1] : undefined
    if (dir === undefined) { console.error(USAGE); return 2 }
    const r = await exportForOsvScanner(dir)
    console.log(`${r.file}: ${r.added} records written to ${r.existing ? 'the existing' : "OSV's downloaded"} database (${r.entries} entries before; ${r.replaced} of this package's earlier records replaced)`)
    return 0
  }
  console.error(USAGE)
  return 2
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (e) => { console.error(`inlined-dependency-advisories: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 2 })
