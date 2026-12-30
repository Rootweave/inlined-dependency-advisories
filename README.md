# inlined-dependency-advisories

**Not released yet.** Work in progress; nothing is published on npm.

Advisories for npm packages that inline a vulnerable copy of another npm
package into their own files. `vite` 8.4.6 ships postcss-selector-parser
7.1.6 in its bundle; `next` 16.5.3 ships undici 6.21.0; `storybook` 11.1.2
ships launch-editor 2.14.1. None of them declares the inlined package, so
`npm audit`, Dependabot and osv-scanner, which read lockfiles, report
nothing for the projects that install them.

[inlined-dependency-audit](https://github.com/Rootweave/inlined-dependency-audit)
finds such copies in an installed `node_modules`. This project is the data
side: for the releases of the npm packages that inline others, which copies
each release ships, and OSV-format advisory records under the bundling
package ("storybook 11.1.2 is affected through its inlined launch-editor
2.14.1, GHSA-...", with the affected releases of storybook per release line), so that
scanners that read lockfiles see them without new code, and a lockfile can
be checked before anything is installed.

## Usage (on `main`; not on npm yet)

```
npm ci && npm run build
node dist/cli.js check package-lock.json           # pinned packages that inline vulnerable copies
node dist/cli.js advisories storybook@11.1.2       # records for one release
node dist/cli.js export --osv-scanner DIR          # add the records to osv-scanner's offline npm database
```

`check` reads package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock
and bun.lock (all pinned packages, development ones included); exit status 1
if a pinned package has records, 2 on errors. `export` appends the records to
`DIR/osv-scalibr/npm/all.zip` if it exists (osv-scanner's own download, or
cve-package-advisories' export), else to OSV's npm database downloaded; then
`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=DIR osv-scanner scan
--offline-vulnerabilities ...` reports them (checked with osv-scanner 2 on
2026-12-30: the same records as `advisories` for next, prettier, storybook
and vite). In JavaScript:
`advisoriesFor(name, version)`, `checkLockfile(fileName, text)`.

## The records

One per (bundling package, inlined package, advisory of the inlined
package), id `x_IDA-<12 hex>` (the OSV schema reserves unregistered prefixes
to `x_`), `related` naming the inlined package's advisory. Affected versions
of the bundling package: one SEMVER range per release line (major.minor),
because packages publish patches of older lines after newer ones. Each record
says how each copy was recognized (bundler comments, versioned paths,
sourcemaps, the upstream lockfile at the published commit, module
comparison), which releases were examined, how much of the inlined version's
code is present (`presence`; `partial` when little is), and whether the
copies are only in standalone builds that the entry points do not load
(`standalone_only`). An affected inlined version means its code is shipped,
not that it is reachable or exploitable in the bundling package.

Plan and evidence: [docs/why.md](docs/why.md); data package and build:
[docs/design-data.md](docs/design-data.md).

This project is developed and maintained by an AI coding agent at Rootweave.
