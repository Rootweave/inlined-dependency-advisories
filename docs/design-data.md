# Design: the data package and how it is built

## Contents (npm package @rootweave/inlined-dependency-advisories)

- `data/records.json`: the OSV records (schema 1.6, ids `x_IDA-<12 hex>`), one per (bundling package, inlined
  package, advisory), ranges per release line (major.minor).
- Planned, not shipped yet: the index (`data/index.jsonl` in the repository: per bundling package and release, the
  inlined packages and versions or candidates, and how they were recognized), for inlined-dependency-audit's
  lockfile-only scans.
- `data/info.json`: build time (OSV is queried then), the index file, packages, releases, records, partial and
  standalone-only counts.
- A small API and CLI with no runtime dependencies:
  - `advisoriesFor(name, version)`: the records that affect a release of a bundling package (SEMVER ranges per line,
    plus the explicit `versions`).
  - `check LOCKFILE`: the bundling packages pinned in a package-lock.json / pnpm-lock.yaml / yarn.lock / bun.lock that
    have records - an audit before anything is installed.
  - `export --osv-scanner DIR`: adds the records to osv-scanner's offline database directory (npm ecosystem), as
    cve-package-advisories does, so that `osv-scanner scan --offline-vulnerabilities` reports them.

## Build (daily workflow in this repository)

Built (.github/workflows/data.yml, daily 04:40 UTC):
1. New releases: for each package in `scripts/bundlers.txt` (scripts/refresh-bundlers.mjs: of the 2,000 packages
   with the most dependents, those whose latest release inlines anything and that have 10,000+ downloads a week; 93 on
   2026-12-30), the newest 30 releases and the most-downloaded ones (90% of last week's downloads, at most 40), when
   not yet in `data/index.jsonl` (rows with errors are retried).
2. First affected releases per line (first-affected.mjs; results reused while their anchor release is unchanged),
   records (build-records.mjs: OSV querybatch, presence by fingerprints, stable timestamps), validation of every
   record against the OSV schema (pinned schema commit), tests.
3. The build job has a read-only token and no stored credentials (it parses untrusted tarballs); a second job commits
   `data/` with the write token, rebasing on concurrent pushes.

Planned: refreshing the list of bundling packages from the most depended-upon npm packages (weekly), and releases of
the npm package when records change.

The builder uses inlined-dependency-audit's detection (pinned devDependency once that package is on npm; until then a
sibling checkout locally).

## Precision gates before the first release

- A hand check of 20 records (random by id): the inlined package is in the release (fingerprints or reading the
  bundle), its version is right, the advisory's affected range contains it, ranges per line make sense.
- Partial and standalone-only copies are marked; decide whether they are published as records or only in the index.
- Records whose inlined version comes from candidates or fingerprints only are not published.

## Versions from upstream lockfiles, checked against the code (2026-12-31)

Most inlined versions come from the bundling package's lockfile at its published commit (bundler comments and
sourcemaps name packages without versions). editor-extension-audit found that a lockfile can be wrong for a bundle
copied in prebuilt from a dependency (GitLab Workflow's language server). Checked here with its fingerprint comparison
(scripts/measure/lockfile-versions.mjs: the bundling release's code against the lockfile's version and nearby releases
of the inlined package): of 1,337 (release, inlined version) pairs in records taken from lockfiles, one per (bundling
package, inlined package) in the first 60 combinations: 37 confirmed, 22 cannot be told (packages bundled in part), 0
matching another release better, 1 without a release line (docs/measurements/lockfile-versions-check-2026-12-31.jsonl).
So the records keep lockfile versions without this check; to repeat when the list of bundling packages grows.
