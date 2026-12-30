# Design: the data package and how it is built

## Contents (npm package @rootweave/inlined-dependency-advisories)

- `data/records.json`: the OSV records (schema 1.6, ids `x_IDA-<12 hex>`), one per (bundling package, inlined
  package, advisory), ranges per release line (major.minor).
- `data/index.json`: per bundling package and release, the inlined packages and versions (or candidates) and how they
  were recognized - the index the records are derived from, also useful on its own (inlined-dependency-audit can use
  it for lockfile-only scans).
- `data/info.json`: build date, OSV query date, packages and releases covered, tool versions.
- A small API and CLI with no runtime dependencies:
  - `advisoriesFor(name, version)`: the records that affect a release of a bundling package (SEMVER ranges per line,
    plus the explicit `versions`).
  - `check LOCKFILE`: the bundling packages pinned in a package-lock.json / pnpm-lock.yaml / yarn.lock / bun.lock that
    have records - an audit before anything is installed.
  - `export --osv-scanner DIR`: adds the records to osv-scanner's offline database directory (npm ecosystem), as
    cve-package-advisories does, so that `osv-scanner scan --offline-vulnerabilities` reports them.

## Build (daily workflow in this repository)

1. New releases: for each package in `scripts/bundlers.txt`, index the releases not yet in `data/index.jsonl` (the
   newest 30 of each line set; build-index skips indexed ones).
2. Bundling packages: refreshed weekly from the most depended-upon npm packages (scan their latest release; add those
   that inline anything).
3. First affected releases per line (first-affected.mjs, resumable), records (build-records.mjs: OSV querybatch,
   presence by fingerprints), schema validation of every record, commit of `data/`.
4. Release of a dated version when records change (release.yml template; the release service publishes).

The builder uses inlined-dependency-audit's detection (pinned devDependency once that package is on npm; until then a
sibling checkout locally).

## Precision gates before the first release

- A hand check of 20 records (random by id): the inlined package is in the release (fingerprints or reading the
  bundle), its version is right, the advisory's affected range contains it, ranges per line make sense.
- Partial and standalone-only copies are marked; decide whether they are published as records or only in the index.
- Records whose inlined version comes from candidates or fingerprints only are not published.
