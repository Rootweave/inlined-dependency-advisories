# Why: advisories for npm packages that inline vulnerable packages

Status: started 2026-12-30 (not released).

## Who needs it, and how I know

Every project that installs a package which bundles its dependencies. Measured on 2026-12-30 with
inlined-dependency-audit on the latest release of the 500 npm packages with the most dependent packages: 33 inline
other npm packages (993 inlined packages), and 8 inline versions with OSV advisories - storybook, @storybook/addon-docs,
@storybook/react, next, playwright, prettier, vite, rollup-plugin-typescript2
(inlined-dependency-audit/docs/measurements/tool-top500-2026-12-30.jsonl). Lockfile scanners report none of these:
the advisories are filed under the inlined package, which is not in the lockfile.

inlined-dependency-audit needs the installed files and fetches tarballs of several releases to say what to update
to. Many checks run on lockfiles only (dependency review on pull requests, Renovate-style bots, osv-scanner in CI
before install, SBOM pipelines), and they cannot scan files.

## What exists today

- GitHub advisory database / OSV: advisories under the bundling package exist only when its maintainers publish one
  (Pillow did for its bundled libwebp in 2023). For the 8 cases above, OSV has no advisory at all for those releases
  (querybatch by package and version, 2026-12-30).
- Measured on the pilot index (last 15 releases of the 8 packages, 2026-12-30): of 1,271 (release, inlined copy,
  advisory) combinations, 6 are covered by an advisory that also names the bundling package (launch-editor's
  advisories list vite's affected releases, GHSA-587h-7wmj-h5pm, GHSA-698v-4r3x-3vcv, GHSA-r825-w8mm-5pxw); such
  releases are left out of our records.
- Retire.js: signatures of front-end libraries in files; no lockfile-level data.
- Commercial SCA (Socket, Snyk): proprietary; not consumable by open scanners.
- inlined-dependency-audit (Rootweave): needs installed files.

## Advantage

Open data in OSV format under the package that users actually install, with affected and fixed versions of the
bundling package (derived release by release, not guessed), consumable by osv-scanner (offline database
directory), by cve-package-advisories' consumers, and by inlined-dependency-audit for lockfile-only scans.

## Plan

1. Index: for each npm package that inlines others (found by scanning the latest releases of the most depended-upon
   packages), the inlined packages and versions of each release (the last N releases, then new ones daily), built
   with inlined-dependency-audit's detection (exact sources, upstream lockfile, module comparison) - see
   inlined-dependency-audit/docs/design-index.md.
2. Records: per (bundling package, inlined package, advisory): affected = the bundling package's releases whose
   copy is affected, fixed = the first release whose copy is not; OSV schema, an id scheme of our own, aliases to the
   inlined package's advisory, database_specific with the evidence (files, method) so that each record is checkable.
3. Precision: records built from exact sources only at first (versions stated in files or single in the lockfile);
   candidates and fingerprint results excluded or marked; a hand check of a sample before release.
4. Distribution: an npm data package (dated versions) plus OSV JSON files in the repository; daily workflow.

## Pilot (2026-12-30, scripts/build-index.mjs + scripts/build-records.mjs)

Last 15 releases of the 8 packages above (data/index-pilot.jsonl, 120 releases): 116 records, 95 of them with the
earliest examined release affected (older releases to be indexed with build-index --older). From the first part (vite
and storybook): 54 records, e.g. vite inlines ws 8.21.3-8.22.2 (GHSA-37g9-w4hg-h9qr) in 8.3.1-8.3.x, first
examined release with a fixed copy 8.4.0; storybook 10.6.9 inlines react-router 6.15.0 (6 advisories), no examined
release with a fixed copy. Known gap: `introduced` is the first examined release (earlier ones may be affected too,
stated in each record); the index must go back to where a copy first appears.

## Independent check of a record sample (2026-12-30, scripts/check-records.mjs)

20 of 52 distinct (release, inlined package, version) pairs behind the pilot records, checked by code fingerprints
(winnowing) of the inlined version against the bundling release: 13 confirmed (share 0.39-1.00), 7 not (share
0.00-0.16: storybook's @remix-run/router, valibot, cross-spawn; @storybook/addon-docs' es-toolkit and
mdast-util-to-hast; vite 8.1.0's nanoid, 8.3.1's cross-spawn). The bundles name these packages exactly (comments,
pnpm paths), so they are inlined - but likely only in part (tree-shaking): the vulnerable code may not be included.
Before release, each record needs a presence measure (share of the inlined version's fingerprints) and records of
partial copies must say so or be held back; the record text now says "includes code from", not "ships a copy".
Presence measure added the same day (build-records computes it): on 223 indexed releases, 136 records, 27 of them
marked partial (every affected release shows under 30% of the inlined version's code fingerprints, and not 50 at
15%); their summary says "includes part of the code" and database_specific.partial_note explains it.
After one --older pass (30 releases per package, 280 releases): 138 records (26 partial), 99 still with the earliest
examined release affected - copies persist over many releases. Next: per (bundling package, inlined package), a
binary search over the whole release history for the first release that inlines it (log2 of the releases in
tarballs), instead of indexing backwards release by release.
First affected releases (scripts/first-affected.mjs, 2026-12-30): galloping back from the earliest examined release
(1, 2, 4, ... releases) while the copy is affected, then a binary search; a release whose copy cannot be told (no
lockfile at its commit, nothing named in its files) stops the search with the last verified answer. Early results:
vite's inlined shell-quote first affected in 8.0.0 (bounded), prettier's js-yaml in 3.0.0 (bounded); vite's
postcss-selector-parser and cross-spawn back to at least 7.0.6, storybook's react-router to at least 10.2.8.
With the search over all 99 open records: 40 bounded (the release before `introduced` is unaffected or the copy is
absent), 59 still open (a release that cannot be told stopped the search). Records after it: 138 (26 partial), all
valid against the OSV schema.
Hand check, same day: "vite's shell-quote first affected in 8.0.0 (bounded)" rests on vite 7.3.8 being unaffected
(it inlines shell-quote 1.12.0). But 7.3.8 is a backport, published after 8.0.0: earlier 7.x releases may inline an
affected copy. The search assumes affectedness is monotonic in version order, which parallel release lines break.
FIX BEFORE ANY RELEASE: search each major line separately (and order by publication time within a line), and
express records as one range per line.
Fixed the same day: records are now per release line (one SEMVER range per line: introduced, then fixed, or
last_affected for an older line without a fix, or open for the newest line), the first-affected search runs within
each line, and a fixed backport (vite 7.3.8) no longer clears a line it does not belong to. Result: 138 records (26
partial), all lines searched, 39 records with a search that stopped at a release that could not be told (storybook
packages), all valid against the OSV schema.
Release order within major lines (registry time field, 2026-12-30): vite has 14 adjacent pairs published out of
version order within a major line (8.1.7 after 8.2.0, 8.2.6 after 8.3.0), next 7, the storybook packages 3 each;
playwright, prettier and rollup-plugin-typescript2 none. So lines must be major.minor (where a package backports to
older minors): next step - lineOf by minor when the package has out-of-order releases (or always), records and
first-affected per such line, no claims for unexamined lines.
Done the same day: lines are major.minor; first-affected rerun per minor line: 615 line lower bounds, all bounded
(searches stay within a minor line, where releases can be told); 138 records (26 partial), all valid. Records make no
claim for minor lines that have no examined release.

## Full index and the second record check (2026-12-30 s2)

data/index.jsonl: the last 30 releases of the 33 bundling packages from the top-500 run (978 releases); first
affected releases per minor line (666 bounds, all bounded); 140 records, 24 partial, all valid against the OSV schema.
A lockfile with next 16.5.3, vite 8.4.6, storybook 11.1.2 and prettier 3.10.3: `npm install` reports 0
vulnerabilities, `check` reports all four. Sample check (20 of 61 distinct release/copy pairs, by id): 15 confirmed by
fingerprints (share 0.47-1.00); the 5 not confirmed (share 0.016-0.184) are exactly records marked partial. So the
non-partial records of the sample are all confirmed by the independent method.
osv-scanner end to end (2026-12-30): `export --osv-scanner DIR` (OSV's npm all.zip, 235,059 entries, plus the 140
records), then `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=DIR osv-scanner scan source --offline-vulnerabilities -L
package-lock.json` on the lockfile above: it reports next 16.5.3 (22 records), prettier 3.10.3 (5), storybook 11.1.2
(31), vite 8.4.6 (1) - the same counts as this package's own `advisories` command, so osv-scanner reads the per-line
ranges and the x_ ids as intended.

## Lockfiles of large projects (2026-12-30, `check` with the 140 records)

Default-branch lockfiles of 7 large open-source projects: 6 pin at least one package with records - cal.com (next
16.4.3, prettier 3.6.2, webpack-bundle-analyzer 4.10.1), supabase (next 16.5.1, playwright 1.65.1, prettier, vite
8.4.3, webpack-bundle-analyzer), n8n (storybook 10.6.10, playwright 1.66.0, prettier, sinon 15.2.0, vite 8.3.7), twenty
(storybook 11.0.5, next 16.5.3, playwright, prettier, vite 8.1.7), medusa (storybook 10.6.11, prettier, vite 8.4.6),
directus (prettier, vite 8.1.7, 8.4.4); mattermost's webapp none. Many are development tools (they run in CI and on
developer machines); next and vite also serve requests in development and, for next, production.
