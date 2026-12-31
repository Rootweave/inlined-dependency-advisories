# Changelog

## 0.1.1 (2026-12-31)

Data of 2026-12-31T12:54:30Z: 684 records (55 marking partial copies) for 93 npm packages, from 3440 releases. New
since 0.1.0: records for the ws, minimatch, glob and js-yaml advisories published on 2026-12-30 (vite, storybook,
wrangler, playwright, prettier, @stencil/core and others inline affected copies).

- yarn.lock: dependency lines parsed with a linear pattern (code scanning js/polynomial-redos on long lines).
- `check --production`: leaves out packages a package-lock.json marks as development-only.

## 0.1.0 (2026-12-30)

First release. Data of 2026-12-30T16:33:37Z: 638 records (54 marking partial copies) for
93 npm packages that inline other packages, from 3424 releases (the newest 30 and the
most-downloaded ones of each).

- Records in OSV format (ids `x_IDA-...`, `related` = the inlined package's advisory), one SEMVER range per run of
  affected releases within a release line (major.minor), with the evidence, the examined releases, the presence of the
  inlined version's code, and partial / standalone-only marks.
- `check LOCKFILE` (package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock), `advisories
  NAME@VERSION`, `export --osv-scanner DIR`, `info`; `advisoriesFor`, `checkLockfile`, `affects` in JavaScript.
