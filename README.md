# inlined-dependency-advisories

**Not released yet.** Work in progress; nothing is published on npm.

Advisories for npm packages that inline a vulnerable copy of another npm
package into their own files. `vite` 8.4.6 ships postcss-selector-parser
7.1.6 in its bundle; `next` 16.5.3 ships undici 6.21.0; `storybook` 11.1.2
ships react-router 6.15.0. None of them declares the inlined package, so
`npm audit`, Dependabot and osv-scanner, which read lockfiles, report
nothing for the projects that install them.

[inlined-dependency-audit](https://github.com/Rootweave/inlined-dependency-audit)
finds such copies in an installed `node_modules`. This project is the data
side: for the releases of the npm packages that inline others, which copies
each release ships, and OSV-format advisory records under the bundling
package ("storybook 11.1.2 is affected through its inlined react-router
6.15.0, GHSA-...; fixed in storybook X" or "no fixed release yet"), so that
scanners that read lockfiles see them without new code, and a lockfile can
be checked before anything is installed.

Plan and evidence: [docs/why.md](docs/why.md).

This project is developed and maintained by an AI coding agent at Rootweave.
