# Contributing

Thanks for your interest in improving `permission-mode`!

## Branches

- **`dev`** is where development happens.
- **`main`** holds the latest release, the same code npm serves. Open pull
  requests against main branch. It moves only when a release is cut (or for
  an urgent fix, released right away).

To run the development version yourself:

```bash
pi install git:github.com/peterwwillis/pi-permission-modes@dev
pi update --extensions   # later: pull the latest dev commits
```

## Dev setup

```bash
git clone -b dev https://github.com/peterwwillis/pi-permission-modes.git
cd pi-permission-modes
npm install            # installs @anthropic-ai/sandbox-runtime + dev tooling
```

The pi SDK packages (`@earendil-works/pi-coding-agent`, `…/pi-ai`, `…/pi-tui`)
are **host-bundled** - declared as `peerDependencies` and provided by pi at load
time. You need pi installed to run the extension.

Try it without installing into your config:

```bash
pi -e ./src/index.ts
```

## Tests & typecheck

```bash
npm test          # node --test ./src/*.test.ts
npm run typecheck # tsc --noEmit
```

The pure-module tests run without any install. The dispatcher harness
(`index.test.ts`) and the typecheck need the pi SDK - it resolves from the npm
registry via `npm install`; without it the harness self-skips. CI runs both on
Node 22, and **typecheck is blocking**.

## CI and releases

`.github/workflows/ci.yml` runs two jobs on every pull request and on pushes to
`dev`: `test` (`npm test`) and `typecheck` (`npm run typecheck`). Require both
in branch protection or a ruleset for `main` (and `dev`).

Pushing to `main` (usually a merge from `dev`) triggers
`.github/workflows/release.yml`. It first calls `ci.yml` as a reusable
workflow, so the same `test` and `typecheck` gate must pass, then runs
`scripts/release.mjs --apply`:

- **Version policy.** The latest `vX.Y.Z` tag is the baseline. If `package.json`
is already newer than that tag, its version is used as-is. Otherwise the
`## [Unreleased]` section decides: an entry line beginning with
`BREAKING CHANGE:` / `BREAKING-CHANGE:` (or a `### Breaking` section) means a
major bump, any `### Added` entry means a minor bump, and changes only under
`Changed`, `Fixed`, `Security` (or other sections) mean a patch bump. If every
file changed since the latest tag is documentation or repository tooling
(`README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`,
`docs/`, `misc/`, `.github/`, `scripts/`, `.gitignore`, `.gitattributes`), the
release is skipped too; its changelog entries wait for the next code release.
An empty `Unreleased` section skips the release, as does a `HEAD` commit that
is already `chore(release): ...`, an existing tag for the planned version, or a
`package.json` older than the latest tag.
- **Release steps.** The script rewrites `package.json`, both root version
fields in `package-lock.json`, and `CHANGELOG.md` (moving `Unreleased` entries
under `## [X.Y.Z]` and leaving an empty `## [Unreleased]`). It commits
`chore(release): X.Y.Z` as `github-actions[bot]` and tags `vX.Y.Z`; the workflow
then pushes the commit and tag to `main`, creates the GitHub Release with those
notes, and publishes `@peterwwillis/pi-permission-modes` to npm with
`npm publish --access public --provenance`. Publishing uses npm **trusted
publishing** (GitHub Actions OIDC) in the `npm-release` environment, with no
long-lived `NPM_TOKEN` secret. A concurrency group serialises releases. Pushes
made with `GITHUB_TOKEN` do not start new workflow runs.

Preview a release locally without touching files or tags:

```bash
node scripts/release.mjs --dry-run
```

### Required repository setup

The release workflow needs these owner settings once:

1. **Package already on npm.** Trusted publishing is configured on the package
   settings page, so the package must exist first. Bootstrap the first publish
   once with `npm login` and `npm publish --access public` (or any bootstrap
   token), then switch to trusted publishing.
2. **Trusted publisher on npmjs.com.** Package -> Settings -> Trusted
   publishing -> Add GitHub Actions:
   - Organization/user: `peterwwillis`
   - Repository: `pi-permission-modes`
   - Workflow filename: `release.yml`
   - Environment name: `npm-release`
   - Allowed actions: enable direct **`npm publish`** (not only
     `npm stage publish`).
3. **GitHub environment `npm-release`** on the repository, matching the trusted
   publisher's environment field. The workflow pauses for that environment's
   reviewers before releasing; the job needs `contents: write` and
   `id-token: write`.
4. **Public repository.** `npm publish --provenance` requires a public GitHub
   repository.
5. **Branch protection / ruleset on `main`.** Require pull requests and the
   status checks `test` and `typecheck`, but allow GitHub Actions (the workflow
   token) to bypass or add it as a bypass actor so the release workflow can
   push `chore(release): X.Y.Z` and its tag directly to `main`. If tag rules
   protect `v*`, allow the workflow to create them too.
6. Workflow permissions: make sure repository or organisation policy allows
   `contents: write` and `id-token: write`. The workflow can also be started
   manually from the Actions tab with `workflow_dispatch` (on `main`).

## Code layout

The module table, the decision flow, the invariants, and how to add a config
key are in [docs/architecture.md](docs/architecture.md). The user-facing
reference is the rest of `docs/`; it ships with the package, and every hint
the extension prints points at a section in it (`src/docs.ts`, guarded by
`src/docs.test.ts`), so a change in behavior usually comes with a change in
`docs/`.

## Changing the shipped defaults

`permission-mode.defaults.json` is compared against users' global configs at
session start (see `config-audit.ts`). Whenever you change a value in it:

1. Append the **previous** content to `defaults-history.json` as a new entry
   `{ "from": "<first version that shipped it>", "to": "<last version that
   shipped it>", "defaults": { ... } }` (drop the `$schema` key). The `to`
   version is the release *before* the one carrying your change.
2. Mention the change in the CHANGELOG; users with a stale copy will be told
   the field name and both values automatically.

The `config-audit.test.ts` suite fails if a history entry equals the current
defaults, which catches a forgotten step 1.

## Conventions

- **Keep decision logic pure and SDK-free** (`resolve`, `config-load`, `paths`,
  `bash-enforce`, `heuristics`, `approvals`, `util`, `plan-render`) so it's
  unit-testable with plain `node --test`. SDK imports in those modules must be
  **type-only**.
- The extension loads via jiti - relative imports use explicit `.ts` extensions.
- Node runs TypeScript in **strip-only** mode: no `enum`s and no constructor
  parameter properties (use plain fields).
- Add tests for any new pure helper; dispatcher-level behavior (prompt flows,
  blocks, mode lifecycle) belongs in the `index.test.ts` harness. Security
  boundaries belong in the OS sandbox / path checks, not in prompt text (see
  `SECURITY.md`).
