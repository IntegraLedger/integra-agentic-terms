# Contributing

The packages in this repository are no longer maintained, and new features are not taken here. Work on the Legal Context
Protocol goes on in [lcp-core](https://github.com/IntegraLedger/lcp-core), [lcp](https://github.com/IntegraLedger/lcp) and
[lcp-buyer](https://github.com/IntegraLedger/lcp-buyer). This file covers how to build and test what is here, the rules a
change follows, and how to submit it.

## Setting up

You need:

- Node.js 26.13.1 (`.node-version`);
- pnpm 12.11.2 (the `packageManager` field of `package.json`);
- [uv](https://docs.astral.sh/uv/), for the Python package.

```sh
pnpm install --frozen-lockfile
pnpm -r --if-present run build
```

The workspace installs with `minimumReleaseAge: 1440` (no package version younger than a day), `trustPolicy:
no-downgrade` and `strictDepBuilds: true`, and `permissions` denies the builds of `esbuild` and `secp256k1`, each
`{build: false}`. Every dependency and devDependency is pinned to an exact version. Peer dependencies are ranges:
`@integraledger/lcp` is a peer of both TypeScript packages, with an exact devDependency for their own tests, so an
application and the gate share one copy of lcp. A change that adds a dependency pins an exact version.

## The layout

| Folder | What it holds |
| --- | --- |
| `agentic-terms/` | `@integraledger/terms`, the TypeScript buyer gate. `src/pairings/` holds one module per pairing. |
| `agentic-terms-mcp/` | `@integraledger/terms-mcp`, the MCP server, and `skills/`, the agent skill. |
| `agentic-terms-py/` | `integraledger-terms`, the Python buyer gate, with its own bindings. |
| `docs/` | The documentation of the last versions, in Markdown. |
| `scripts/docs.mjs` | Generates the pairing tables and checks every documentation sample. |
| `website/` | The Worker that answers agenticterms.integraledger.com with one notice: the packages are no longer maintained. |

The TypeScript packages import only `@integraledger/lcp` (and the MCP server also `@integraledger/terms`). CI checks
that boundary.

## Testing

These are the commands CI runs. CI runs on pushes to `main`, not on pull requests: run them yourself before you open a
pull request, and say in it that they pass.

```sh
pnpm -r --if-present run build
pnpm -r --if-present run typecheck
pnpm -r --if-present run test

cd agentic-terms-py
uv run --locked --python 3.11 pytest -q
uv run --locked --python 3.14 pytest -q
uv run --locked --python 3.14 mypy --strict src tests
cd ..

node scripts/docs.mjs check
node --test website/worker.test.js
```

The Python tests read the shared vectors from `agentic-terms/node_modules/@integraledger/lcp/vectors`, so install the
TypeScript side first.

### What CI's install-policy and Node.js steps check

You need this only when you change a workflow or a workspace setting.

CI's install-policy step holds the policy: every `pnpm-workspace.yaml` git lists sets
`minimumReleaseAge: 1440`, `trustPolicy: no-downgrade` and `strictDepBuilds: true`, and before the install `pnpm config
get` reads those three values in each folder that holds one, every override as an exact version or a removal below one,
every catalog entry as an exact version, `autoInstallPeers` unset or `false`, and no `pnpmfile`, `globalPnpmfile` or
`configDependencies`. No other setting is admitted but `packages` (the root's alone: relative globs that exclude each
folder holding its own workspace file, here `"*"`, so `pnpm -r` reaches every package), `permissions`
(each package's `build` and `skills` decisions, every one `false`), `minimumReleaseAgeExclude` (exact
`'@integraledger/<name>@<x.y.z>'` versions a lockfile installs, one to an entry, or several of one package in pnpm's own
form, `'@integraledger/<name>@<x.y.z> || <x.y.z>'`, single- or double-quoted as pnpm writes them), `overrides` (exact
registry versions: no range, prerelease, URL, `file:`, `link:`, git, `github:` or `npm:` alias; or `"-"`, which removes
a dependency and adds no code, under a selector that names a parent at an exact version and a child with no version,
`"<name>@<x.y.z>><child>": "-"`, quoted either way), `catalog` and `catalogs` (the versions a manifest names by
`catalog:`, each an exact registry version by the same rule, and none a `catalog:` reference), `patchedDependencies`
(exact versions, each patched by a file under `patches/` that git lists) and `autoInstallPeers: false`, so that no peer
enters an install unless a package declares it. In `permissions`, `overrides` and the catalogs, a package name and a
version may each be plain, single- or double-quoted. Any line may end in a comment, one or more spaces, `#` and any
text, and what comes before it is held as the line would be without one; a `#` with no space before it, or inside
quotes, is part of the value. `allowBuilds`, `allowSkills`, `ignoredBuiltDependencies`, `pnpmfile`, `globalPnpmfile`,
`configDependencies` and every other key are refused, each by name, so every package decision is in one place and no
file of hooks is named, and a line indented under a setting is refused too. Every `package.json`'s `pnpm.overrides`,
`resolutions` and `overrides`, npm's nested form included, name exact versions. Every package in every lockfile comes
from the registry by its integrity, a `link:` reaches only a workspace package, and no dependency is a file, directory,
git or tarball source. Every `.npmrc` git lists, at any depth, holds only comments, blank lines,
`registry=https://registry.npmjs.org/` and `engine-strict=true`, whatever pnpm reads from it; any other line is refused
by its file and line. Git lists no `.pnpmfile.cjs` or `.pnpmfile.mjs`, at any depth, since pnpm runs the hooks in the
root's at install time; each is refused by its file. No workflow sets pnpm's settings by a `pnpm_config_` environment
variable, a `--config.` flag or the `pnpm config` command, its alias or its shorthands; the one line admitted is the
step's own `config get` read. The step reads the committed files, pnpm's reading of them and the workflows' lines. A
workflow step that rewrites a checked file before the install, such as a `sed -i` on `pnpm-workspace.yaml`, or that
builds a setting's name at run time, is code, like a step that deletes this check, and this check does not read it.

CI's Node.js step reads every workflow in `.github/workflows`, `.yml` and `.yaml`. Every job that runs a step fetches
the Node.js `.node-version` names, checked against one SHA-256, in one step, byte for byte the same in every job, before
its first other step that runs, and no workflow names another Node.js download but the one `.node-version-floor`
names; the step runs under that Node.js and fails under another. The `floor` job fetches that one in a step of its
own, checked against one SHA-256 and adding nothing to `PATH`, and runs both TypeScript packages' tests on it; its
major is the one each package's `engines.node` allows. Every download in a workflow is
`curl -fsSL --retry 5 --retry-all-errors -o "$RUNNER_TEMP/<file>" https://<address>`, which retries a failed transfer
five times whatever the error, and writes one file. No workflow uses `setup-node`, `continue-on-error`, `if:`,
`container:`, `shell:` or a `PATH:` key, or writes `$GITHUB_ENV`, and only the Node.js and pnpm fetches write
`$GITHUB_PATH`. Every workflow is written in YAML's plain block style: outside a block scalar (`run: |`), each line is
blank, a comment, or one plain key and its value, with no flow mapping but `{}`, no flow sequence of anything but plain
words, and no anchor, alias, tag or quoted value that does not close on its own line, and a block scalar's header holds
only its indicators and a comment. Each workflow has one `jobs:` line, and every line under it is blank, a comment, a
job's own line (`<name>:`, indented two spaces) or a line inside a job. The step reads the jobs' steps only outside a
block scalar, so the text a block scalar holds is never read as a step.

## Rules for a change

- **Both gates change together.** The TypeScript and Python gates are two implementations of one set of rules. A change
  to what the gate reads, fetches, builds, compares or declines lands in both, and the shared vectors decide what is
  right.
- **Expected values come from outside the code.** A test's expected value comes from a specification, a published
  vector, or a recording of a real rail, never from the output of the code under test.
- **Hash the exact bytes.** The gate hashes the ATR's bytes as received and parses those same bytes, by the grammar the
  profile `agentic-terms/profiles/buyer-gate.md` fixes; nothing re-serialises or normalises them.
- **No business or legal logic.** The gate compares hashes and builds payments. It does not judge terms, prices,
  payees or amounts.
- **Comments say what the code does.**

## Documentation

`node scripts/docs.mjs check` checks the TypeScript, Python and JSON samples in the READMEs, the skill and `docs/`. It
extracts each fenced block and:

| Fence | What the check does |
| --- | --- |
| ` ```ts ` | Type-checks it against the built packages, then runs it with Node.js. |
| ` ```ts no-run ` | Type-checks it only. Use it for a sample that needs a live seller, wallet or client. |
| ` ```python ` | Runs it in the Python package's environment. |
| ` ```python no-run ` | Compiles it only. |
| ` ```json ` | Parses it. |
| ` ```text output ` | Compares it with what the runnable sample just before it printed. |

Any other fence, such as ` ```sh `, ` ```yaml ` or ` ```mermaid `, is prose: the check neither runs nor parses it.

A sample is complete: its imports, its values, and a local stand-in for any network it needs. Samples use the shared
vectors' values, so they print the same output on every run. A TypeScript sample imports from the package names
(`@integraledger/terms`), never from relative paths.

The pairing tables in the package READMEs and in `docs/reference/pairings.md` are generated from the code. After you
add or change a pairing, run:

```sh
node scripts/docs.mjs generate
```

The notice in `website/` has no build and no dependency. `node --test website/worker.test.js`, at the root, tests it.

## Submitting a change

1. Fork the repository and create a branch.
2. Make the change, with its tests and documentation.
3. Run the commands above.
4. Commit with a sign-off (below), push, and open a pull request that says what the change does and how you tested it.

### Sign your commits

Every commit carries a [Developer Certificate of Origin](https://developercertificate.org) sign-off: a
`Signed-off-by:` line with your name and email, which certifies that you wrote the change or have the right to submit
it under the repository's license.

```sh
git commit -s -m "Describe what the change does"
```

To sign off commits you have already made on your branch:

```sh
git rebase --signoff main
```

On every push to `main`, CI reads every commit in `main`'s history and fails if a commit has no `Signed-off-by:` trailer
or its message matches the agent pattern in `.github/workflows/ci.yml` (`Co-authored-by`, `generated with` and the names
it lists, in upper or lower case). It runs after the push and cannot hold a commit back, so sign off every commit before
you open a pull request.

## Conduct

This project follows the [Contributor Covenant](./CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](./LICENSE).
