# MirrorStack CLI

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Official command-line tool for the MirrorStack platform.

## Install

```bash
cargo install --git https://github.com/mirrorstack-ai/mirrorstack-cli
```

Pre-built releases (brew, scoop, deb) coming with the next milestone.

## Commands

```bash
mirrorstack login              # Opens the browser and completes automatically on macOS/Linux
mirrorstack login --no-browser # Sign in on SSH/headless (paste the code shown on the page)
mirrorstack logout             # Revoke the current session and wipe local credentials
mirrorstack whoami             # Print the currently signed-in user
mirrorstack app module init    # Register a new module on the platform
mirrorstack app module rename  # Safely rename a module slug without changing its ID
mirrorstack module deploy      # Cross-compile Linux/arm64, package a bootstrap zip, and upload it
mirrorstack module build --out ../out  # Build the same release candidate with no login or platform call: receipt.json + bootstrap.zip
mirrorstack module build --out ../out --offline --modcache /opt/go-modcache  # Same build with GOPROXY=off against a baked module cache (no network)
mirrorstack app web deploy     # Deploy a static build directory to app hosting
mirrorstack module capabilities         # Which host slots exist, who fills them, what is broken
mirrorstack module capabilities --json  # …the same index, machine-readable
mirrorstack module capabilities --app @me/my-app  # …resolved against the app's installed versions
mirrorstack module move --app my-app --module media             # Pick a published version to move that install onto
mirrorstack module move --app my-app --module media --to 0.2.0  # …or name it outright
mirrorstack apps client install --app my-app                    # Install every installed module's client into node_modules,
                                                                 # write mirrorstack.modules.json, generate @mirrorstack-ai/modules
mirrorstack apps client install --app my-app --frozen           # CI: install exactly the manifest, fail on drift
mirrorstack apps client install --app my-app --dev              # Keep reinstalling as tunnels publish new revisions
mirrorstack apps client install --app my-app --oidc --frozen    # CI, no login: authenticate with the job's GitHub Actions identity
mirrorstack dev --tunnel                                        # Dev tunnel reachable from your sandbox/dev device only
mirrorstack dev --tunnel --shared                                # ...reachable by every member of an app with this module's route-local switch on; also publishes the web bundle to the CDN
mirrorstack dev --tunnel --share                                 # Deprecated alias for --shared; will be removed in a later release
mirrorstack --help             # Show help
mirrorstack --version          # Show CLI version
```

What `module deploy` publishes: the program, the pages and the module client,
all built from the same frozen copy of your source. The client is built with
`client/package.json`'s `scripts.build`, which must write `client/dist`. If an
upload fails, run the same command again: it uploads what is still missing, and
the deploy fails as long as anything is.

## Module clients in an app

`mirrorstack apps client install --app <slug>` asks the platform which of the
app's installed modules publish a client (a module's `mirrorstack dev --tunnel`
publishes one), lays each into `node_modules/@mirrorstack-ai/<owner>/<module>`,
and then:

- writes **`mirrorstack.modules.json`** in the project — the record of what was
  installed (`app`, and `owner` / `module` / `revision` per client). Commit it,
  like a lockfile. `--frozen` installs exactly that and fails naming every
  difference (a revision moved, a client appeared or vanished, a different
  app), which is what lets CI reproduce a developer's tree.
- generates **`@mirrorstack-ai/modules`** in `node_modules`: static imports of
  every installed client and one `createClient({ apiUrl, appSlug, credential? })`
  that registers them all, keyed by the module slug in camelCase:

```ts
import { createClient } from "@mirrorstack-ai/modules";

const client = createClient({ apiUrl, appSlug, credential });
await client.modules.userCore.listProviders();
```

Nothing scans `node_modules` at runtime and nothing is re-declared by hand:
the manifest is the source, and a module's client package exports a factory
named after its slug (`userCore` for `user-core`).

### CI: installing module clients without a login

`--oidc` authenticates with the job's own GitHub Actions identity instead of
an interactive login — the same mechanism `apps web deploy --oidc` uses,
scoped to installing module clients rather than deploying:

```yaml
permissions:
  id-token: write

steps:
  - run: mirrorstack apps client install --app <slug> --oidc --frozen
  - run: pnpm typecheck && pnpm build
```

The first run from a new repo creates a pending binding — approve it once in
the app's deployment settings (console → app → deployment settings →
**模組安裝**), then re-run the job. The grant lives 15 minutes, so `--oidc`
refuses to pair with `--dev`; use an interactive login for a watcher.

## Deploy tokens

Create a token in the app's deployment settings on the platform. Its value is
shown exactly once and does not expire.

```bash
export MIRRORSTACK_TOKEN=...
mirrorstack apps web deploy --app <slug> --dir out
mirrorstack apps client install --app <slug> --frozen  # same token, no --oidc needed
```

Revoke the token when it is no longer needed.

## Local development

Build:

```bash
cargo build
cargo test
```

Run against local services. Easiest is a `.env` file in the project
root — copy `.env.example` and edit:

```bash
cp .env.example .env
cargo run -- login
```

Or set the env vars per-invocation (these always win over `.env`):

```bash
MIRRORSTACK_API_URL=http://localhost:8081 \
MIRRORSTACK_WEB_URL=http://localhost:3000 \
cargo run -- login
```

Which server the tool talks to:

- A `.env` file may name `localhost`, or a known address of the platform:
  `https` on `api.mirrorstack.ai`, `account.mirrorstack.ai`,
  `api.alpha.mirrorstack.ai` or `account.alpha.mirrorstack.ai`, alone or with
  `/account` or `/dispatch`. Any other address in it is ignored, with a
  warning. Set another server in your shell.
- A `MIRRORSTACK_*` address on another machine must use `https`, also when your
  shell sets it.
- Proxy settings and other settings of your computer (`HOME`, `BROWSER`) come from
  your shell only, and `localhost` never uses a proxy.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
