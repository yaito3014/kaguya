# kaguya

Self-hosted [Lore](https://github.com/EpicGames/lore) version-control server,
authenticated by an external **Authentik** IdP (the "lore" OIDC application).

Lore speaks QUIC (UDP 41337) for clone/push, so it is published directly rather
than through Caddy. Caddy issues the QUIC TLS certificate for `LORE_HOST`, and
Lore reads it from the shared `caddy-data` volume.

Authentication is a two-hop exchange. The client logs in to Authentik (device
flow) for identity. The `kaguya-auth` service then verifies that OIDC id token and
mints a short-lived, repository-scoped token signed with its own key; loreserver
verifies *that* token (issuer `https://<LORE_AUTH_HOST>`, audience `<LORE_HOST>`,
JWKS read from the shared `auth-keys` volume). The scope loreserver's storage
and revision services require lives in the minted token's `resources` claim — the
OIDC id token carries none, which is why `kaguya-auth` re-issues it.

## Requirements

- A VPS with a public IP; ports 80/443 (ACME) and 41337 (TCP+UDP) open; Docker + Compose
- An A record for `lore.` pointing at this VPS, DNS-only (grey cloud)
- A reachable Authentik instance with a "lore" OIDC application; its issuer goes
  in `OIDC_ISSUER` (e.g. `https://id.<domain>/application/o/lore/`)
- A CNAME for `LORE_AUTH_HOST` pointing at this VPS (Caddy fronts `kaguya-auth`)
- A CNAME for `LORE_WEB_HOST` pointing at this VPS (Caddy fronts the web frontend),
  registered in Authentik as a redirect URI (see the web frontend section)
- A CNAME for `MEM_HOST` pointing at this VPS (Caddy fronts memory-mcp), and a
  read-only deploy key on the agent-memory repository (see the agent memory section)
- `python3` for `setup.sh`

## Build the images

CI (`.github/workflows/images.yml`) builds kaguya-auth and loreserver and
publishes them to GHCR; the VPS only pulls.

- **kaguya-auth** builds on every push to `main` that touches `auth/`, tagged
  with the `version` in its `Cargo.toml`.
  An existing tag is never overwritten, so to release: bump `version`, bump the
  matching tag in `docker-compose.yml`, commit both together.
- **lore-web** (the `web` service) is built and published by its own repository,
  [yaito3014/lore-web](https://github.com/yaito3014/lore-web), tagged with its
  `package.json` version; to deploy a release, bump the tag in
  `docker-compose.yml`.
- **loreserver** builds from upstream `EpicGames/lore` on demand (it needs
  several GB of RAM, which GitHub's runners have). Run the workflow by hand with
  `lore_ref` set to the upstream tag (e.g. `v0.15.0`), then bump the tag in
  `docker-compose.yml`. Re-check `lore/local.toml.tmpl` against the new release.

GHCR packages start out private. Either make each package public once
(package settings → visibility) or `docker login ghcr.io` on the VPS with a
read-only (`read:packages`) token.

To build by hand instead, tag the images with the same `ghcr.io/...` names:

    docker build --platform linux/amd64 -t ghcr.io/yaito3014/kaguya-auth:0.3.1 ./auth
    # loreserver: from a clone of github.com/EpicGames/lore
    docker build --platform linux/amd64 -f lore-server/Dockerfile \
        -t ghcr.io/yaito3014/loreserver:v0.15.0 .

`kaguya-auth` generates its RSA signing key on first start and persists it in the
`auth-keys` volume; it writes the public JWKS there too, and loreserver reads it
via `file://`. The key survives restarts and image rebuilds. Removing the volume
(`docker compose down -v`) regenerates it — loreserver picks up the new key on
the next token automatically.

## Quick start

    cp .env.example .env
    $EDITOR .env          # LORE_HOST, OIDC_ISSUER, LORE_AUTH_HOST, MEM_HOST, ...
    ./setup.sh            # renders caddy + lore configs, makes the memory deploy key
    docker compose up -d

Log in interactively — `kaguya-auth` runs the device flow against Authentik for you:

    lore auth login lore://lore.yai.to:41337      # opens a browser
    lore auth login --no-browser lore://lore.yai.to:41337   # prints the URL instead

This opens the Authentik login page; approve it and the CLI stores the session.
`kaguya-auth` verifies the OIDC identity and issues its own signed token.

**Refresh is not supported**: the `lore` client has no refresh call wired for
this flow, so when the token expires you log in again (there is nothing to renew
in the background). Tokens are issued with the OIDC id token's expiry.

loreserver trusts only `kaguya-auth` as issuer, so the old `get-token.sh` /
`--token-type lore` path (which hands the CLI a raw OIDC id token) no longer works:
loreserver rejects the OIDC-signed identity token. Use `lore auth login`.
`examples/get-token.sh` is kept only as a reference for the device flow.

## Authorization (ReBAC)

`kaguya-auth` enforces per-repository access from a SQLite store (in the
`auth-data` volume). Repositories are created under the creator's username,
GitHub-style: `lore://<LORE_HOST>:41337/<username>/<name>`, where the username
is the Authentik one (compared regardless of case); any other name is refused
as an invalid repository name. Repositories created before this rule keep their
names. Creating a repository records the creator as its **owner**; the exchange
then mints a token scoped to exactly the repositories the caller may access,
which is what loreserver's storage/revision authorization reads. A caller with
no grant on a repository cannot clone or push it.

Two roles: **owner** (access plus privileged operations — obliterate, admin,
migrate) and **member** (access: clone and push). Lore's storage authorizes on
the resource id alone, so there is no enforceable read-only role. Manage grants
and groups with the binary's admin subcommands:

    docker compose exec auth kaguya-auth grant  <subject> <urc-id> owner|member
    docker compose exec auth kaguya-auth revoke <subject> <urc-id>
    docker compose exec auth kaguya-auth group-add <group> <subject>
    docker compose exec auth kaguya-auth group-del <group> <subject>
    docker compose exec auth kaguya-auth ls <urc-id>

`<subject>` is a user id (the JWT `sub`) or `group:<name>`. `<urc-id>` is
`urc-<repository-id>` (the 32-hex id `lore` prints, e.g. from `lore status`).
Repositories created before ReBAC was enabled have no recorded owner; grant one
with `kaguya-auth grant <your-sub> <urc-id> owner`.

## Web frontend

`LORE_WEB_HOST` (e.g. `app.lore.yai.to`) serves a read-only web UI — the `web`
service, [lore-web](https://github.com/yaito3014/lore-web), a BFF. Sign in with
Authentik, then browse the repositories you can access. It stores nothing: it logs
you in via the OIDC provider (auth-code + PKCE), exchanges that identity through
`kaguya-auth` for your Lore token, and reads loreserver over gRPC on your behalf, so
the same per-user ReBAC applies — you see only your repositories.

Setup:
- In Authentik, the "lore" OIDC provider's client id is shared by the CLI and the
  web frontend; add `https://<LORE_WEB_HOST>/auth/callback` to its redirect URIs.
  The frontend is a public client — PKCE, no secret.
- Point `LORE_WEB_HOST` (CNAME) at this VPS so Caddy can issue its certificate.

Scope is read-only browsing (repositories now; branches/history/tree/file view as
it grows). There is no push from the web.

## Agent memory (memory-mcp)

`MEM_HOST` (e.g. `mem.yai.to`) serves the private agent-memory repository to chat
apps over MCP: the `memory` service,
[memory-mcp](https://github.com/yaito3014/memory-mcp), at `https://<MEM_HOST>/mcp`
(Streamable HTTP). Its tools read the memory, except `propose_facts`, which
commits proposed facts to `MEMORY_GITHUB_REPOSITORY` for review (agent-memory's
`prompts/proposals.md` merges them). It commits as a GitHub App installed on
that repository alone, so chat apps cannot change the memory itself. `/mcp` is
an OAuth protected resource: clients sign in through the Authentik `mem`
application (yachiyo's `authentik/blueprints/memory.yaml`), and memory-mcp
accepts only that application's access tokens for the one user in
`MEMORY_OAUTH_SUBJECT`. `/healthz` is open.

The `memory-sync` service (git-sync) clones `MEMORY_REPO` into the `memory-git`
volume and pulls every 5 minutes; `memory` mounts it read-only and never sees the
deploy key. The volume is rebuilt from GitHub, so it is not backed up.

Setup:
- Set `MEM_HOST`, `MEMORY_REPO` and the `MEMORY_OAUTH_*` values in `.env`,
  then run `./setup.sh`. It generates `memory/deploy_key` on first run.
  `MEMORY_OAUTH_CLIENT_ID` is on the `memory` provider's page in Authentik.
  `MEMORY_OAUTH_SUBJECT` is the owner's `sub` for that application; with the
  provider's hashed-user-id subject mode it is the user's `uid`
  (on yachiyo: `docker compose exec server ak shell -c
  'print(User.objects.get(username="<name>").uid)'`).
- Add `memory/deploy_key.pub` to the repository as a deploy key without write
  access.
- Create a private repository for proposals and a GitHub App owned by your
  account: no webhook, Repository permissions Contents "Read and write" only,
  installable only on your account. Install it on the proposals repository
  alone. Set `MEMORY_GITHUB_APP_CLIENT_ID` (the App's client ID) and
  `MEMORY_GITHUB_REPOSITORY` (`owner/name`), and copy a private key generated
  on the App's page to `memory/github-app.pem` before running `./setup.sh`.
- Point `MEM_HOST` (CNAME) at this VPS so Caddy can issue its certificate.

`memory/known_hosts` pins GitHub's SSH host keys (from
`https://api.github.com/meta`); refresh it if GitHub rotates them.

To connect claude.ai, add a custom connector with URL `https://<MEM_HOST>/mcp`,
sign-in method OAuth with "Your own OAuth client", and the `memory` provider's
client id and secret from Authentik.

To connect ChatGPT, add a connector with the same URL and OAuth, entering the
same client id and secret. ChatGPT signs in through a callback URL unique to
each connector (`https://chatgpt.com/connector/oauth/<id>`), and the `memory`
provider allows only the one listed in yachiyo's blueprint. A recreated
connector therefore gets Authentik's redirect URI error until its new callback
replaces the old one there; the URL is the `redirect_uri` of the failed
authorize request.

## Automated updates

Updates are pull-based: nothing outside this VPS can push to it.

- **Images:** [Renovate](https://github.com/apps/renovate) opens PRs that bump
  the image tags and digests pinned in `docker-compose.yml` (see `renovate.json`).
  Patch, minor and digest bumps merge automatically once CI passes. Major bumps,
  and Headscale/Authentik feature releases, wait for you and are marked
  `[manual-deploy]`.
- **Deploy:** a nightly `kaguya-update` timer runs `ops/update.sh`. It
  fast-forwards to `origin/main`, pulls the images, backs up (`ops/stack.sh`),
  restarts, and health-checks. If the checks fail it rolls back to the previous
  commit and does not retry that commit. It does not deploy commits marked
  `[manual-deploy]`, or commits that change `*.tmpl`, `.env.example` or
  `setup.sh`; it sends a reminder each night instead.
- **OS:** unattended security upgrades, with a reboot at 05:20 if one is
  needed. Docker is held back, because upgrading the engine restarts every
  container.

Setup, once per VPS: install the Renovate GitHub app on this repo, add
`UPDATE_NOTIFY_URL` to `.env` (optional; an [ntfy](https://ntfy.sh) topic URL
works), then:

    sudo ops/install.sh               # timer at 03:00 + unattended-upgrades
    systemctl list-timers kaguya-update  # next run
    journalctl -u kaguya-update          # past runs

For a `[manual-deploy]` change: read the upstream notes, do any manual steps,
then run `ops/update.sh --force`. For a new loreserver, re-check
`lore/local.toml.tmpl` first.

A change to `*.tmpl`, `.env.example` or `setup.sh` is always deployed by hand,
because `update.sh` never re-renders configs: `git pull`, `./setup.sh`, then
`docker compose pull && docker compose up -d`.

Backups go to `/var/backups/kaguya/<time>-<previous commit>/` (newest 5 kept;
local only, so copy them off the host yourself). Rollback never restores data.
If a one-way migration ran and the old version cannot start, restore by hand
from that directory:

    docker compose stop lore auth
    # likewise auth-keys.tgz -> auth:/keys and auth-data.tgz -> auth:/data
    docker run --rm -i --volumes-from "$(docker compose ps -aq lore)" busybox:1.37 \
        sh -c 'rm -rf /data/* && tar xzf - -C /data' < lore-data.tgz
    docker compose up -d

## Notes

- **`[environment]` is undocumented upstream.** Re-check `lore/local.toml.tmpl`
  against the Lore source on upgrade (verified against v0.15.0).
- The QUIC cert path in `lore/local.toml.tmpl` follows Caddy's ACME (Let's
  Encrypt) layout; if you change ACME CA, update the directory name.
