# Working on kaguya

The README explains how the stack works. These are the rules that are easy to
break without noticing.

- This repository is public. Never commit `.env`, keys, tokens, or anything
  `setup.sh` renders. Edit the `*.tmpl` file, not its output.
- `renovate.json`, `ops/update.sh` and `ops/install.sh` are byte-identical in
  yaito3014/iroha, yaito3014/kaguya and yaito3014/yachiyo. Make the same change
  in all three. Stack-specific behavior goes in `ops/stack.sh`.
- Merging to `main` deploys: the host pulls it the next night. If a change needs
  manual steps on the host, put `[manual-deploy]` in the commit message;
  `ops/update.sh` reads commit messages, not PR descriptions.
- A change to `*.tmpl`, `.env.example` or `setup.sh` is always deployed by hand,
  and holds back every commit merged after it until then.
- A new required `.env` variable goes in `.env.example` and in `setup.sh`'s
  checks.
- A change under `auth/` reaches the host only with a release. Changes that don't
  need to ship yet, such as tests or crate updates, don't need one. To release,
  bump `version` in `auth/Cargo.toml` (and `auth/Cargo.lock`) and the
  `kaguya-auth` tag in `docker-compose.yml` in the same commit. Published tags
  are never overwritten.
- lore-web and memory-mcp are built in their own repositories. Here, only their
  image tags and settings change.
- Test kaguya-auth the way CI does: `docker build --target builder -t builder
  auth`, then `docker run --rm builder cargo test --release --locked`.
