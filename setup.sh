#!/bin/sh
# Render caddy/lore configs from *.tmpl using values in .env.
# Idempotent: safe to re-run after editing .env or the templates.
set -eu
cd "$(dirname "$0")"

[ -f .env ] || { echo "error: copy .env.example to .env and edit it first" >&2; exit 1; }

# Read .env literally, line by line. Do NOT source it. Strip one layer of
# surrounding single quotes so $-containing values stay docker-compose-safe.
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    key=${line%%=*}
    val=${line#*=}
    case $val in
        \'*\') val=${val#\'}; val=${val%\'} ;;
    esac
    export "$key=$val"
done < .env

for v in LORE_HOST LORE_AUTH_HOST LORE_WEB_HOST MEM_HOST MEMORY_REPO \
         MEMORY_OAUTH_ISSUER MEMORY_OAUTH_CLIENT_ID MEMORY_OAUTH_SUBJECT \
         MEMORY_GITHUB_APP_CLIENT_ID MEMORY_GITHUB_REPOSITORY; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "error: $v is not set in .env" >&2; exit 1; }
done

render() {
    python3 - "$1" "$2" <<'PYEOF'
import os, sys
tmpl, out = sys.argv[1], sys.argv[2]
text = open(tmpl).read()
keys = ["LORE_HOST", "LORE_AUTH_HOST", "LORE_WEB_HOST", "MEM_HOST"]
for k in keys:
    text = text.replace("{{%s}}" % k, os.environ.get(k, ""))
if "{{" in text:
    sys.exit(f"error: unrendered placeholder remains in {out}")
open(out, "w").write(text)
print(f"rendered {out}")
PYEOF
}

export LORE_HOST LORE_AUTH_HOST LORE_WEB_HOST MEM_HOST

render caddy/Caddyfile.tmpl  caddy/Caddyfile
render lore/local.toml.tmpl  lore/local.toml

# git-sync reads the key through the host user's group (see docker-compose.yml).
if [ ! -f memory/deploy_key ]; then
    ssh-keygen -q -t ed25519 -N '' -C "kaguya memory-sync" -f memory/deploy_key
    echo "generated memory/deploy_key; add memory/deploy_key.pub to $MEMORY_REPO"
    echo "as a read-only deploy key before starting memory-sync"
fi
chmod 0640 memory/deploy_key
[ "$(stat -c %g memory/deploy_key)" = 1000 ] || {
    echo "error: memory/deploy_key must belong to group 1000, the group memory-sync" >&2
    echo "runs as (see docker-compose.yml): run setup.sh as that user or chgrp it" >&2
    exit 1
}

# memory-mcp runs as uid 1000 and reads the App key directly.
[ -f memory/github-app.pem ] || {
    echo "error: put the GitHub App's private key in memory/github-app.pem" >&2
    exit 1
}
chmod 0600 memory/github-app.pem
[ "$(stat -c %u memory/github-app.pem)" = 1000 ] || {
    echo "error: memory/github-app.pem must belong to uid 1000, the user memory-mcp" >&2
    echo "runs as: run setup.sh as that user or chown it" >&2
    exit 1
}

echo "done. next: build the loreserver image (see README), then: docker compose up -d"
