#!/bin/sh
# First-time setup for a Docker Compose deployment. Safe to run again: it never
# overwrites an existing .env or SECRET_KEY.
#   ./scripts/setup.sh [BIND_ADDR]
# BIND_ADDR is the address the web UI listens on, e.g. your Tailscale IP
# (`tailscale ip -4`). Without it the app is reachable from this machine only.
set -eu

cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
    cp .env.example .env
    echo "Created .env from .env.example"
fi

if ! grep -Eq '^SECRET_KEY=.{32,}' .env; then
    if command -v openssl >/dev/null 2>&1; then
        key=$(openssl rand -base64 48 | tr -d '\n/+=')
    else
        key=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
    fi
    # Replace the (empty or short) SECRET_KEY line, or append one.
    if grep -q '^SECRET_KEY=' .env; then
        sed -i.bak "s|^SECRET_KEY=.*|SECRET_KEY=$key|" .env && rm -f .env.bak
    else
        echo "SECRET_KEY=$key" >> .env
    fi
    echo "Generated SECRET_KEY"
fi

rand_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 24 | tr -d '\n/+='
    else
        python3 -c "import secrets; print(secrets.token_urlsafe(18))"
    fi
}

# Token the app uses to call the updater sidecar. Never overwrites a non-empty one.
if ! grep -Eq '^UPDATER_TOKEN=.+' .env; then
    token=$(rand_secret)
    if grep -q '^UPDATER_TOKEN=' .env; then
        sed -i.bak "s|^UPDATER_TOKEN=.*|UPDATER_TOKEN=$token|" .env && rm -f .env.bak
    else
        echo "UPDATER_TOKEN=$token" >> .env
    fi
    echo "Generated UPDATER_TOKEN"
fi

# Seed accounts: docker-compose.yml falls back to static default passwords when
# DEFAULT_*_PASSWORD is empty in .env, so they are not generated here.

if [ "${1:-}" != "" ]; then
    if grep -q '^BIND_ADDR=' .env; then
        sed -i.bak "s|^BIND_ADDR=.*|BIND_ADDR=$1|" .env && rm -f .env.bak
    else
        echo "BIND_ADDR=$1" >> .env
    fi
    echo "BIND_ADDR set to $1"
fi

mkdir -p data
bind_addr=$(grep '^BIND_ADDR=' .env | head -n 1 | cut -d= -f2- || true)
[ -n "$bind_addr" ] || bind_addr="127.0.0.1"
echo
echo "Next: docker compose pull && docker compose up -d"
echo "Open http://${bind_addr}:8080/login"
echo "Default sign-in on a fresh install (unless DEFAULT_*_PASSWORD is set in .env):"
echo "  admin    / NessusAdmin#2026"
echo "  operator / NessusOperator#2026"
echo "Change both at /account/password after the first sign-in."
