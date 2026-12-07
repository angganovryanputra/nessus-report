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
echo "Next: docker compose up -d --build"
echo "Open http://${bind_addr}:8080/login (uses seeded static credentials in .env, or /setup if cleared)."
