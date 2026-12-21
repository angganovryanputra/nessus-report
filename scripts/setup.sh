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

# Give each seed account that has a username but no password a random one.
# The passwords are shown once here; change them after the first sign-in.
for role in ADMIN OPERATOR; do
    user=$(grep "^DEFAULT_${role}_USER=" .env | head -n 1 | cut -d= -f2- || true)
    if [ -n "$user" ] && grep -Eq "^DEFAULT_${role}_PASSWORD=$" .env; then
        pw=$(rand_secret)
        sed -i.bak "s|^DEFAULT_${role}_PASSWORD=$|DEFAULT_${role}_PASSWORD=$pw|" .env && rm -f .env.bak
        echo "Generated password for '$user': $pw"
    fi
done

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
echo "Open http://${bind_addr}:8080/login (sign in with the account printed above, or use /setup if no account is configured)."
