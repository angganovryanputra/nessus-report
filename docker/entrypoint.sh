#!/bin/sh
# Starts as root only to make the data volume usable, then runs the app as pwuser (uid 1001).
# A fresh bind mount (./data created by Docker) is owned by root; without this step the app
# could not write its database. Ownership is only changed when something is not pwuser's.
set -e

DATA_DIR="${DATA_DIR:-/data}"

if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA_DIR/tmp"
    if [ -n "$(find "$DATA_DIR" ! -user pwuser -print -quit)" ]; then
        echo "entrypoint: giving $DATA_DIR to pwuser (uid 1001)"
        chown -R pwuser:pwuser "$DATA_DIR"
    fi
    exec setpriv --reuid=pwuser --regid=pwuser --init-groups "$@"
fi

exec "$@"
