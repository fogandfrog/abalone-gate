#!/bin/sh
# Run from the repository root with a locally built gateway. No listeners open.
set -eu
umask 077
work=$(mktemp -d /tmp/abalone-example.XXXXXXXX)
trap 'rm -f "$work"/session-key "$work"/sid-key "$work"/log-hash-key "$work"/abalone.toml; rmdir "$work"' EXIT
for key in session-key sid-key log-hash-key; do
    openssl rand -out "$work/$key" 32
done
sed "s|/run/secrets/|$work/|g" deploy/compose/abalone.toml > "$work/abalone.toml"
gateway=${1:-target/debug/abalone}
"$gateway" --config "$work/abalone.toml" config validate
"$gateway" --config "$work/abalone.toml" explain https://app.example.com/
