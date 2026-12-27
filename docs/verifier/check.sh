#!/bin/sh
set -eu
umask 077
scripts=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
cd "$work"
export ABALONE_ISSUER=https://auth.example.com ABALONE_AUDIENCE=https://wiki.example.com
for profile in ML-DSA-65 ES384+ML-DSA-65 jwt:EdDSA jwt:ES384 \
    jws:EdDSA jws:ES384 'jws:["ML-DSA-65"]' 'jws:["EdDSA","ES384"]' \
    'jws:["ML-DSA-65","EdDSA"]' 'jws:["ML-DSA-65","ES384"]' \
    'jws:["EdDSA","ES384","ML-DSA-65"]'; do
    if [ "$profile" != ML-DSA-65 ] && [ -n "${MEASURE_MEMORY:-}" ]; then break; fi
    mkdir "$work/$profile"
    cd "$work/$profile"
    unset ABALONE_FORMAT
    case "$profile" in
        *:*) export ABALONE_FORMAT="${profile%%:*}" ;;
    esac
    export ABALONE_ALGORITHM="${profile#*:}" ABALONE_JWKS_FILE="$PWD/jwks"
    "$FIXTURE"
    if [ "$1" = python ]; then
        python3 -B "$scripts/check.py"
    else
        if [ -f downgrade ]; then
            mv valid previous
            "$FIXTURE"
        fi
        "$BIN" serve --socket test.sock &
        server=$!
        trap 'kill "$server" 2>/dev/null || true' EXIT
        for i in $(seq 100); do [ ! -S test.sock ] || break; sleep .05; done
        workers=""
        for i in $(seq 8); do php "$scripts/check.php" & workers="$workers $!"; done
        for p in $workers; do wait "$p"; done
        kill "$server"
        wait "$server"
        trap - EXIT
    fi
done
