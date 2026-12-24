#!/usr/bin/env bash
# Build what an evaluation of one HowlBoard revision needs and Git does not hold.
#
# For `howlproof replay-fixed --prepare`: runs in the revision copy, with
# HOWLFRAME_BIN naming the compiler that revision builds with.
set -euo pipefail

: "${HOWLFRAME_BIN:?prepare_howlboard.sh: set HOWLFRAME_BIN to a HowlFrame compiler}"

cp "$HOWLFRAME_BIN" ./howlframe_bin
chmod 700 ./howlframe_bin

reported="$(./howlframe_bin --version)"
reported="${reported%%$'\n'*}"

case "$reported" in
  "HowlFrame 0.1.0")
    ./howlframe_bin frontend/app.howl -o frontend
    ;;
  "HowlFrame 0.2.0")
    ./howlframe_bin build frontend/app.howl --target=js -o frontend
    ;;
  *)
    echo "prepare_howlboard.sh: unknown HowlFrame version: '${reported}'" >&2
    exit 1
    ;;
esac

./howlframe_bin -compile-bc backend/server.howl -o backend/server.hfbc
