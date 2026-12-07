#!/usr/bin/env bash
# Clone reilabs/keccacheck at the pinned commit into ./scratch (gitignored) and
# apply keccacheck.patch. Cargo.toml's [patch] section points at this copy, so
# run this once before `cargo build`.
#
#   ./setup.sh                      # clone from GitHub
#   KECCACHECK_SRC=/path/to/clone ./setup.sh   # clone from a local mirror
set -euo pipefail
cd "$(dirname "$0")"

REV=ec20ea40fe6be6260e3cdbb96dc5f9cae6bdca00
SRC=${KECCACHECK_SRC:-https://github.com/reilabs/keccacheck}
DEST=scratch/keccacheck

if [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$REV" ] \
  && git -C "$DEST" apply --reverse --check ../../keccacheck.patch 2>/dev/null; then
  echo "keccacheck already at $REV with keccacheck.patch applied"
  exit 0
fi

rm -rf "$DEST"
mkdir -p scratch
git clone --quiet "$SRC" "$DEST"
git -C "$DEST" checkout --quiet --detach "$REV"
git -C "$DEST" apply ../../keccacheck.patch
echo "keccacheck at $REV, keccacheck.patch applied in $DEST"
