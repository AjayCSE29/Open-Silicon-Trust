#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the official Baochip bio-sim container image at the pinned revision.
# The simulator is not vendored; this script exports the exact commit from an
# official checkout into a temporary directory and builds it there.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PINNED="$(tr -d '[:space:]' < "$HERE/../bio-sim.revision")"
: "${BIO_SIM_SRC:?set BIO_SIM_SRC to a checkout of https://github.com/baochip/bio-sim.git}"

if ! git -C "$BIO_SIM_SRC" rev-parse --git-dir >/dev/null 2>&1; then
  echo "error: BIO_SIM_SRC is not a Git checkout: $BIO_SIM_SRC" >&2
  exit 2
fi

ACTUAL="$(git -C "$BIO_SIM_SRC" rev-parse HEAD)"
if [[ "$ACTUAL" != "$PINNED" ]]; then
  echo "error: bio-sim revision mismatch" >&2
  echo "  expected: $PINNED" >&2
  echo "  actual:   $ACTUAL" >&2
  echo "Check out the pinned revision in BIO_SIM_SRC before building." >&2
  exit 3
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
git -C "$BIO_SIM_SRC" archive "$PINNED" | tar -x -C "$TMP"

IMAGE="bio-sim:${PINNED:0:7}"
echo "Building $IMAGE from $BIO_SIM_SRC@$PINNED"
podman build \
  --label "org.opencontainers.image.revision=$PINNED" \
  -t "$IMAGE" \
  -f "$TMP/Dockerfile" \
  "$TMP"

echo
echo "Built image: $IMAGE"
echo "Run the demo with:"
echo "  BIO_SIM_IMAGE=$IMAGE python3 demo/run_demo.py"
