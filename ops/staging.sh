#!/usr/bin/env bash
# Bootstrap the private con-permesso staging runner.
# The operational script and its E2E checks live in the private repo.
set -euo pipefail

PRIVATE_REPO="${PRIVATE_REPO:-git@github.com:funkysys-org/con-permesso.git}"
PRIVATE_KEY="${PRIVATE_KEY:-$HOME/.ssh/con-permesso_staging}"
STAGING_ROOT="${STAGING_ROOT:-/opt/con-permesso-staging}"

if [[ ! -f "$PRIVATE_KEY" ]]; then
  echo "Missing private deploy key: $PRIVATE_KEY" >&2
  echo "Generate one and add its .pub to con-permesso -> Settings -> Deploy keys." >&2
  exit 2
fi
mkdir -p "$STAGING_ROOT"
export GIT_SSH_COMMAND="ssh -i $PRIVATE_KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
if [[ ! -d "$STAGING_ROOT/private/.git" ]]; then
  git clone -q "$PRIVATE_REPO" "$STAGING_ROOT/private"
else
  git -C "$STAGING_ROOT/private" pull -q --ff-only
fi
export STAGING_ROOT
export PRIVATE_SRC="$STAGING_ROOT/private"
exec bash "$PRIVATE_SRC/ops/staging.sh"