#!/usr/bin/env sh
# Enable the repository's git hooks (see .githooks/). Run once per clone;
# safe to re-run.
set -eu
cd "$(dirname "$0")/.."
git config core.hooksPath .githooks
chmod +x .githooks/pre-push
echo "installed: core.hooksPath=.githooks (pre-push lint guard)"
