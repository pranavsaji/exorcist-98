#!/usr/bin/env bash
set -euo pipefail
# Formats files touched in the working tree. Local only; no network.
git diff --name-only --diff-filter=ACM -- '*.ts' '*.tsx' | xargs -r npx --no-install prettier --write
