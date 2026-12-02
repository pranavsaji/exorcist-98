#!/usr/bin/env bash
# One-time setup for new contributors. Safe to re-run.
set -euo pipefail

if ! command -v asdf >/dev/null; then
  echo "Install asdf first: https://asdf-vm.com/guide/getting-started.html" >&2
  exit 1
fi

while read -r plugin _; do
  asdf plugin add "$plugin" 2>/dev/null || true
done < .tool-versions
asdf install

npm ci
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
cp -n .env.example .env || true
echo "Done. Run 'just dev' to start."
