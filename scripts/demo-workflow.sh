#!/usr/bin/env bash
# Records the exorcise workflow cleaning fixtures/workflow-demo, for the demo video.
# Usage: scripts/demo-workflow.sh [--dry-run] [--keep]
#   --dry-run  print every command, run none
#   --keep     accepted for clarity: the temp folder is always left in place
# The temp folder is created with mktemp -d and never deleted by this script.
# It never pushes, publishes or logs in, and reads no credential file.
set -u

DRY=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    --keep) ;;
    *) echo "Unknown option: $arg. Usage: demo-workflow.sh [--dry-run] [--keep]" >&2; exit 2 ;;
  esac
done

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="$REPO/packages/cli/dist/index.mjs"
FILTER="$REPO/scripts/demo-workflow-filter.mjs"
TRUST='run_workflow,inspect_workflow,read_file,list_directory,fs_write,str_replace,@exorcist'

if [ "$DRY" = 1 ]; then
  TMP="<tmp>"
else
  TMP="$(mktemp -d)" || { echo "mktemp failed" >&2; exit 1; }
fi

WF_ON=0
cleanup() {
  if [ "$WF_ON" = 1 ]; then
    echo "+ kiro-cli settings -d chat.enableWorkflows"
    kiro-cli settings -d chat.enableWorkflows
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# step <command...>: print it, and run it unless --dry-run.
step() {
  echo "+ $*"
  if [ "$DRY" = 0 ]; then "$@"; fi
}
header() { echo; echo "=== $* ==="; }

header "Set up a git copy of fixtures/workflow-demo in $TMP"
echo "+ mkdir $TMP/demo"
echo "+ copy $REPO/fixtures/workflow-demo/ to $TMP/demo/"
echo "+ git -C $TMP init, add demo, commit (one commit)"
if [ "$DRY" = 0 ]; then
  mkdir -p "$TMP/demo" && cp -R "$REPO/fixtures/workflow-demo/." "$TMP/demo/" || exit 1
  git -C "$TMP" init -q || exit 1
  git -C "$TMP" add demo || exit 1
  git -C "$TMP" -c user.name=demo -c user.email=demo@example.invalid commit -q -m "demo: infected project" || exit 1
fi

header "Install Exorcist 98 for Kiro (init --kiro)"
echo "+ cd $TMP"
if [ "$DRY" = 1 ]; then
  echo "+ node $CLI init --kiro"
else
  (cd "$TMP" && echo "+ node $CLI init --kiro" && node "$CLI" init --kiro) || exit 1
fi

header "Cache the MCP server (avoids cold-start failure on first workflow run)"
MCP_VERSION="$(node -p "require('$REPO/packages/mcp-server/package.json').version")"
step npx -y "@exorcist-98/mcp-server@$MCP_VERSION" --version

header "BEFORE: scan of the demo folder"
if [ "$DRY" = 1 ]; then
  echo "+ node $CLI scan demo --fail-on none   (run in $TMP)"
else
  (cd "$TMP" && echo "+ node $CLI scan demo --fail-on none" && node "$CLI" scan demo --fail-on none)
fi

header "Run the exorcise workflow"
echo "+ kiro-cli settings chat.enableWorkflows true"
if [ "$DRY" = 1 ]; then
  echo "+ kiro-cli chat --agent-engine v3 --no-interactive --trust-workspace --trust-tools=$TRUST --output-format stream-json \"/workflow run exorcise --path demo\"   (run in $TMP, output saved to $TMP/run.jsonl)"
  echo "+ kiro-cli settings -d chat.enableWorkflows   (also on exit, in a trap, even on failure or Ctrl-C)"
else
  WF_ON=1
  kiro-cli settings chat.enableWorkflows true || exit 1
  (cd "$TMP" && kiro-cli chat --agent-engine v3 --no-interactive --trust-workspace \
    --trust-tools="$TRUST" --output-format stream-json "/workflow run exorcise --path demo" \
    | tee "$TMP/run.jsonl" | node "$FILTER")
  echo "+ kiro-cli settings -d chat.enableWorkflows"
  kiro-cli settings -d chat.enableWorkflows && WF_ON=0
fi

header "Verdict written by the scan tool"
echo "+ $TMP/.exorcist/verdict/demo/verdict.json"
if [ "$DRY" = 0 ] && [ -f "$TMP/.exorcist/verdict/demo/verdict.json" ]; then
  cat "$TMP/.exorcist/verdict/demo/verdict.json"; echo
fi

header "What changed"
step git -C "$TMP" diff --stat
step git -C "$TMP" diff

header "AFTER: scan of the demo folder"
if [ "$DRY" = 1 ]; then
  echo "+ node $CLI scan demo --fail-on none   (run in $TMP)"
else
  (cd "$TMP" && echo "+ node $CLI scan demo --fail-on none" && node "$CLI" scan demo --fail-on none)
fi

echo
echo "Temp folder kept for inspection: $TMP"
