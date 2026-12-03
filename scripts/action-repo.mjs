// Write distribution/action-repo/action.yml from the root action.yml.
//   node scripts/action-repo.mjs
//
// The standalone action repository (a fallback for GitHub Marketplace, see
// distribution/SUBMIT.md) runs the same steps as the root action. The root
// action gets the published @exorcist-98/cli through npx at the version given
// in its "version" input (m24, QA-2); the standalone one installs it at one
// pinned version instead, checks its npm provenance (npm audit signatures) and
// has no "version" input. A test checks that the committed file is exactly what
// this script writes, so the two actions cannot drift apart.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const GET_STEP = /    # m24 \(QA-2\): the published, provenance-signed CLI[\s\S]*?echo "path=\$cli" >> "\$GITHUB_OUTPUT"\n/;
const VERSION_INPUT = /  version:\n    description: >-\n[\s\S]*?    default: "\d+\.\d+\.\d+"\n/;

/** The standalone action.yml for a given root action.yml and CLI version. */
export function standaloneAction(rootYml, version) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`not an exact version: ${version}`);
  if (!GET_STEP.test(rootYml)) throw new Error('action.yml: the "Get Exorcist 98" step was not found; update scripts/action-repo.mjs');
  if (!VERSION_INPUT.test(rootYml)) throw new Error('action.yml: the "version" input was not found; update scripts/action-repo.mjs');
  const install = [
    `    # The published CLI at one pinned version, checked against its npm provenance`,
    `    # (npm audit signatures). Nothing is built and no install scripts run.`,
    `    - name: Install Exorcist 98 (@exorcist-98/cli@${version})`,
    `      id: cli`,
    `      shell: bash`,
    `      run: |`,
    `        dir="$RUNNER_TEMP/exorcist-cli"`,
    `        mkdir -p "$dir" && cd "$dir"`,
    `        npm init -y >/dev/null`,
    `        npm install --no-fund --no-audit --ignore-scripts "@exorcist-98/cli@${version}"`,
    `        npm audit signatures`,
    `        echo "path=$dir/node_modules/@exorcist-98/cli/dist/index.mjs" >> "$GITHUB_OUTPUT"`,
    ``,
  ].join('\n');
  const header = `# Generated from action.yml in github.com/pranavsaji/exorcist-98 by scripts/action-repo.mjs. Do not edit here.\n`;
  return header + rootYml.replace(VERSION_INPUT, '').replace(GET_STEP, install);
}

export function currentStandaloneAction() {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const version = JSON.parse(readFileSync(`${root}packages/cli/package.json`, 'utf8')).version;
  return standaloneAction(readFileSync(`${root}action.yml`, 'utf8'), version);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  writeFileSync(fileURLToPath(new URL('../distribution/action-repo/action.yml', import.meta.url)), currentStandaloneAction());
}
