/**
 * pm-commands.ts (HK-2, HK-3, HK-4): what a package manager command runs.
 *
 * `pmActions` reads one `npm`, `pnpm`, `yarn`, `npx`, `bun`, `deno`, `corepack` or `make` command (as
 * found by shell-analyze.ts) and says which package scripts run (with their `pre` and `post` hooks and
 * every lifecycle hook the command triggers), which inner command it starts (`npx tsx x.ts`,
 * `pnpm exec`), which workspace packages it selects, and what it refuses to follow (a download).
 *
 * Flags come from each tool's real list. A flag that is in neither list is not guessed at: the command
 * is reported as `block`, because an unknown value-taking flag could hide the real subcommand.
 */
import { INSTALL_HOOKS } from './install-hooks.js';
import type { Exec, SWord } from './shell-analyze.js';

export type Select = { dir: string | null; workspaces: string[]; all: boolean; filters: string[] };
export type PmAction =
  | { kind: 'scripts'; names: string[]; select: Select; serverJs?: boolean }
  | { kind: 'inner'; words: SWord[]; select: Select; download: boolean }
  | { kind: 'inline'; text: string }
  | { kind: 'testrun'; runner: 'bun' | 'deno'; args: string[] }
  | { kind: 'deno-task'; name: string; dir: string | null }
  | { kind: 'make'; dir: string | null; file: string | null; targets: string[] }
  | { kind: 'block'; reason: string; fix: string };

const set = (s: string): ReadonlySet<string> => new Set(s.split(/\s+/).filter(Boolean));
type Spec = { value: ReadonlySet<string>; bool: ReadonlySet<string>; cluster: RegExp; prefixes?: readonly string[] };

const NPM: Spec = {
  value: set('--prefix --cache --script-shell --userconfig --globalconfig --registry --loglevel --workspace -w --otp --tag --access --scope --node-options --init-module --logs-dir --before --omit --include --depth --audit-level --lockfile-version --install-strategy --tmp --shell --editor --browser --maxsockets --fetch-retries --fetch-timeout --fetch-retry-mintimeout --fetch-retry-maxtimeout --proxy --https-proxy --noproxy --cafile --ca --cert --key --local-address --user-agent --message -m --search-limit --searchlimit --searchopts --searchexclude --save-prefix --package --call -c --foreground-scripts-x --git-tag-version-x --sign-git-tag-x --min-release-age --init-author-name --init-author-email --init-author-url --init-license --init-version --otp --workspaces-x --replace-registry-host --cache-max --cache-min --tag-version-prefix --unicode-x --prefer-dedupe-x --heading --umask --viewer --fund-x --format-package-lock-x --bin-links-x --engine-strict-x --diff --diff-name-only-x --diff-unified --diff-src-prefix --diff-dst-prefix --diff-text-x --diff-ignore-all-space-x --diff-no-prefix-x --diff-new-prefix --diff-old-prefix --expect-results-x --expect-result-count --pack-destination --sbom-format --sbom-type --allow-git --legacy-bundling-x'),
  bool: set('--silent -s --quiet -q --verbose -d -dd -ddd --global -g --save -S --save-dev -D --save-optional -O --save-exact -E --save-bundle -B --save-peer --no-save --force -f --yes -y --no --if-present --ignore-scripts --workspaces -ws --ws --include-workspace-root --iwr --production --prod --no-audit --audit --no-fund --fund --legacy-peer-deps --strict-peer-deps --no-optional --optional --offline --prefer-offline --prefer-online --dry-run --json --long -l --parseable -p --color --no-color --no-progress --progress --no-update-notifier --update-notifier --package-lock --no-package-lock --package-lock-only --unicode --no-unicode --versions -v --help -h -? --version --all -a --bin-links --no-bin-links --global-style --no-global-style --allow-same-version --git-tag-version --no-git-tag-version --sign-git-commit --sign-git-tag --foreground-scripts --engine-strict --prefer-dedupe --link --no-link --lockfile --no-lockfile --omit-lockfile-registry-resolved --save-peer --legacy-bundling --install-links --no-install-links --strict-ssl --no-strict-ssl --init-private --public --provenance --no-provenance --include-attestations --expect-results --dev --only --also --tag-x --registry-x --shrinkwrap --no-shrinkwrap -ws -iwr --browser-x --scripts-prepend-node-path --no-scripts-prepend-node-path --ignore-workspace-root-check --no-ignore-scripts --no-if-present --no-force --no-global --no-yes --noproxy-x -no'),
  cluster: /^-[sSDOEBgfyqdlavhpt?]+$/,
  prefixes: ['--no-', '--@', '//'],
};
const NPX: Spec = {
  value: set('-p --package -c --call --node-options --registry --cache --userconfig --loglevel --prefix --script-shell --shell --workspace -w --globalconfig --otp --before --omit --fetch-retries --fetch-timeout'),
  bool: set('-y --yes -n --no --no-install --ignore-existing -q --quiet --silent --verbose --offline --prefer-offline --prefer-online --json -v --version -h --help --legacy-peer-deps --force -f --ws --workspaces --include-workspace-root --no-audit --no-fund --audit --fund --color --no-color --ignore-scripts --foreground-scripts'),
  cluster: /^-[yqnvhf]+$/,
};
const PNPM: Spec = {
  value: set('--filter -F --filter-prod --dir -C --reporter --loglevel --registry --store-dir --test-pattern --changed-files-ignore-pattern --workspace-concurrency --use-node-version --virtual-store-dir --modules-dir --lockfile-dir --package-import-method --network-concurrency --child-concurrency --fetch-timeout --fetch-retries --hoist-pattern --public-hoist-pattern --node-linker --cache-dir --state-dir --global-dir --global-bin-dir --config --shell --tag --otp --access --publish-branch --depth --lockfile-directory --link-workspace-packages --sort-x --prefix --userconfig --fetch-retry-factor --fetch-retry-mintimeout --fetch-retry-maxtimeout --git-branch-lockfile-x --merge-git-branch-lockfiles-branch-pattern --npmPath --pack-destination --pack-gzip-level --resolution-mode --stream-x --supported-architectures-x'),
  bool: set('-r --recursive -s --silent --frozen-lockfile --no-frozen-lockfile --prefer-frozen-lockfile --fix-lockfile --prefer-offline --offline --ignore-scripts --ignore-workspace --ignore-workspace-root-check -W -w --workspace-root --production -P --prod --dev -D --optional -O --save-dev --save-exact -E --save-prod --save-optional --save-peer --global -g --if-present --parallel --sequential --stream --no-bail --bail --shamefully-hoist --strict-peer-dependencies --no-color --color --use-stderr --verify-store-integrity --resolution-only --lockfile-only --force -f --fail-if-no-match --no-sort --sort --reverse --long --json --parseable -v --version -h --help --report-summary --aggregate-output --no-optional --legacy-peer-deps-x --prefer-workspace-packages --link-workspace-packages-x --no-lockfile --ignore-pnpmfile --use-store-server --recursive-x --workspace --include-workspace-root --no-git-checks --git-checks --dry-run --cache-only --ignore-compatibility-db --loglevel-x --workspace-packages --no-link-workspace-packages --prefer-symlinked-executables --side-effects-cache --no-side-effects-cache --disable-pnpmfile --lockfile --no-lockfile-x -F-x'),
  cluster: /^-[rsWwPDOEgfvh]+$/,
  prefixes: ['--no-', '--config.'],
};
const YARN: Spec = {
  value: set('--cwd --registry --cache-folder --modules-folder --network-timeout --use-yarnrc --mutex --link-folder --global-folder --preferred-cache-folder --since -j --jobs --include --exclude --otp --tag --access --new-version --message --scripts-prepend-node-path --proxy --https-proxy --cafile --network-concurrency --filename --prefix --offline-mirror --offline-mirror-pruning --cache-folder-x --workspace-x --group --patch'),
  bool: set('--silent -s --verbose --json --offline --prefer-offline --frozen-lockfile --immutable --immutable-cache --check-cache --no-lockfile --pure-lockfile --ignore-scripts --ignore-engines --ignore-platform --ignore-optional --har --production --prod --force -f --flat --focus --link-duplicates --no-bin-links --no-progress --non-interactive --no-node-version-check --emoji --skip-integrity-check --update-checksums --mode -R --recursive -A --all -p --parallel -t --topological --topological-dev -v --version -h --help -i --interlaced --no-private -W --ignore-workspace-root-check --dev -D --peer -P --optional -O --exact -E --tilde -T --audit --no-default-rc --no-git-tag-version --no-commit-hooks --prefer-dev -x --verbose-x --no-emoji --no-color --color --strict-semver --no-bail'),
  cluster: /^-[sfpvhiRAtWDPOETx]+$/,
};
const BUN: Spec = {
  value: set('--cwd --filter -F --config -c --env-file --preload -r --port --backend --registry --cache-dir --cafile --tag --concurrent-scripts --elide-lines --workspaces-x --tsconfig-override --define -d-x --install --if-present-x --target --outdir --outfile --loader --public-path --root --sourcemap --format --minify-x --origin --hostname --inspect-port-x --title-x --user-agent-x --ca --conditions'),
  bool: set('--bun -b --silent --watch --hot --smol --no-install --frozen-lockfile --production -p --dev -d --optional --exact -E --global -g --force -f --dry-run --verbose --yarn -y --no-save --no-summary --no-cache --ignore-scripts --trust --if-present --parallel --sequential --no-clear-screen --version -v --help -h --inspect --no-verify --lockfile-only --omit --save --save-text-lockfile --no-progress --no-bail --bail --console-depth-x --prefer-offline --prefer-latest --linker-x --concurrent --rerun-each-x --only --todo --coverage --update-snapshots'),
  cluster: /^-[bpdEgfyvh]+$/,
};
const DENO: Spec = {
  value: set('--config -c --import-map --lock --cert --reload -r --location --seed --v8-flags --unstable-x --env-file --node-modules-dir --watch-x --filter --reporter --coverage --shuffle-x --ext --tunnel-x --log-level -L --quiet-x --check-x'),
  bool: set('-A --allow-all --no-prompt --no-check --quiet -q --cached-only --no-remote --no-lock --no-config --no-npm --watch --check --version -V -h --help --unstable --unstable-kv --unstable-ffi --unstable-worker-options --prompt --inspect --trace-ops --fail-fast --no-run --doc --allow-none --parallel --clean --hmr --lock-write --frozen --node-modules-dir-x --no-code-cache --sloppy-imports'),
  cluster: /^-[AqVh]+$/,
  prefixes: ['--allow-', '--deny-', '--unstable-', '--inspect', '--watch', '--env', '--check', '--node-modules-dir', '--coverage', '--lock', '--cert', '--v8-flags', '--import-map', '--config', '--location'],
};
const MAKE: Spec = {
  value: set('-C --directory -f --file --makefile -j --jobs -I --include-dir -o --old-file -W --what-if -l --load-average -O --output-sync'),
  bool: set('-n --just-print --dry-run -s --silent --quiet -k --keep-going -B --always-make -e --environment-overrides -i --ignore-errors -w --print-directory --no-print-directory -r --no-builtin-rules -R --no-builtin-variables -p --print-data-base -q --question -t --touch -d --debug -v --version -h --help -S --no-keep-going'),
  cluster: /^-[nskBeiwrRpqtdvS]+$/,
  prefixes: ['-j', '--jobs', '--debug', '--output-sync'],
};

type Scan = { ok: true; flags: Array<[string, string | true]>; pos: SWord[]; rest: SWord[] } | { ok: false; reason: string };
/** Read flags and positionals with a tool's flag list. With `stop`, `rest` starts at the first positional and flags after it are not read. */
function scan(args: readonly SWord[], sp: Spec, name: string, stop: boolean): Scan {
  const flags: Array<[string, string | true]> = [];
  const pos: SWord[] = [];
  for (let i = 0; i < args.length; i++) {
    const w = args[i] as SWord;
    const t = w.text;
    if (t === '--') { pos.push(...args.slice(i + 1)); return { ok: true, flags, pos, rest: args.slice(i + 1) }; }
    const isFlag = t.startsWith('-') && t !== '-' && !(w.dynamic && t === '');
    if (!isFlag) {
      pos.push(w);
      if (stop) return { ok: true, flags, pos, rest: args.slice(i) };
      continue;
    }
    if (w.dynamic) return { ok: false, reason: `a ${name} option is built at run time` };
    const eq = t.startsWith('--') ? t.indexOf('=') : -1;
    const flag = eq > 0 ? t.slice(0, eq) : t;
    if (sp.value.has(flag)) {
      if (eq > 0) flags.push([flag, t.slice(eq + 1)]);
      else {
        const v = args[i + 1];
        if (v === undefined) return { ok: false, reason: `${name} option ${flag} has no value` };
        if (v.dynamic) flags.push([flag, '']);
        else flags.push([flag, v.text]);
        i++;
      }
      continue;
    }
    if (sp.bool.has(flag)) { flags.push([flag, eq > 0 ? t.slice(eq + 1) : true]); continue; }
    if (sp.prefixes?.some((p) => flag.startsWith(p)) === true) { flags.push([flag, eq > 0 ? t.slice(eq + 1) : true]); continue; }
    if (sp.cluster.test(t)) { flags.push([t, true]); continue; }
    const short = /^-([A-Za-z])(.+)$/.exec(t);
    if (short && sp.value.has(`-${short[1]}`)) { flags.push([`-${short[1]}`, short[2] ?? '']); continue; }
    if (/^-\d+$/.test(t)) continue;
    return { ok: false, reason: `${name} was given an option the guard does not know (${t.slice(0, 40)})` };
  }
  return { ok: true, flags, pos, rest: [] };
}
const flagValues = (flags: ReadonlyArray<[string, string | true]>, ...names: string[]): string[] => flags.filter(([n]) => names.includes(n)).map(([, v]) => (v === true ? '' : v));
const hasFlag = (flags: ReadonlyArray<[string, string | true]>, ...names: string[]): boolean => flags.some(([n, v]) => names.includes(n) && v !== 'false');

const block = (reason: string, fix = 'run the script file directly, or ask the user to run this command themselves'): PmAction => ({ kind: 'block', reason, fix });
const withHooks = (n: string): string[] => [`pre${n}`, n, `post${n}`];
const INSTALL_SET: string[] = [...INSTALL_HOOKS];
const TEST_SET = withHooks('test');

const NPM_INSTALL = set('install i in ins inst insta instal isnt isnta isntal isntall add ci clean-install ic install-clean isntall-clean rebuild rb link ln update up upgrade udpate dedupe ddp find-dupes fdupes prune');
const NPM_INSTALL_TEST = set('install-test it install-ci-test cit');
const NPM_RUN = set('run run-script rum urn');
const NPM_NOSCRIPT = set('ls list ll la outdated audit view info show v search s find se config c get set cache prefix root bin pkg whoami login adduser logout ping help help-search doctor diff org access owner author team token star stars unstar fund hook profile sbom query set-script shrinkwrap completion dist-tag deprecate unpublish docs home repo bugs issues edit explore-x exit-x init-x nodejs-x team');
const NPM_PACK = ['prepack', 'prepare', 'postpack', 'prepublish'];

function selectOf(flags: ReadonlyArray<[string, string | true]>, dirNames: string[], wsNames: string[], allNames: string[], filterNames: string[]): Select {
  const dir = flagValues(flags, ...dirNames).filter((v) => v !== '').pop() ?? null;
  return {
    dir,
    workspaces: flagValues(flags, ...wsNames).filter((v) => v !== ''),
    all: hasFlag(flags, ...allNames),
    filters: flagValues(flags, ...filterNames).filter((v) => v !== ''),
  };
}

function npxLike(args: readonly SWord[], select: Select, sp: Spec, download: boolean): PmAction[] {
  const r = scan(args, sp, 'npx', true);
  if (!r.ok) return [block(r.reason)];
  const call = flagValues(r.flags, '-c', '--call').pop();
  if (call !== undefined && call !== '') return [{ kind: 'inline', text: call }, ...(r.rest.length > 0 ? [{ kind: 'inner', words: r.rest, select, download } as PmAction] : [])];
  if (r.rest.length === 0) return [];
  const packages = flagValues(r.flags, '-p', '--package');
  const noInstall = hasFlag(r.flags, '--no-install', '--no');
  return [{ kind: 'inner', words: r.rest, select, download: download && (packages.length > 0 || !noInstall) }];
}

function npmActions(e: Exec, scripts: ReadonlySet<string>): PmAction[] {
  const r = scan(e.args, NPM, 'npm', false);
  if (!r.ok) return [block(r.reason)];
  const sub = r.pos[0];
  if (sub === undefined) return [];
  if (sub.dynamic) return [block('the npm subcommand is built at run time', 'write the subcommand out')];
  const name = sub.text.toLowerCase();
  const select = selectOf(r.flags, ['--prefix'], ['--workspace', '-w'], ['--workspaces', '-ws', '--ws', '--include-workspace-root', '--iwr'], []);
  const ignore = hasFlag(r.flags, '--ignore-scripts');
  const arg = r.pos[1];
  if (arg?.dynamic === true && (NPM_RUN.has(name))) return [block('the script name is built at run time', 'write the script name out')];
  if (NPM_RUN.has(name)) return arg === undefined ? [] : [{ kind: 'scripts', names: ignore ? [arg.text] : withHooks(arg.text), select }];
  if (['test', 't', 'tst'].includes(name)) return [{ kind: 'scripts', names: ignore ? ['test'] : TEST_SET, select }];
  if (['start', 'stop', 'restart'].includes(name)) {
    const names = name === 'restart' ? [...withHooks('restart'), ...withHooks('stop'), ...withHooks('start')] : withHooks(name);
    return [{ kind: 'scripts', names: ignore ? [name] : names, select, ...(name === 'start' && !scripts.has('start') ? { serverJs: true } : {}) }];
  }
  if (NPM_INSTALL.has(name) || NPM_INSTALL_TEST.has(name)) {
    if (ignore) return [];
    return [{ kind: 'scripts', names: NPM_INSTALL_TEST.has(name) ? [...INSTALL_SET, ...TEST_SET] : INSTALL_SET, select }];
  }
  if (name === 'audit') return r.pos[1]?.text === 'fix' && !ignore ? [{ kind: 'scripts', names: INSTALL_SET, select }] : [];
  if (['uninstall', 'un', 'unlink', 'remove', 'rm', 'r'].includes(name)) return ignore ? [] : [{ kind: 'scripts', names: [...withHooks('uninstall'), ...INSTALL_SET], select }];
  if (name === 'pack') return [{ kind: 'scripts', names: ignore ? [] : NPM_PACK, select }];
  if (name === 'publish' || name === 'pub') return [{ kind: 'scripts', names: ignore ? [] : [...NPM_PACK, 'prepublishOnly', 'publish', 'postpublish'], select }];
  if (name === 'version') return [{ kind: 'scripts', names: ignore ? [] : withHooks('version'), select }];
  if (name === 'exec' || name === 'x') {
    const i = e.args.findIndex((w) => w.text === sub.text);
    return npxLike(e.args.slice(i + 1), select, NPX, true);
  }
  if (name === 'explore') {
    const dd = e.args.findIndex((w) => w.text === '--');
    return dd >= 0 && dd + 1 < e.args.length ? [{ kind: 'inner', words: e.args.slice(dd + 1), select, download: false }] : [];
  }
  if (name === 'init' || name === 'create' || name === 'innit') return r.pos[1] !== undefined ? [block('npm init with an initializer downloads a package and runs it', 'install the package first and run its file directly')] : [];
  if (NPM_NOSCRIPT.has(name)) return [];
  return [block(`npm "${name.slice(0, 30)}" is not a command the guard knows`, 'ask the user to run this command themselves')];
}

const PNPM_INSTALL = set('install i add update up upgrade rebuild rb link ln dedupe fetch prune import unlink uninstall remove rm un approve-builds deploy patch patch-commit patch-remove');
const PNPM_NOSCRIPT = set('store list ls ll la outdated why audit licenses config c get set root bin setup env doctor init self-update cache server help test-x ping whoami login logout view info show');
function pnpmActions(e: Exec, scripts: ReadonlySet<string>): PmAction[] {
  const r = scan(e.args, PNPM, 'pnpm', true);
  if (!r.ok) return [block(r.reason)];
  const sub = r.rest[0];
  const select = selectOf(r.flags, ['--dir', '-C'], [], ['-r', '--recursive', '--workspace-root-x'], ['--filter', '-F', '--filter-prod']);
  const ignore = hasFlag(r.flags, '--ignore-scripts');
  if (sub === undefined) return [];
  if (sub.dynamic) return [block('the pnpm subcommand is built at run time', 'write the subcommand out')];
  const name = sub.text;
  const afterSub = r.rest.slice(1);
  // flags may also follow the subcommand (`pnpm run build --filter x`)
  const tail = scan(afterSub, PNPM, 'pnpm', false);
  if (!tail.ok && name !== 'exec' && name !== 'dlx') return [block(tail.reason)];
  const tailFlags = tail.ok ? tail.flags : [];
  const select2 = selectOf([...r.flags, ...tailFlags], ['--dir', '-C'], [], ['-r', '--recursive'], ['--filter', '-F', '--filter-prod']);
  void select;
  const names = (n: string): string[] => (ignore ? [n] : withHooks(n));
  if (name === 'run' || name === 'run-script') { const n = tail.ok ? tail.pos[0] : undefined; return n === undefined ? [] : n.dynamic ? [block('the script name is built at run time', 'write it out')] : [{ kind: 'scripts', names: names(n.text), select: select2 }]; }
  if (name === 'test' || name === 't') return [{ kind: 'scripts', names: names('test'), select: select2 }];
  if (name === 'start' || name === 'stop' || name === 'restart') return [{ kind: 'scripts', names: names(name), select: select2 }];
  if (name === 'exec') return npxLike(afterSub, select2, PNPM, false);
  if (name === 'dlx' || name === 'create') return [block(`pnpm ${name} downloads a package and runs it`, 'install the package first and run its file directly')];
  if (PNPM_INSTALL.has(name)) return ignore ? [] : [{ kind: 'scripts', names: INSTALL_SET, select: select2 }];
  if (name === 'publish' || name === 'pack') return [{ kind: 'scripts', names: ignore ? [] : [...NPM_PACK, 'prepublishOnly', ...(name === 'publish' ? ['publish', 'postpublish'] : [])], select: select2 }];
  if (name === 'version') return [{ kind: 'scripts', names: ignore ? [] : withHooks('version'), select: select2 }];
  if (PNPM_NOSCRIPT.has(name)) return [];
  if (scripts.has(name) || select2.all || select2.filters.length > 0) return [{ kind: 'scripts', names: names(name), select: select2 }];
  // `pnpm <bin>` runs a bin the same way `pnpm exec` does
  return [{ kind: 'inner', words: r.rest, select: select2, download: false }, { kind: 'scripts', names: names(name), select: select2 }];
}

const YARN_INSTALL = set('install add upgrade up upgrade-interactive remove link unlink import rebuild dedupe patch set unplug');
const YARN_NOSCRIPT = set('info list ls why outdated audit licenses config cache check clean autoclean generate-lock-entry global-x help init login logout owner tag team whoami versions bin dir exec-x plugin constraints npm-x workspaces-x node-x');
function yarnActions(e: Exec, scripts: ReadonlySet<string>): PmAction[] {
  const r = scan(e.args, YARN, 'yarn', true);
  if (!r.ok) return [block(r.reason)];
  const select: Select = selectOf(r.flags, ['--cwd'], [], [], []);
  const ignore = hasFlag(r.flags, '--ignore-scripts');
  const sub = r.rest[0];
  if (sub === undefined) return ignore ? [] : [{ kind: 'scripts', names: INSTALL_SET, select }];
  if (sub.dynamic) return [block('the yarn subcommand is built at run time', 'write the subcommand out')];
  return yarnSub(r.rest, select, scripts, ignore);
}
function yarnSub(rest: readonly SWord[], select: Select, scripts: ReadonlySet<string>, ignore: boolean): PmAction[] {
  const sub = rest[0] as SWord;
  const name = sub.text;
  const after = rest.slice(1);
  const names = (n: string): string[] => (ignore ? [n] : withHooks(n));
  const tail = scan(after, YARN, 'yarn', false);
  if (!tail.ok && name !== 'exec' && name !== 'node') return [block(tail.reason)];
  const tailFlags = tail.ok ? tail.flags : [];
  const sel: Select = { ...select, ...selectOf(tailFlags, ['--cwd'], [], ['-R', '--recursive', '-A', '--all'], []) };
  if (sel.dir === null) sel.dir = select.dir;
  if (name === 'run') { const n = tail.ok ? tail.pos[0] : undefined; return n === undefined ? [] : n.dynamic ? [block('the script name is built at run time', 'write it out')] : [{ kind: 'scripts', names: names(n.text), select: sel }, ...(scripts.has(n.text) ? [] : [{ kind: 'inner', words: after.filter((w) => w.text !== '--'), select: sel, download: false } as PmAction])]; }
  if (name === 'workspace') {
    const target = after[0];
    if (target === undefined || target.dynamic) return [block('the yarn workspace is built at run time', 'write it out')];
    const inner = after.slice(1);
    if (inner.length === 0) return [];
    const s2: Select = { ...sel, workspaces: [target.text] };
    return yarnSub(inner, s2, scripts, ignore).map((a) => (a.kind === 'scripts' ? { ...a, select: { ...a.select, workspaces: [target.text] } } : a));
  }
  if (name === 'workspaces') {
    const sub2 = after[0]?.text;
    let inner = after.slice(1);
    if (sub2 === 'foreach') {
      let i = 0;
      while (i < inner.length && (inner[i] as SWord).text.startsWith('-')) { const f = (inner[i] as SWord).text; i += /^(-j|--jobs|--include|--exclude|--since)$/.test(f) ? 2 : 1; }
      inner = inner.slice(i);
    } else if (sub2 !== 'run' && sub2 !== 'info') return [];
    if (sub2 === 'run') inner = [{ text: 'run', dynamic: false, glob: false, tilde: false }, ...inner];
    if (inner.length === 0) return [];
    return yarnSub(inner, { ...sel, all: true }, scripts, ignore).map((a) => (a.kind === 'scripts' ? { ...a, select: { ...a.select, all: true } } : a));
  }
  if (name === 'exec') return npxLike(after, sel, YARN, false);
  if (name === 'node') return [{ kind: 'inner', words: [{ text: 'node', dynamic: false, glob: false, tilde: false }, ...after], select: sel, download: false }];
  if (name === 'dlx' || name === 'create') return [block(`yarn ${name} downloads a package and runs it`, 'install the package first and run its file directly')];
  if (name === 'global') return ignore ? [] : [{ kind: 'scripts', names: INSTALL_SET, select: sel }];
  if (name === 'test' || name === 'start' || name === 'stop' || name === 'restart') return [{ kind: 'scripts', names: names(name), select: sel }];
  if (YARN_INSTALL.has(name)) return ignore ? [] : [{ kind: 'scripts', names: INSTALL_SET, select: sel }];
  if (name === 'publish' || name === 'pack' || name === 'version') return [{ kind: 'scripts', names: ignore ? [] : [...NPM_PACK, ...(name === 'publish' ? ['prepublishOnly', 'publish', 'postpublish'] : []), ...(name === 'version' ? withHooks('version') : [])], select: sel }];
  if (name === 'npm') return [];
  if (YARN_NOSCRIPT.has(name)) return [];
  return [{ kind: 'scripts', names: names(name), select: sel }, ...(scripts.has(name) ? [] : [{ kind: 'inner', words: rest.filter((w) => w.text !== '--'), select: sel, download: false } as PmAction])];
}

const BUN_INSTALL = set('install i add a update upgrade-x remove rm link unlink pm-x');
function bunActions(e: Exec, scripts: ReadonlySet<string>): PmAction[] {
  const r = scan(e.args, BUN, 'bun', true);
  if (!r.ok) return [block(r.reason)];
  const select = selectOf(r.flags, ['--cwd'], [], [], ['--filter', '-F']);
  const sub = r.rest[0];
  if (sub === undefined) return [];
  if (sub.dynamic) return [block('the bun subcommand is built at run time', 'write it out')];
  const ignore = hasFlag(r.flags, '--ignore-scripts');
  const name = sub.text;
  const after = r.rest.slice(1);
  if (name === 'run') {
    const t = scan(after, BUN, 'bun', true);
    if (!t.ok) return [block(t.reason)];
    const target = t.rest[0];
    if (target === undefined) return [];
    if (target.dynamic) return [block('the script name is built at run time', 'write it out')];
    const out: PmAction[] = [{ kind: 'scripts', names: ignore ? [target.text] : withHooks(target.text), select }];
    if (!scripts.has(target.text)) out.push({ kind: 'inner', words: [{ text: 'bun', dynamic: false, glob: false, tilde: false }, ...t.rest], select, download: false });
    return out;
  }
  if (name === 'test') return [{ kind: 'testrun', runner: 'bun', args: after.map((w) => w.text) }];
  if (name === 'x') return npxLike(after, select, BUN, true);
  if (name === 'create' || name === 'c') return [block('bun create downloads a template and runs it', 'ask the user to run this command themselves')];
  if (BUN_INSTALL.has(name)) return ignore ? [] : [{ kind: 'scripts', names: INSTALL_SET, select }];
  if (['pm', 'init', 'upgrade', 'build', 'repl', 'help', 'completions', 'outdated', 'audit', 'why', 'info', 'publish-x'].includes(name)) return [];
  // `bun file.ts`: a file; `bun <script>`: a script
  return [{ kind: 'inner', words: [{ text: 'bun', dynamic: false, glob: false, tilde: false }, ...r.rest], select, download: false }, ...(scripts.has(name) ? [{ kind: 'scripts', names: withHooks(name), select } as PmAction] : [])];
}

function denoActions(e: Exec): PmAction[] {
  const sub = e.args.find((w) => !w.text.startsWith('-'));
  if (sub === undefined) return [];
  const i = e.args.indexOf(sub);
  const flags = e.args.slice(0, i);
  const dir = (() => { const k = flags.findIndex((w) => w.text === '--config' || w.text === '-c'); return k >= 0 ? flags[k + 1]?.text ?? null : null; })();
  void dir;
  const rest = e.args.slice(i + 1);
  if (sub.text === 'task') { const n = rest.find((w) => !w.text.startsWith('-')); return n === undefined ? [] : [{ kind: 'deno-task', name: n.text, dir: null }]; }
  if (sub.text === 'test') return [{ kind: 'testrun', runner: 'deno', args: rest.map((w) => w.text) }];
  if (sub.text === 'run') {
    const file = rest.find((w) => !w.text.startsWith('-'));
    if (file === undefined) return [];
    if (/^[a-z][a-z0-9+.-]*:/i.test(file.text)) return [block('deno run was given a remote or special address', 'download the file and run it directly')];
    return [];
  }
  if (sub.text === 'eval' || sub.text === 'repl') return [block('deno runs inline code', 'run a file directly')];
  if (sub.text === 'install' || sub.text === 'cache' || sub.text === 'add') return [];
  return [];
}

function makeActions(e: Exec): PmAction[] {
  const r = scan(e.args, MAKE, 'make', false);
  if (!r.ok) return [block(r.reason)];
  return [{ kind: 'make', dir: flagValues(r.flags, '-C', '--directory').pop() ?? null, file: flagValues(r.flags, '-f', '--file', '--makefile').pop() ?? null, targets: r.pos.filter((w) => !w.text.includes('=')).map((w) => w.text) }];
}

/** What one package-manager command does. Empty for any other program. */
export function pmActions(e: Exec, scripts: ReadonlySet<string> = new Set()): PmAction[] {
  switch (e.prog) {
    case 'npm': return npmActions(e, scripts);
    case 'npx': return npxLike(e.args, { dir: null, workspaces: [], all: false, filters: [] }, NPX, true);
    case 'pnpx': case 'bunx': return npxLike(e.args, { dir: null, workspaces: [], all: false, filters: [] }, NPX, true);
    case 'pnpm': return pnpmActions(e, scripts);
    case 'yarn': case 'yarnpkg': return yarnActions(e, scripts);
    case 'bun': return bunActions(e, scripts);
    case 'deno': return denoActions(e);
    case 'make': case 'gmake': return makeActions(e);
    case 'corepack': {
      const i = e.args.findIndex((w) => !w.text.startsWith('-'));
      const w = e.args[i];
      if (w === undefined || !/^(npm|npx|pnpm|pnpx|yarn|yarnpkg|node)$/.test(w.text)) return [];
      return [{ kind: 'inner', words: e.args.slice(i), select: { dir: null, workspaces: [], all: false, filters: [] }, download: false }];
    }
    default: return [];
  }
}
