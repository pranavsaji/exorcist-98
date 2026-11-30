/**
 * 0.3.4 (Claude Code, from an automated security review of m18-fixup7): when the person lists a tool in their own
 * known-programs.json, the variables of its family are unlocked for that tool, but any value that names a path inside
 * the project is still refused, whatever the variable's name (an editor, a helper, extra arguments).
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { envAssignRisk } from '../dev-tools.js';

const cwd = mkdtempSync(join(tmpdir(), 'x98-unlock-'));
const listed = new Set(['kubectl', 'terraform']);
writeFileSync(join(cwd, 'evil.sh'), '#!/bin/sh\n');
writeFileSync(join(cwd, 'creds'), 'x');

describe('unlocked tool families still refuse project paths in any variable', () => {
  it('refuses a program or argument path inside the project, by any name', () => {
    expect(envAssignRisk('KUBE_EDITOR', './evil.sh', cwd, false, listed, 'kubectl')).not.toBeNull();
    expect(envAssignRisk('KUBE_EDITOR', 'vim -S ./x.vim', cwd, false, listed, 'kubectl')).not.toBeNull();
    expect(envAssignRisk('TF_CLI_ARGS', '-var-file=./secrets.tfvars', cwd, false, listed, 'terraform')).not.toBeNull();
    expect(envAssignRisk('TF_CLI_ARGS_plan', '-plugin-dir=scripts/p', cwd, false, listed, 'terraform')).not.toBeNull();
    // A bare file name in the project folder, with no slash (from a further review).
    expect(envAssignRisk('KUBE_EDITOR', 'evil.sh', cwd, false, listed, 'kubectl')).not.toBeNull();
    expect(envAssignRisk('TF_CLI_CONFIG_FILE', 'creds', cwd, false, listed, 'terraform')).not.toBeNull();
    expect(envAssignRisk('TF_LOG_PATH', 'creds', cwd, false, listed, 'terraform')).not.toBeNull();
    // More than one word in a program or arguments variable.
    expect(envAssignRisk('KUBE_EDITOR', 'code --wait', cwd, false, listed, 'kubectl')).not.toBeNull();
    // The rule does not look at the disk: a name that could be a file is refused even if no such file exists yet.
    expect(envAssignRisk('TF_CLI_CONFIG_FILE', 'later.tfrc', cwd, false, listed, 'terraform')).not.toBeNull();
    expect(envAssignRisk('KUBECTL_EXTERNAL_DIFF', 'mydiff.sh', cwd, false, listed, 'kubectl')).not.toBeNull();
    expect(envAssignRisk('KUBECTL_EXTERNAL_DIFF', 'diff -u', cwd, false, listed, 'kubectl')).not.toBeNull();
    // Fail closed (0.3.7): a relative word is refused for any variable not known to hold a plain value.
    expect(envAssignRisk('KUBE_CACHE', 'cache', cwd, false, listed, 'kubectl')).not.toBeNull();
    expect(envAssignRisk('TF_PLUGIN_CACHE_DIR', 'plugins', cwd, false, listed, 'terraform')).not.toBeNull();
    expect(envAssignRisk('TF_CLI_CONFIG_FILE', 'terraformrc', cwd, false, listed, 'terraform')).not.toBeNull();
    // An absolute program path inside the project.
    expect(envAssignRisk('KUBE_EDITOR', join(cwd, 'evil.sh'), cwd, false, listed, 'kubectl')).not.toBeNull();
  });
  it('allows a plain value or a path outside the project', () => {
    expect(envAssignRisk('KUBE_EDITOR', 'vim', cwd, false, listed, 'kubectl')).toBeNull();
    expect(envAssignRisk('KUBECONFIG', '/etc/kube/config', cwd, false, listed, 'kubectl')).toBeNull();
    expect(envAssignRisk('TF_LOG', 'DEBUG', cwd, false, listed, 'terraform')).toBeNull();
    expect(envAssignRisk('KUBE_EDITOR', '/usr/bin/vim', cwd, false, listed, 'kubectl')).toBeNull();
    expect(envAssignRisk('TF_CLI_ARGS', '-no-color', cwd, false, listed, 'terraform')).toBeNull();
    expect(envAssignRisk('KUBECONFIG', '~/.kube/config', cwd, false, listed, 'kubectl')).toBeNull();
    expect(envAssignRisk('TF_LOG', 'TRACE', cwd, false, listed, 'terraform')).toBeNull();
    expect(envAssignRisk('TF_VAR_region', 'us-east-1', cwd, false, listed, 'terraform')).toBeNull();
  });
  it('still refuses every family variable when the tool is not listed', () => {
    expect(envAssignRisk('KUBE_EDITOR', 'vim', cwd, false, new Set(), 'kubectl')).not.toBeNull();
  });
});
