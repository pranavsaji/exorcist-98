import { decideCommitGuard } from '@exorcist-98/core';
import { approveCommand, alertsCommand } from './commands/approve.js';
import { baselineCommand } from './commands/baseline.js';
import { canaryCommand } from './commands/canary.js';
import { wrapCommand } from './commands/config.js';
import { checkStagedCommand } from './commands/check-staged.js';
import { consoleCommand } from './commands/console.js';
import { exorciseCommand } from './commands/exorcise.js';
import { detonateCommand } from './commands/detonate.js';
import { gateCommand } from './commands/gate.js';
import { GUARD_MCP_WRITE_HELP, guardMcpWriteCommand } from './commands/guard-mcp-write.js';
import { GUARD_ENV_WRITE_HELP, guardEnvWriteCommand } from './commands/guard-env-write.js';
import { GUARD_WEB_FETCH_HELP, guardWebFetchCommand } from './commands/guard-web-fetch.js';
import { GUARD_RUN_SCRIPTS_HELP, guardRunScriptsCommand } from './commands/guard-run-scripts.js';
import { GUARD_SHELL_READ_HELP, guardShellReadCommand } from './commands/guard-shell-read.js';
import { hookScanCommand } from './commands/hook-scan.js';
import { initCommand } from './commands/init.js';
import { lockCommand } from './commands/lock.js';
import { mapCommand } from './commands/map.js';
import { onAccessCommand, allowReadCommand } from './commands/on-access.js';
import { originCommand } from './commands/origin.js';
import { scanCommand } from './commands/scan.js';
import { shieldCommand } from './commands/shield.js';
import { updateCommand } from './commands/update.js';
import { vaultCommand } from './commands/vault.js';
import { verifyLogCommand } from './commands/verify-log.js';
import { stdio } from './util.js';

const VERSION = '0.3.10';

const HELP = `Exorcist 98 ${VERSION}: antivirus for AI coding agents

Usage: exorcist <command> [options]

Commands:
  scan <path>        Scan a folder or file for attacks on AI agents
  baseline [folder]  Write .exorcist-baseline.json: the findings you accept for now,
                     so "scan --baseline" fails on new ones only
  detonate <file>    Detonation Chamber: show what the text makes a sandboxed AI
                     with fake tools try to do (EX-024; needs AWS credentials)
  map [dir]          Draw the Haunted House Map: which MCP servers read secrets,
                     take in untrusted text, or can send data out (EX-023)
  update             LiveUpdate: verify and install signed definitions
                     (exorcist update --from <https-url-or-file>, or --status)
  exorcise [path]    Disinfect: fix what has one safe fix (dry run; --write applies)
  shield             Run an MCP server behind the Real-Time Shield
  wrap <mcp.json>    Run every local MCP server in a config through the shield
  unwrap <mcp.json>  Undo wrap
  lock               Write exorcist.lock, the team's record of its MCP tools; with
                     --check, exit 1 if a tool changed (see: exorcist lock --help)
  vault <command>    Quarantine and restore MCP servers, hooks and steering files
  approve <kind>     Approve a changed tool, a host, a server or a held session
                     (see: exorcist approve --help)
  alerts             Show recent shield alerts
  verify-log         Check that the Shield's event log was not changed, cut or reordered
                     (exit 0 intact, 1 broken; --json, --expect <hash>)
  console            Open the live, read-only Shield console in your browser
  init [folder]      Add hooks and steering to a Kiro project (--kiro: also the
                     reviewer agent and a summary; --shield: wrap .kiro/settings/mcp.json)
  canary <command>   Plant, list (--list) or remove (--remove) canary traps (EX-022)
  on-access          Hook helper: block a read of a file that hides instructions for the AI
  allow-read <file>  Let one file be read once (by its content hash)
  origin [dir]       Scan, then trace each threat to the commit that added it
  gate [dir]         Fail if this session's changes to agent files add a high or critical
                     finding (read-only; run by the Kiro Stop hook)
  guard-mcp-write    Hook helper: a person must confirm any agent write to an MCP config
  guard-web-fetch    Hook helper: block a web fetch whose address holds a secret, canary or .env value
  guard-run-scripts  Hook helper: block a package script (npm test, install ...) that reads secrets and sends them out
  guard-shell-read   Hook helper: scan a file before a shell command (cat, head, grep ...) reads it
  guard-env-write    Hook helper: block writing a .env value into any other file
  guard-commit       Hook helper: block git commit while secrets are staged
  hook-scan          Hook helper: scan the file named in a Kiro "file saved" event
  check-staged       Git pre-commit helper: exit 1 if staged files contain secrets or canary tokens

Run "exorcist <command> --help" for details.
`;

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

export async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  switch (cmd) {
    case undefined:
    case '--help':
    case '-h':
    case 'help':
      stdio.out(HELP);
      return cmd === undefined ? 2 : 0;
    case '--version':
    case '-v':
      stdio.out(VERSION);
      return 0;
    case 'scan':   return await scanCommand(rest, stdio);
    case 'baseline': return await baselineCommand(rest, stdio);
    case 'map':    return await mapCommand(rest, stdio);
    case 'update': return await updateCommand(rest, stdio);
    case 'exorcise': return await exorciseCommand(rest, stdio);
    case 'detonate': return await detonateCommand(rest, stdio);
    case 'shield': return await shieldCommand(rest, stdio);
    case 'canary': return await canaryCommand(rest, stdio);
    case 'wrap':   return await wrapCommand(rest, stdio, 'wrap');
    case 'unwrap': return await wrapCommand(rest, stdio, 'unwrap');
    case 'lock':   return await lockCommand(rest, stdio);
    case 'vault':  return await vaultCommand(rest, stdio);
    case 'approve': return await approveCommand(rest, stdio);
    case 'alerts': return await alertsCommand(rest, stdio);
    case 'verify-log': return await verifyLogCommand(rest, stdio);
    case 'console': return await consoleCommand(rest, stdio);
    case 'init':   return await initCommand(rest, stdio);
    case 'origin': return await originCommand(rest, stdio);
    case 'hook-scan': return await hookScanCommand(await readStdin(), stdio);
    case 'on-access': return await onAccessCommand(await readStdin(), stdio);
    case 'allow-read': return await allowReadCommand(rest, stdio);
    case 'gate':   return await gateCommand(rest, stdio);
    case 'guard-mcp-write':
      if (rest.includes('--help') || rest.includes('-h')) { stdio.out(GUARD_MCP_WRITE_HELP); return 0; }
      return await guardMcpWriteCommand(await readStdin(), stdio);
    case 'guard-web-fetch':
      if (rest.includes('--help') || rest.includes('-h')) { stdio.out(GUARD_WEB_FETCH_HELP); return 0; }
      return guardWebFetchCommand(await readStdin(), stdio);
    case 'guard-run-scripts':
      if (rest.includes('--help') || rest.includes('-h')) { stdio.out(GUARD_RUN_SCRIPTS_HELP); return 0; }
      return guardRunScriptsCommand(await readStdin(), stdio);
    case 'guard-shell-read':
      if (rest.includes('--help') || rest.includes('-h')) { stdio.out(GUARD_SHELL_READ_HELP); return 0; }
      return await guardShellReadCommand(await readStdin(), stdio);
    case 'guard-env-write':
      if (rest.includes('--help') || rest.includes('-h')) { stdio.out(GUARD_ENV_WRITE_HELP); return 0; }
      return guardEnvWriteCommand(await readStdin(), stdio);
    case 'check-staged': return await checkStagedCommand(stdio);
    case 'guard-commit': {
      const d = decideCommitGuard(await readStdin());
      if (d.message) stdio.err(d.message);
      return d.exitCode;
    }
    default:
      stdio.err(`Unknown command "${cmd}".\n\n${HELP}`);
      return 2;
  }
}

/**
 * Exit only after stdout and stderr are flushed. Writes to a pipe are
 * asynchronous, so process.exit() straight away cut JSON reports at 64 KB
 * when another program read them (found on large real repositories).
 */
function exitAfterFlush(code: number): void {
  process.exitCode = code;
  process.stdout.write('', () => process.stderr.write('', () => process.exit(code)));
}
main(process.argv.slice(2)).then(
  (code) => exitAfterFlush(code),
  (err: unknown) => {
    stdio.err(`Unexpected error: ${String(err).split('\n')[0]}`);
    exitAfterFlush(1);
  },
);
