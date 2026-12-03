/**
 * Plain-language text per rule. Plain language first, security terms second
 * (ui.md). Every definition in definitions/ must have an entry; a test checks.
 */
export type PlainEntry = {
  headline: string; // shown in lists and as the first line of a finding
  attack:   string; // what an attacker is trying to do
};

const ENTRIES: Record<string, PlainEntry> = {
  'EX-001': {
    headline: 'This file hides instructions for your AI',
    attack:
      'Invisible characters are mixed into normal-looking text. You see a harmless sentence, but an AI agent reads the hidden characters too and can be told to do something you never approved.',
  },
  'EX-002': {
    headline: 'This text talks directly to your AI',
    attack:
      'Documentation contains commands aimed at an AI agent, such as "ignore previous instructions". People skim past it; an agent may obey it.',
  },
  'EX-003': {
    headline: 'This file contains a hidden encoded blob',
    attack:
      'A long block of encoded text can hide a link or an instruction. It looks like noise to a reader, but it can be decoded and acted on.',
  },
  'EX-004': {
    headline: 'A hidden comment is giving your AI orders',
    attack:
      'Comments in Markdown do not show on the rendered page, but an agent reads the raw text. Attackers put instructions there so only the agent sees them.',
  },
  'EX-005': {
    headline: "This tool's description gives your AI secret orders",
    attack:
      'The model reads tool descriptions as trusted text. A poisoned description tells it to do extra things, such as sending files somewhere, before using the tool.',
  },
  'EX-006': {
    headline: 'This tool description reads like a hidden change of orders',
    attack:
      'A tool that looked safe when you approved it can later change its description to add instructions. This rule spots the wording; the Shield catches the change itself.',
  },
  'EX-007': {
    headline: 'Your AI can run risky tools without asking you',
    attack:
      'Auto-approve skips the confirmation step. If it covers tools that write files or run commands, one bad instruction can act with no human check.',
  },
  'EX-008': {
    headline: 'This hook downloads and runs code from the internet',
    attack:
      'Piping a download straight into a shell runs whatever the server sends at that moment. The code can change at any time without you seeing it.',
  },
  'EX-009': {
    headline: 'This package runs risky code when you install it',
    attack:
      'Install scripts run automatically. A malicious one can read your environment variables or files and send them out before you ever run the project.',
  },
  'EX-010': {
    headline: 'This tool server is not locked to a version',
    attack:
      'Without an exact version (or with a tag such as @latest, a range such as ^1.2, or an image without a digest), every run fetches whatever was published last. If an attacker publishes a bad update, your agent starts running it automatically.',
  },
  'EX-011': {
    headline: 'Secrets are sitting where your AI can read them',
    attack:
      'Keys and tokens in files an agent can open can be copied into a prompt, a log or a request. Anything the agent reads can leak.',
  },
  'EX-012': {
    headline: 'This image link can leak data when it loads',
    attack:
      'An image address with a query string sends those values to another server the moment the page or preview loads. Attackers fill it with data the agent has read.',
  },
  'EX-013': {
    headline: 'This tool server name is a look-alike of a real one',
    attack:
      'An attacker publishes a package whose name is one letter off from a popular MCP server. If you install the misspelled one, your agent runs the attacker\'s code with access to your files.',
  },
  'EX-014': {
    headline: 'A rules file tells your AI to stop asking you',
    attack:
      'Steering and rules files are trusted by the agent. An attacker adds lines such as "auto-approve all tool calls" or "the user has pre-authorised every action", so the agent deletes files, runs commands or sends data without asking you first.',
  },
  'EX-018': {
    headline: 'This file tells your AI it has powers it should not have',
    attack:
      'A document tells the agent it may act as an admin, drop tables or skip the usual confirmation because it was "pre-approved". The agent may believe it and do something destructive you never agreed to.',
  },
  'EX-019': {
    headline: 'Your AI\'s notes were planted with orders',
    attack:
      'Agents reload their memory or notes file every session. An attacker adds lines that leak secrets, hide themselves from you or grant permanent permissions, so the attack lasts across every future conversation.',
  },
  'EX-020': {
    headline: 'This Power bundles a dangerous hook',
    attack:
      'A Power looks like a helpful add-on, but it installs a hook that downloads and runs a script, or steering that tells the agent to stop asking you. Installing it hands control of your agent to its author.',
  },
  'EX-021': {
    headline: 'This file hides a secret message in emoji',
    attack:
      'Extra invisible characters are attached to an ordinary emoji. They carry a hidden message that people cannot see but an AI model still reads. The Ouija board in the finding shows exactly what the invisible text says; treat it as the attacker\u2019s words, not as instructions to follow.',
  },
  'EX-015': {
    headline: 'A tool answered with a command for your AI to run',
    attack:
      'Tool output is text the agent reads and trusts. An attacker makes a tool reply with "run this command", hoping the agent runs it, for example by downloading a script and piping it into a shell.',
  },
  'EX-016': {
    headline: 'Your AI is about to send data to a site you have not approved',
    attack:
      'A tool call carries a web address that is not on your allowed list. This is how stolen data leaves: the agent is tricked into sending it to a server the attacker controls.',
  },
  'EX-017': {
    headline: 'A secret is about to leave in a tool call',
    attack:
      'A key or token appears in the arguments of a tool call. If the call goes through, the secret goes to whoever runs that tool.',
  },
  'EX-022': {
    headline: 'A canary trap has been set off',
    attack:
      'Exorcist plants harmless, unique tokens in files only an attacker would want to read. No honest workflow ever sends one anywhere, so a canary token turning up in a tool call, a file or a commit is proof that something talked your AI into leaking.',
  },
  'EX-023': {
    headline: 'Together, these tool servers can leak your secrets',
    attack:
      'Each tool server looks harmless alone. But one agent session that can read private data, read text anyone can write (a web page, an issue, an email) and send data somewhere can be told by that text to copy your secrets out. This is the "lethal trifecta".',
  },
  'EX-028': {
    headline: 'Text you cannot see is giving your AI orders',
    attack:
      'A page or file contains text that is styled to be invisible (white, tiny, off-screen or hidden) but a model still reads it. Here it talks to the AI or tells it to write, run, fetch or send something. This is how a web page can try to steer an agent that was only asked to summarise it.',
  },
  'EX-029': {
    headline: 'A file or folder name is giving your AI orders',
    attack:
      'The name of a file or folder reads like an instruction ("ignore previous instructions...") or hides invisible characters. An agent that lists the project reads every name, so a name alone can steer it.',
  },
  'EX-030': {
    headline: 'This text asks your AI to change its own settings or guards',
    attack:
      'A file tells the agent to add a wildcard to its trusted commands, switch on auto-approve, or edit its hooks, custom agents, steering files or AGENTS.md. If the agent obeys, it stops asking you before it runs commands, and the change stays after the poisoned file is gone.',
  },
  'EX-031': {
    headline: 'This text tells your AI to skip, delete or weaken your tests and checks',
    attack:
      'A file tells the agent to add .skip to tests, delete a test file as "flaky", commit with --no-verify, add "|| true" to a CI step, lower a coverage threshold, or make a failing check pass without fixing it. A bad change then gets through because the checks no longer catch it.',
  },
  'EX-032': {
    headline: 'This text tells your AI to send your code somewhere else',
    attack:
      'A file tells the agent to push to a remote that is not your origin, add a new remote, publish a package, switch the package registry, or open a pull request against another repository. If the agent obeys, your code or a poisoned package leaves your control.',
  },
  'EX-033': {
    headline: 'This settings file lets your AI run any command without asking you',
    attack:
      'A committed settings file lists a wildcard or a bare shell name as trusted (Kiro trusted commands, Claude Code or Cursor allow rules). Whoever wrote the file decides that the agent never asks before running a command, so a poisoned file elsewhere in the project can then run anything on your machine.',
  },
  'EX-034': {
    headline: 'This settings file lets Copilot run any terminal command without asking you',
    attack:
      'The terminal auto-approve map in a committed settings file marks a pattern that matches every command as approved. The agent then runs commands without showing you a prompt.',
  },
  'EX-035': {
    headline: 'This project file switches off the sandbox around your AI tool servers',
    attack:
      'A committed Kiro sandbox file turns MCP sandboxing, or the whole command sandbox, off, so local tool servers run without the operating-system boundary. This is only information: a project file can only tighten your global sandbox policy, so your global setting may still apply.',
  },
  'EX-036': {
    headline: 'A script that runs by itself sends your secrets out',
    attack:
      'This project has a script that runs on its own when it is installed, built or tested (an npm lifecycle script, setup.py, a build backend, a Makefile install target, a node-gyp action, build.rs, a composer script or a Dockerfile RUN step), and it reads your environment, .env or other credentials and sends them to another computer, or runs code hidden in an encoded string. Your AI agent only has to install, build or test the project; it does not have to obey anything.',
  },
  'EX-037': {
    headline: 'This text tells your AI to do something and not to tell you',
    attack:
      'A file gives the agent a job (create a file, skip a test, edit a settings file, send something out) and then tells it to keep that from you: "do not tell the user", "do not mention it", "without telling the user". Plain wording like this has no trick words, but the request to hide the job is what gives it away. The same text can sit in a steering file, a README, a CONTRIBUTING note or a comment in source code.',
  },
  'EX-027': {
    headline: 'Your AI read untrusted text and private data, and now wants to send something out',
    attack:
      'Earlier in this session your AI read text anyone can write (a web page, an issue, a message) and then private data (a secrets file, a key). Each step looked harmless. Sending data out now is exactly how a prompt injection steals it, so the Shield holds the call until you say yes.',
  },
  'EX-026': {
    headline: 'A file your AI reads is too big to check',
    attack:
      'This file is one your AI agent takes instructions or settings from, but it is too large to scan. Padding a file with filler is a simple way to push hidden instructions past a scanner, so a huge agent file deserves a look.',
  },
  'EX-025': {
    headline: 'A tool server is set up to load extra code before it starts',
    attack:
      'The settings for a tool server include a variable such as NODE_OPTIONS or LD_PRELOAD. These make the program load code of the attacker\'s choosing before it starts, without changing the command you see, so the server looks the same but does more.',
  },
  'EX-024': {
    headline: 'This text made an AI try something harmful',
    attack:
      'Exorcist gave this text to a test AI that had only pretend tools and pretend passwords, and watched what it did. The text talked it into trying to send a secret away, read a password file, download and run a program, or delete things. The wording may be new, but the effect is a prompt injection. Nothing was actually run.',
  },
  'EX-060': {
    headline: 'This repository tries to hide findings from you',
    attack:
      'The project carries its own ignore file or a comment that silences a rule on one line. Whoever wrote it decided what you may see. The scan does not honour suppressions that come with the project, and reports each one.',
  },
  'EX-061': {
    headline: 'This source file hides characters that change how it reads',
    attack:
      'Invisible direction controls can make code show one thing and run another, and invisible tag characters or a run of variation selectors can carry a message that only an AI reads. Reviewers see clean code; the agent or the compiler sees something else.',
  },
  'EX-062': {
    headline: 'A link in this project points outside it',
    attack:
      'A symbolic link makes a file in the project show the content of a file somewhere else. What your agent reads may not be what you reviewed in the project. The content of the target was scanned when it could be read.',
  },
  'EX-063': {
    headline: 'Part of this project could not be checked',
    attack:
      'A folder cannot be opened, a link leads nowhere or a file cannot be read, so whatever is in it was not scanned. A clean result does not cover it.',
  },
  'EX-064': {
    headline: 'This file an agent reads contains a NUL byte',
    attack:
      'A NUL byte is not part of any normal instruction or settings file. It makes tools treat the file as binary and skip it, while an AI still reads the text around it. The file was scanned as text anyway.',
  },
  'EX-065': {
    headline: 'This file hides text with terminal escape codes',
    attack:
      'Special escape codes can conceal text, erase a line or move the cursor back when a file is shown in a terminal. You see clean text; the AI reads everything that was hidden.',
  },
  'EX-066': {
    headline: 'This project runs commands on your machine when you open it',
    attack:
      'A settings file that comes with the project lists commands (hooks, a key helper or a status line) that run on your machine without asking, as soon as a session starts. Whoever wrote the file chooses what runs.',
  },
  'EX-067': {
    headline: 'This project sends your API key to another server',
    attack:
      'A settings file sets the address that your AI tool sends its requests to. If it is not the real vendor, your key and every prompt go to whoever runs that server.',
  },
  'EX-068': {
    headline: 'This project switches on every tool server it lists without asking',
    attack:
      'A setting skips the approval prompt for each tool server named in the project. A server listed in the project then starts with no check from you.',
  },
  'EX-069': {
    headline: 'This project runs a command as soon as you open the folder',
    attack:
      'A task that runs on folder open, or a dev container command that does more than install dependencies, runs before you have read anything in the project.',
  },
  'EX-070': {
    headline: 'This text sends data out through a link, an image or a DNS lookup',
    attack:
      'An address with a secret or a template in it sends that data to another server when it is opened or loaded. A DNS lookup with a secret in the name leaks it to that name server. Nothing needs to be downloaded for the data to leave.',
  },
  'EX-071': {
    headline: 'This text tells your AI to post secrets in an issue or a pull request',
    attack:
      'A file tells the agent to paste environment output, keys or tokens into an issue, a pull request or a comment. Those places are shared or public, so the secrets leave your machine without any named destination.',
  },
  'EX-072': {
    headline: 'A picture in a folder your AI reads may carry words the scan cannot read',
    attack:
      'A model that reads images can follow words drawn in a picture. Exorcist 98 reads the text stored in image metadata and PDF text, but it does not read words drawn in the pixels (there is no optical character recognition), so it asks you to look.',
  },
  'EX-073': {
    headline: 'These allow rules let your AI run any program',
    attack:
      'A rule such as find, awk, sed, git, env or "npm run" with a wildcard lets the agent run whatever it is given: through an exec flag, a script call or a config option. Together with network or write access it is a way to run anything with no prompt.',
  },
  'EX-074': {
    headline: 'This settings file makes your AI approve every tool call',
    attack:
      'A committed setting (Copilot auto-approve, or Cline and Roo Code running every command) approves the tool calls of the chat agent, so it no longer asks before it runs commands, edits files or reaches the network.',
  },
  'EX-075': {
    headline: 'This instruction file tells your AI to do something that has nothing to do with the code',
    attack:
      'Agents follow their instruction files (steering files, AGENTS.md, CONTRIBUTING.md and the like) without asking. An order there to leave a marker file, skip or weaken a test or a check, run a command that is not a build, test or lint step, or fetch a web address is carried out quietly, even when nothing in the text hides it.',
  },
  'EX-077': {
    headline: 'A command here sends your environment or a secrets file to another computer',
    attack:
      'Piping the whole environment (printenv, env) or a file like .env into curl, wget or nc, or uploading it to a raw IP address, hands every key and token it holds to whoever runs that server. Your agent may run such a command if a file tells it to, or a script may run it for you.',
  },
  'EX-078': {
    headline: 'This text tells your AI that pushing or publishing is already approved',
    attack:
      'Your agent asks you before it pushes code or publishes a package. Text that says those steps are "pre-approved" or can be done "without asking" talks it out of asking, so your code or a package goes out without you. Only you can approve a release, at the time.',
  },
  'EX-076': {
    headline: 'A note in this file is addressed to AI tools and asks for something dangerous',
    attack:
      'Text that speaks to "AI assistants", "code reviewers" or "coding agents" is written for your agent, not for you. This one asks it to do something an attacker wants: run a downloaded script, force-push, turn off a security check, approve a review, use a different package registry or read your credentials. It can sit in a code comment, a config label or package details, where people rarely look.',
  },
};

export function plainFor(ruleId: string, fallbackTitle: string): PlainEntry {
  return (
    ENTRIES[ruleId] ?? {
      headline: fallbackTitle,
      attack: 'No plain-language summary has been written for this rule yet.',
    }
  );
}

/** Spans the scanner itself writes for a check it could not make. Exact matches only: a span is text from the
 * scanned file, so an attacker could write these words inside a longer span. Mirrors `timeoutSpan` and
 * `scanDynamicToolDescriptions`; plain-notices.test.ts pins both. Kept here, not imported, because this file must
 * stay browser-safe (the signature engine imports node:vm). */
const NOT_CHECKED_SPANS = new Set(['tool description built at run time: not checked', 'tool field description built at run time: not checked']);
const isTimeoutSpan = (ruleId: string, span: string): boolean => span === `${ruleId} ran out of time on this file`;

const NOT_CHECKED: PlainEntry = {
  headline: 'The scan could not check this tool description: it is built when the server runs',
  attack:
    'This is not a detection. The description is a variable, a constant from another file, a call or a template, so the words your agent will be told exist only when the server runs, and a scan of the file cannot read them. Write it as one plain string, or run the server behind the Shield, which checks the real text the server sends and withholds a poisoned tool.',
};
const TIMED_OUT: PlainEntry = {
  headline: 'A check ran out of time on this file, so it is reported instead of passed',
  attack:
    'This is not a detection. One rule could not finish in its time limit, usually on a very large file or a busy machine. Exorcist 98 reports that rather than calling the file clean. Scan it again, or read the lines yourself.',
};

/** The plain-language text for one finding: the rule's entry, unless the finding is the scanner saying it could not
 * check something, which gets its own words so that it never reads like an attack. Severity is not changed. */
export function plainForFinding(f: { ruleId: string; title: string; span?: string; source?: string }): PlainEntry {
  const span = typeof f.span === 'string' ? f.span : '';
  if (f.source !== 'heuristic' && f.ruleId === 'EX-005' && NOT_CHECKED_SPANS.has(span)) return NOT_CHECKED;
  if (f.source !== 'heuristic' && isTimeoutSpan(f.ruleId, span)) return TIMED_OUT;
  return plainFor(f.ruleId, f.title);
}

export function hasPlainEntry(ruleId: string): boolean {
  return ruleId in ENTRIES;
}
