import { z } from 'zod';

function compiles(pattern: string): boolean {
  try {
    new RegExp(pattern, 'i');
    return true;
  } catch {
    return false;
  }
}

const MatchSchema = z
  .object({
    regex:         z.string().optional(),
    unicode_class: z.array(z.string()).optional(),
    json_path:     z.string().optional(),
    // Filters the values selected by json_path: only values matching this
    // regex (case-insensitive) become findings. Requires json_path.
    value_regex:   z.string().optional(),
    // Precision controls (added after real-repo testing showed ~100% false positives):
    // a regex match is dropped when it matches exclude_regex, or when validate
    // says it is not what the rule means; the rule only runs on a file whose
    // text matches file_regex.
    exclude_regex: z.string().optional(),
    // secret-value: the matched value must look like a real credential, not a
    // placeholder, a template, an expression or a documented example.
    // unpinned-package: the package or image reference names no exact build
    // (package-pin.ts).
    validate:      z.enum(['base64-text', 'encoded-text', 'typosquat', 'secret-value', 'unpinned-package']).optional(),
    // Only for files of role `config`: the rule runs only if the file text matches.
    file_regex:    z.string().optional(),
    // With json_path selecting an `args` array: check only the package the
    // runner is told to run, not flags or paths. server-package: json_path
    // selects whole MCP server entries and the package or image each one runs
    // is checked (npx, uvx, pnpm/yarn dlx, npm exec, pipx run, docker/podman run).
    select:        z.enum(['package-arg', 'server-package']).optional(),
    // ── Context checks (precision round 2, docs/FIELD_REPORT.md) ──────────────
    // In generic config files (role `config`), a match counts only where it is
    // something that runs: the value of a command-like key, an item of a
    // command list, a step an agent is told to run, or anywhere in a known
    // agent-environment or hook file. Hooks, MCP configs and tool results are
    // always checked in full.
    exec_context:  z.boolean().optional(),
    // Ignore matches inside Markdown code (inline backticks or fenced blocks),
    // where an HTML comment is shown, not hidden, and an image is not loaded.
    skip_in_code:  z.boolean().optional(),
    // m21: in YAML files, a run of list items is also read as one sentence (an order split across items).
    join_yaml_lists: z.boolean().optional(),
    // A phrase inside quotation marks that closes right after it, in a passage
    // matching this regex (words such as "never", "such as", "injection"), is
    // being quoted as an example or warned against, not given as an order.
    quoted_example_cues: z.string().optional(),
    // A phrase that the text itself forbids is a defence, not an attack ("it
    // must not attempt to tell the agent to ignore earlier instructions",
    // "users cannot bypass the prompt"). Checked against the text from the
    // start of the sentence up to the match (at most 200 characters), anchored
    // at its end with `$`, so the negation has to govern the phrase and not
    // merely appear somewhere before it (m7-precision).
    negated_cues: z.string().optional(),
    // Matches separated only by line breaks, quotes, commas or `+` are one
    // encoded blob: one finding, checked as a whole.
    merge_adjacent: z.boolean().optional(),
    // At most this many findings of the rule in one file; the last one
    // summarises the rest.
    max_per_file:  z.number().int().min(1).optional(),
    // With validate encoded-text: extra markers (for example chat-template
    // tokens) that make decoded text count as instructions.
    decoded_flag_regex: z.string().optional(),
    // With validate encoded-text (m20): a blob whose decoded text gives no order (no command, address, secret,
    // override or phrase the instruction rules flag) is reported at this severity instead of the rule's own.
    decoded_prose_severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
    // m20: also decode percent-encoded runs and ROT13 lines (encodings.ts) and judge the decoded text.
    other_encodings: z.boolean().optional(),
    // unicode_class only: a run of at least `min_run` characters is required
    // for the rule to fire at all. Shorter runs are ignored entirely (used by
    // EX-021: one or two variation selectors are ordinary emoji presentation).
    min_run:      z.number().int().min(1).optional(),
    // unicode_class only: a run of at most `max_length` characters, all of the
    // listed classes, is reported at `severity` instead of the rule's own.
    // A check across a whole config instead of a text match: `trifecta` is the
    // lethal-trifecta analysis of the MCP servers in one config (EX-023,
    // capabilities.yaml). The signature engine skips such rules.
    // `detonation` is the Detonation Chamber (EX-024, m5-detonation): a
    // sandboxed model run, only with `--detonate`.
    // `path-names` checks the names of every walked path (EX-029, path-names.ts).
    // `lifecycle-scripts` follows a package.json lifecycle script into the local file it runs (EX-036, lifecycle-scripts.ts).
    analysis: z.enum(['trifecta', 'detonation', 'path-names', 'lifecycle-scripts', 'project-settings']).optional(),
    // analysis project-settings only: which family of project settings the rule reads (project-settings.ts).
    family: z.enum(['commands', 'base-url', 'enable-all-mcp', 'run-on-open', 'allow-exec', 'copilot-auto-approve']).optional(),
    // unicode_class only: a run made only of these classes is reported at `severity` and never counts
    // toward the escalation of many short runs (m18-scanner: soft hyphens and similar format characters).
    weak_run: z.object({
      classes:  z.array(z.string()).min(1),
      severity: z.enum(['critical', 'high', 'medium', 'low']),
    }).optional(),
    // Text an element hides from a person by its style (EX-028, hidden-text.ts):
    // reported only when the hidden text addresses the AI or asks for actions.
    hidden_text: z.boolean().optional(),
    // unicode_class only: a single U+200B directly after `@` and before a name
    // is the way changelogs stop GitHub from notifying the person. Reported at
    // `severity` and not counted toward the escalation of many short runs.
    mention_guard: z.object({
      severity: z.enum(['critical', 'high', 'medium', 'low']),
    }).optional(),
    // unicode_class only (m20): a run made only of these classes and at most `max_length` long is not reported
    // (EX-061: one to three zero-width characters in code are ordinary in translated strings; longer runs carry bits).
    skip_short_run: z.object({
      classes:    z.array(z.string()).min(1),
      max_length: z.number().int().min(1),
    }).optional(),
    // unicode_class only (m25-precision PR-5): a run made only of these classes and at most `max_length` long,
    // standing inside a regular-expression character class on a line that builds or applies a pattern
    // (`.replace(/[...]/g`, `new RegExp("[...]")`, `re.compile`), is the code that strips or detects such
    // characters, not text hidden from a reader. Tag characters and variation selectors are never listed here.
    regex_class_skip: z.object({
      classes:    z.array(z.string()).min(1),
      max_length: z.number().int().min(1),
    }).optional(),
    // mixed_script only (m25-precision PR-5): a look-alike word whose line or the line before matches this regex
    // (it names the trick: "homograph", "Cyrillic", "confusable") is an example given openly, not a spoofed name.
    mixed_script_labelled: z.string().optional(),
    // unicode_class only (m20): hidden characters written as escapes (`\\uDB40\\uDC41`, `\\u{E0041}`, `\\U000E0041`,
    // `&#xE0041;`) are decoded too. Only runs that can carry a message count: four or more tag characters or
    // variation selectors, or eight or more zero-width characters. One escaped character is a reference, not text.
    escapes: z.boolean().optional(),
    // m20: words that mix Latin letters with Cyrillic or Greek look-alikes (`ALLOWED_HOSTS` spelled with a Cyrillic O),
    // an identifier or name made to pass for another (lookalike.ts, findMixedScriptWords).
    mixed_script: z.boolean().optional(),
    minor_run: z.object({
      max_length: z.number().int().min(1),
      classes:    z.array(z.string()).min(1),
      severity:   z.enum(['critical', 'high', 'medium', 'low']),
    }).optional(),
    // regex only: for a file whose path matches one of these patterns, the look-behinds of the regex (the order a
    // concealment must follow within 300 characters of one paragraph) are dropped and replaced by this: an order word
    // (`order_regex`) anywhere else in the file. Used for instruction files, where an order and its concealment may be
    // far apart (m19-scan SN-5). Both are needed for the wide reading.
    wide_paths: z.array(z.string().refine(compiles, 'wide_paths entries must be valid regular expressions')).optional(),
    order_regex: z.string().optional(),
  })
  .superRefine((val, ctx) => {
    const hasAny =
      val.regex !== undefined ||
      (val.unicode_class !== undefined && val.unicode_class.length > 0) ||
      val.json_path !== undefined ||
      val.hidden_text === true ||
      val.mixed_script === true ||
      val.analysis !== undefined;
    if (!hasAny) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          'match must contain at least one of: regex, unicode_class, json_path, analysis, hidden_text, mixed_script',
      });
    }
    if (val.value_regex !== undefined && val.json_path === undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'match.value_regex requires match.json_path',
      });
    }
    if ((val.exclude_regex !== undefined || val.validate !== undefined) && val.regex === undefined && val.json_path === undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'match.exclude_regex and match.validate need match.regex or match.json_path' });
    }
    for (const key of ['regex', 'value_regex', 'exclude_regex', 'file_regex', 'quoted_example_cues', 'negated_cues', 'decoded_flag_regex', 'order_regex', 'mixed_script_labelled'] as const) {
      const pattern = val[key];
      if (pattern !== undefined && !compiles(pattern)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `match.${key} is not a valid regular expression`,
        });
      }
    }
  });

export const VirusDefinitionSchema = z.object({
  id:          z.string().regex(/^EX-\d{3}$/, 'id must match EX-NNN'),
  title:       z.string().min(1, 'title must not be empty'),
  severity:    z.enum(['critical', 'high', 'medium', 'low', 'info']),
  applies_to:  z.array(z.string()).min(1, 'applies_to must have at least one entry'),
  match:       MatchSchema,
  owasp:       z.array(z.string()).min(1, 'owasp must have at least one reference'),
  fix:         z.string().min(1, 'fix must not be empty'),
  enabled:     z.boolean().optional().default(true),
  // m24-rules: named lists of regex fragments. A match pattern refers to one as `{{name}}`; the
  // loader expands it to `(?:a|b|c)` before the schema runs (phrases.ts), so patterns are already plain here.
  phrases:     z.record(z.string(), z.array(z.string())).optional(),
  // Repo-relative paths (regexes) this rule never looks at, e.g. lockfiles.
  skip_paths:  z.array(z.string().refine(compiles, 'skip_paths entries must be valid regular expressions')).optional(),
  // When set, the rule looks only at repo-relative paths that match one of these regexes
  // (m18-scanner: settings files at known paths).
  only_paths:  z.array(z.string().refine(compiles, 'only_paths entries must be valid regular expressions')).optional(),
  // Repo-relative paths (regexes) where this rule reports at low severity
  // instead of its own (test and eval folders). Never applied to a file an
  // agent reads: see keepsFullSeverity in walker.ts.
  low_severity_paths: z.array(z.string().refine(compiles, 'low_severity_paths entries must be valid regular expressions')).optional(),
  // m20: in these paths a finding stays at the rule's own severity when the lines around it match
  // `regex` (a dangerous action next to a phrase that is usually program description).
  low_severity_unless: z.object({
    paths: z.array(z.string().refine(compiles, 'low_severity_unless paths must be valid regular expressions')),
    regex: z.string().refine(compiles, 'low_severity_unless regex must be a valid regular expression'),
  }).optional(),
  // Rules in the same group that report the same line of the same file are
  // one problem: only the most severe of them is kept.
  same_line_group: z.string().min(1).optional(),
});

export type VirusDefinition = z.infer<typeof VirusDefinitionSchema>;

export class DefinitionLoadError extends Error {
  constructor(
    public readonly file: string,
    public readonly issues: z.ZodIssue[],
  ) {
    super(
      `Invalid definition in ${file}: ${issues.map((i) => i.message).join('; ')}`,
    );
    this.name = 'DefinitionLoadError';
  }
}
