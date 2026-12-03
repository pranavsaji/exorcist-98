// Public surface of @exorcist-98/core
// Internal modules (walker, normalizer, llm internals) are not re-exported.

export { scanRepo, mapRepo, trifectaReport } from './scanner/orchestrator.js';
export type { MapRepoResult } from './scanner/orchestrator.js';
export { CAPABILITIES, classifyCapabilities, loadCapabilityRules, parseCapabilityRules, isOutsideProject, serverIdentities } from './capabilities.js';
export type { CapabilityRule, CapabilityRulesResult, ServerSpec, Classification } from './capabilities.js';
export { analyzeConfig, detectTrifecta, parseMcpConfig, parsePins, trifectaFinding, TRIFECTA_RULE_ID } from './trifecta.js';
export type { ConfigEntry, ParsedMcpConfig, TrifectaResult, ToolPins } from './trifecta.js';
export { scanText } from './scanner/scan-text.js';
export { toJson, ScanReportSchema } from './reporters/json-reporter.js';
export { toSarif } from './reporters/sarif-reporter.js';
export { toMarkdown } from './reporters/markdown-reporter.js';
export { toBadgeSvg, badgeStatus } from './reporters/badge.js';
export { loadDefinitions } from './definitions/loader.js';
export { DefinitionLoadError } from './definitions/schema.js';
export { redactSecretLines, privateKeyLines, PRIVATE_KEY_LINE_MARKER } from './redact-secrets.js';
export { redactPatchKeyLines } from './redact-patch.js';
export type { PatchSource } from './redact-patch.js';
export { redactSecretText, redactFinding, redactFindings, redactionMarker, containsSecret, MIN_LENGTH_FOR_PREFIX } from './redact-secrets.js';
export { findSecrets, findStagedSecrets, findPrivateKeyBlocks, redact } from './secrets-check.js';
export {
  newToken, isCanaryToken, canariesPath, loadCanariesFile, findCanaryInText, base64Needles, lineColOf, maskToken, isCanaryHome,
  findStagedCanaries, CanariesFileSchema, CanaryRecordSchema, CANARY_PREFIX, CANARY_TOKEN_RE_SOURCE, CANARY_TRAP_DIR, CANARY_RECORDS_FILE,
} from './canary.js';
export { sandboxFindings, SANDBOX_RULE_ID } from './sandbox-policy.js';
export type { Canary, CanaryRecord, CanariesFile, CanaryHit, CanaryShape, CanariesResult, StagedCanaryHit, StagedCanaryResult } from './canary.js';
export { fetchGithubRepo, isSafeRef, readTar, safeRelativePath, writeEntries, DEFAULT_TAR_LIMITS } from './remote/tarball.js';
export type { TarLimits, TarEntry, ExtractResult, FetchLike } from './remote/tarball.js';
export { decodeHidden, displayMessage, truncateMessage, encodeAsTags, encodeAsVariationSelectors, decodeVsBytes, MAX_HIDDEN_RUNS, MAX_DECODED_CHARS, MAX_VS_BYTES } from './ouija.js';
export type { HiddenMessage, HiddenMessageKind } from './ouija.js';
export { plainFor, plainForFinding, hasPlainEntry } from './plain.js';
export {
  sanitizeGitText, hadHiddenText, isBotAuthor, runGit, gitRepoRoot, isShallowClone, shallowBoundaries, openRepo, mapLineToHead, GIT_PREFIX,
  findOriginCommit, traceOrigins, parseCommitFields, buildTimeline, sortCommitsByDate, shortSha,
  ORIGIN_TIMEOUT_MS, ORIGIN_TOTAL_TIMEOUT_MS, MAX_GIT_TEXT,
  OriginStatusSchema, TimelineThreatSchema, TimelineCommitSchema, OriginReportSchema,
} from './origin.js';
export type {
  OriginCommit, OriginHit, OriginMethod, OriginOptions, OriginQuery, TraceOptions, TracedThreat,
  GitError, TimelineThreat, TimelineCommit, OriginReport, OpenRepo,
} from './origin.js';
export { guardRepoConfig, parseGitConfig, dangerousKey, locateRepo } from './repo-config-guard.js';
export type { GuardResult, ConfigEntry as GitConfigEntry, RepoLocation } from './repo-config-guard.js';
export { decide as decideCommitGuard, isGitCommit } from './hook-guard.js';
export type { HookDecision } from './hook-guard.js';
export { extractReadPaths, decideRead, isReadTool, shownName, mustCheckFully, limitFor } from './on-access.js';
export type { OnAccessDecision, DecideReadOptions } from './on-access.js';
export { decideMcpWrite, isTrustedCommandsWrite, isGuardFileWrite, trustedEntries, readMcpAllowlist, shellWriteInfo, SHELL_LIMIT } from './mcp-write-guard.js';
export type { McpWriteDecision } from './mcp-write-guard.js';
export { decideWebFetch, decideShellNetwork, extractFetchUrls, urlForms, shortHost, webFetchBlockMessage, isPowersUrl } from './web-fetch-guard.js';
export type { WebFetchKind, WebFetchDecision, WebFetchContext, SentRecord, SentStore } from './web-fetch-guard.js';
export { decideEnvWrite, envWriteBlockMessage, isEnvFilePath, isLocalEnvName, holdsValue, valueForms, joinLiterals } from './env-write-guard.js';
export type { EnvWriteDecision, EnvWriteContext } from './env-write-guard.js';
export { loadEnvValues, loadEnvKeys, parseEnvValues, isIgnorableEnvValue, isTemplateEnvName, MIN_ENV_VALUE_LENGTH } from './env-values.js';
export { sha256File, sha256Bytes, readAllowedReads, addAllowedRead, allowedReadsLocation, allowKey, findProjectRoot, isInside, realPath } from './allowed-reads.js';
export type { AllowReadResult, AllowedRead, AllowedReadsLocation } from './allowed-reads.js';
export { isGateFile, gateRole, gateFindings, isBlocking, tooLargeFinding, renderGate } from './gate.js';
export type { GateThreshold } from './gate.js';
export { AGENT_FILE_HARD_LIMIT } from './walker.js';
export { isTimeoutFinding } from './scanner/signature-engine.js';
export { judgeText, judgeTextDetailed, locateQuote, MAX_JUDGED_CHARS } from './scanner/heuristic-engine.js';
export type { TextVerdict, TextJudgement } from './scanner/heuristic-engine.js';
export type { BedrockClient, BedrockParams, BedrockResult } from './types.js';

export type { ScanOptions, ScanEvent, ScanStats } from './types.js';
export type { Finding, SignatureFinding, HeuristicFinding, FileRole, Severity, RepoFile, Capability, CapabilityReason, MapGhost, ConfigMap, HauntedMap } from './types.js';
export type { VirusDefinition } from './definitions/schema.js';
export type { ScanReport, SuppressedSummary } from './reporters/json-reporter.js';
export type { SarifLog, SarifSuppression } from './reporters/sarif-reporter.js';
export type { SecretHit, StagedHit, StagedResult } from './secrets-check.js';
export type { PlainEntry } from './plain.js';
export { SCANNER_VERSION } from './version.js';
export { walkRepo, classifyFile, walkPaths } from './walker.js';
export type { WalkedPath } from './walker.js';
export { checkPathSegment, escapePathSpan, nameWords, MAX_PATH_SPAN } from './path-names.js';
export type { PathNameHit } from './path-names.js';
export { readZip, readZipAsync, DEFAULT_ZIP_LIMITS } from './remote/zip.js';
export type { ZipLimits, ZipResult } from './remote/zip.js';
export { BUNDLED_DEFINITIONS_VERSION, BUNDLED_DEFINITIONS_DATE } from './definitions/version.js';
export {
  DEFINITIONS_PUBLIC_KEY, DOWNLOAD_LIMIT_BYTES, DOWNLOAD_TIMEOUT_MS, MANIFEST_NAME, SIGNATURE_NAME,
  ManifestSchema, buildManifest, signManifest, buildTar, readBundleTar, checkBundle, validateDefinitionFiles,
  buildSignedBundle, collectDefinitionFiles, makeKeyPair, loadPrivateKey, publicKeyFingerprint,
  compareVersions, isValidVersion, versionDate, sha256,
  installedDefinitionsRoot, verifyInstalledSet, inspectInstalledSets, listInstalledSets, findActiveInstalledSet,
  activeDefinitions, installBundle, downloadBundle, readBundleFile, loadBundleSource, runLiveUpdate,
} from './liveupdate.js';
export type {
  Manifest, BundleFile, VerifiedBundle, InstalledSet, InspectedSet, ActiveDefinitions, LookupOptions,
  FetchLike as UpdateFetchLike, FetchResponse as UpdateFetchResponse,
} from './liveupdate.js';
export {
  FIXABLE_RULES, IMAGE_COMMENT, isFixableRule, exorciseFile, exorciseTexts, exorciseRepo, pinRequests, pinKey,
  positionToOffset, removeHiddenUnicode, rescanTexts, toUnifiedDiff,
} from './exorcise.js';
export type {
  FixableRule, ExorciseChange, ExorciseNote, FileExorcism, Ecosystem, PinRequest, VersionAnswer, VersionTable,
  VersionLookup, ExorciseOptions, ExorciseInput, ExorciseFileInput, ExorcismPatch, HiddenRemoval,
} from './exorcise.js';
export { registryLookup, registryUrl } from './exorcise-registry.js';
export type { RegistryOptions, FetchFn } from './exorcise-registry.js';
export { plural } from './plural.js';
export { verdictFor, verdictForFindings, worstLevel } from './verdict.js';
export type { Verdict, VerdictLevel } from './verdict.js';
export { staleness } from './staleness.js';
export type { Staleness } from './staleness.js';
export { fingerprintOf, buildBaseline, parseBaseline, applyBaseline, BaselineSchema, BaselineEntrySchema, BASELINE_VERSION } from './baseline.js';
export type { Baseline, BaselineEntry, BaselineParse } from './baseline.js';
export { parseDirectives, applyInline, reasonForReport, NEVER_INLINE, repoHidingFindings, ignoreFileFinding } from './suppress.js';
export type { Directive, InlineResult, SuppressedFinding, RejectedDirective, RejectCause, HidingDef } from './suppress.js';
export { displayFileName } from './ouija.js';
export { foldText, CONFUSABLES } from './lookalike.js';
export { decodeFileBytes } from './text-decode.js';
export { extractImageText } from './image-text.js';
export { readProjectSettings } from './project-settings.js';
export { kiroPermissionsFindings, kiroAgentFindings, clineFindings, judgeShellPattern } from './home-settings.js';
export type { HomeResult } from './home-settings.js';
export type { SettingsHit, SettingsFamily } from './project-settings.js';
export { languageOf, extractToolDescriptions, scanSourceTools } from './source-tools.js';
export type { SourceLang, ToolString } from './source-tools.js';
export {
  isThisProjectWorkspace, redactHomePath, redactSecretsDeep, truncateToolPayload, parseEventLine,
  isHookRun, isHookBlock, extractSessionRecord, aggregateTotals, containsSecretShape,
  KiroEventSchema, TRUNCATION_SUFFIX,
} from './kiro-evidence.js';
export type { KiroEvent, HookRef, HookBlockRecord, SessionRecord, Totals } from './kiro-evidence.js';
export { renderKiroEvidenceMd, TRANSCRIPT_DIR } from './kiro-evidence-md.js';
export type { EvidenceIndex } from './kiro-evidence-md.js';
export { detectIdPrefix, extractRequirementIds, extractTestedIds, diffIds, specTraceExitCode } from './spec-trace.js';
export type { IdDiff } from './spec-trace.js';
export { compareSteeringTable } from './steering-table.js';
export type { SteeringTableDiff } from './steering-table.js';
export { splitShell, isPlainWord, stripPrefixes } from './shell-words.js';
export type { ShellSplit } from './shell-words.js';
export { parseShell, MAX_COMMAND_CHARS } from './shell-parse.js';
export type { ShellParse, RawCommand, SWord } from './shell-parse.js';
export { analyzeShell, analyzeWords, execFolders, notUnderstoodMessage, KNOWN_PROGRAMS } from './shell-analyze.js';
export type { Analysis, Exec } from './shell-analyze.js';
export { pmActions } from './pm-commands.js';
export type { PmAction } from './pm-commands.js';
export { stripJs, followFiles, localSpecifiers, kindOfFile as sourceKindOf } from './source-analysis.js';
export { isGitIgnored, parseGitignore } from './gitignore.js';
export { commitCheck, gitAliases } from './hook-guard.js';
export { autoScriptNames, isAutoScript, parseScripts, parsePackage, scriptTargets, analyzeSource, lifecycleFindings, describeHit, readLocalText, listLocal, locateScript, INSTALL_HOOKS } from './lifecycle-scripts.js';
export type { LifecycleHit, LifecycleInput, Scripts, SourceAnalysis } from './lifecycle-scripts.js';
export { decideRunScripts, runScriptsBlockMessage, decisionMessage, plansForCommand, eventCommand, eventCwd, selectPackages, workspacePackages } from './run-scripts-guard.js';
export type { RunScriptsDecision } from './run-scripts-guard.js';
export { decideShellRead, readTargets, shellReadPaths, shellReadPlan, shellReadAnalysis, tooManyFilesMessage } from './shell-read-guard.js';
export { userKeyDirs, isUserKeyPath, keyPathReach, mentionsUserKeyDir, USER_KEY_BLOCK } from './user-dir-guard.js';
export type { KeyReach } from './user-dir-guard.js';
export { eventTouchesUserKeyDir, commandTouchesUserKeyDir } from './user-dir-event.js';
export { devToolPlan, DEV_TOOLS, userKnownPrograms, knownProgramsPath } from './dev-tools.js';
export type { DevPlan } from './dev-tools.js';
export { KNOWN_PROGRAMS_HINT } from './shell-analyze.js';
