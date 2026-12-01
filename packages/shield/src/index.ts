export { canonicalJson, toolFingerprint, trustHints, trustGain, toolShapeProblem } from './hash.js';
export type { ToolDef } from './hash.js';
export { LineSplitter, parseLine, errorResponse, toolErrorResult, JsonRpcMessageSchema } from './jsonrpc.js';
export type { JsonRpcMessage } from './jsonrpc.js';
export { PolicySchema, DEFAULT_POLICY, loadPolicy, hostAllowed, signPolicyFile, signPolicyText, policySigPath, policyIsSigned } from './policy.js';
export type { Policy, PolicyResult } from './policy.js';
export { userConfigDir, userDirOverrideProblem, userDirRefusal, getUserKey, signText, verifyText, ensurePrivateDir, forgetUserKeys } from './userkey.js';
export { ApprovalStore, callDigest, newCode, normalizeCode, HOLD_TTL_MS } from './approval.js';
export { writeAnchor, readAnchor, checkAnchor, anchorPath, folderId, readEventsOffSince } from './anchor.js';
export { isNetworkFs, classifyDf, isUncPath, clearFsKindCache, NETWORK_FS_MAGIC } from './fs-kind.js';
export type { FsKindDeps, DfRun } from './fs-kind.js';
export { resolveLogLocation, setLogLocationDeps, locationNote, writeLocationPointer } from './log-location.js';
export type { LocationDeps, LogLocation } from './log-location.js';
export type { Anchor, AnchorCheck } from './anchor.js';
export { selectOsMethod, polkitCommand, powershellCommand, polkitAuth, windowsHelloAuth, defaultOsAuth, commandOnPath, METHOD_NAMES, POLKIT_PROGRAM, WINDOWS_AVAILABLE_SCRIPT, WINDOWS_VERIFY_SCRIPT } from './os-auth-platform.js';
export type { OsMethod, Selection, Command, PlatformAuthOptions } from './os-auth-platform.js';
export {
  StateSchema, emptyState, loadState, saveState, serverState, appendAlert, approveTool, approveHost, approveServer,
  statePath, policyPath, alertsPath, vaultPath,
} from './state.js';
export type { State, ServerState, Alert, ApproveResult } from './state.js';
export { inspectCall, inspectResult, inspectTool, collectStrings, hostsIn, extractResultText } from './inspect.js';
export { ShieldEngine, readsSensitivePath, MAX_PENDING_REQUESTS } from './engine.js';
export {
  SessionGuard, MemorySessionStore, FileSessionStore, SessionRecordSchema, assessSession, grantSession, liveSessions, sessionSummary, boundFacts,
  resolveSessionKey, psLookup, isLauncher, isSessionKey, sessionsPath, SESSION_RULE_ID, SESSION_TTL_MS,
} from './session.js';
export type { Fact, FactKind, Grant, SessionRecord, SessionRead, SessionStore, Assessment, ProcInfo, ProcLookup } from './session.js';
export type { Action, EngineOptions, StateIO } from './engine.js';
export { blockedReason, sanitizeReason, buildReason, macOsAuth, resolveRelease, AVAILABLE_SCRIPT, VERIFY_SCRIPT } from './os-auth.js';
export type { OsVerdict, OsAuth, Release, Spawner, MacOsAuthOptions } from './os-auth.js';
export { runProxy } from './proxy.js';
export { processStart, holderAlive, pidIsAlive } from './procstart.js';
export type { Aliveness } from './procstart.js';
export { EventLog, EventTail, ShieldEventSchema, parseEventLines, eventsPath, oldEventsPath, MAX_EVENT_BYTES, MAX_LINE_BYTES } from './events.js';
export type { ShieldEvent, CallShieldEvent, EngineEvent, EventBody, EventLogOptions, ParsedLines } from './events.js';
export {
  HeadRecordSchema, canonicalize, eventHash, verifyChain, headPath, genesisPath, readGenesis, loadOrCreateGenesis, readHead, writeHeadAtomic, verifyLogDir,
} from './chain.js';
export type { Genesis, ChainFields, ChainedShieldEvent, HeadRecord, BreakReason, ChainStatus, VerifyOptions, ChainResult } from './chain.js';
export { AiReview, findingsFor } from './ai-review.js';
export type { AiJudge, AiLabel, AiFindings } from './ai-review.js';
export { launchFingerprint, checkLaunch, packageSpec, specIsPinned, launchEntryOf, loaderEnvKeys, configLabel, LOADER_ENV } from './launch.js';
export type { LaunchPin, LaunchCheck, LaunchEntry, LaunchEntryResult } from './launch.js';
export { detectParaphrase } from './paraphrase.js';
export type { ParaphraseVerdict, Signal } from './paraphrase.js';
export { runRemoteProxy, checkRemoteUrl, SseParser } from './remote.js';
export type { RemoteProxyOptions } from './remote.js';
export { desktopNotifier, notifyCommand, throttle, cleanText, canShowCode } from './notify.js';
export type { Notifier, NotifyOptions, NotifyCommand } from './notify.js';
export { findDefinitionsDir, findStateDir } from './locate.js';
export type { DefinitionsLookup } from './locate.js';
export type { ProxyOptions } from './proxy.js';
export { quarantineServer, quarantineFile, listEntries, getEntry, diffEntry, restoreEntry, backupAndRewrite, ensureSafeVault } from './vault.js';
export type { VaultEntry, VaultResult, EditedFile } from './vault.js';
export { wrapConfig, unwrapConfig, isWrapped } from './wrap.js';
export type { McpConfig, WrapOptions } from './wrap.js';
export { newToken, canariesPath, canariesFileFor, plantCanaries, loadCanaries, removeCanaries, findCanary, TRAPS as CANARY_TRAPS } from './canary.js';
export type { Canary, CanaryRecord, CanaryShape, PlantOptions, PlantResult, RemoveResult as CanaryRemoveResult } from './canary.js';
export {
  LockSchema, LockToolSchema, LockServerSchema, buildLock, serializeLock, parseLock, diffLock, descriptionPatch, pinsToLock,
  lockExpectations, seedFromLock, findLockFile, lockDescription, lockUrl, LOCK_FILE, DESCRIPTION_CHARS,
} from './lockfile.js';
export type { Lock, LockServer, LockTool, ServerListing, LockChange, LockChangeKind, ParseLockResult, SeedResult, LockExpectations } from './lockfile.js';
