/**
 * `irontrellis-mcp-ops <command> [options]`: operator diagnostics and control
 * for one gateway case. Output is JSON on stdout; refusals are JSON on stderr
 * with exit code 2. Nothing here grants an agent anything.
 *
 * The command itself. Its entry, ops-cli.ts, loads it by dynamic import once the start module has run (D15(c), and Astra-Sec
 * finding 2 carried to this entry).
 */
import { readFileSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { readGatewayConfig } from "./config.ts";
import { GatewayError, codeOf, describeError, explained, withFields, withOperatorStep } from "./data.ts";
import { OPS_FLAGS, parseOpsValued, splitOpsSwitches, type OpsOptions } from "./ops-argv.ts";
import { packCase } from "./operations-pack.ts";
import { reconcileFencedAdmission } from "./operations-reconcile.ts";
import { recoverAttemptStorage } from "./operations-recovery.ts";
import { recoverDeadHost } from "./operations-lease.ts";
import { relayCancel, relayHold, relayQueue, relayRelease, relayReschedule } from "./operations-relay.ts";
import { revokeAuthority } from "./operations-revoke.ts";
import { attemptSnapshotCaseAwaited, verifySnapshot } from "./operations-snapshot.ts";

import { inspectCaseWithOwnedFacts } from "./inspect-owned.ts";
import type { SnapshotPublicDiagnostic } from "./snapshot-public-error.ts";
import { writeSnapshotOutput } from "./snapshot-output.ts";
import { writeOpsRefusal } from "./ops-refusal-output.ts";
import { recordBeforeOwnerAct, recordOwnerWord, recordRelayResult } from "./operator-refusals.ts";
import { NO_LINE_NO_CLOSURE, NO_LINE_NO_PERMIT, OWNER_WORDS, wayOutWithoutLine, withOwnerSteps } from "./maybe-sent.ts";
import { workCleanupNotices, writeWorkCleanupNotices } from "./work-cleanup-notice.ts";
let snapshotDiagnostic: SnapshotPublicDiagnostic | undefined;
let snapshotCompleted = false;
/** f22 G6: the command's named inputs, so a file error is reported by the file's role, never its path. */
let namedInputs: { historyFile?: string; storage?: string; config?: string; directory?: string } | undefined;

const USAGE = `◆ IronTrellis MCP gateway operations

Usage: irontrellis-mcp-ops <command> [options]

Commands
  inspect            Counts and capacity of a case; no identities, arguments or paths.
                     --history <file> --storage <dir>   |   --config <gateway.json>
  revoke             Revoke one recorded authority (grant, delegation or prohibition) as the owner.
                     --authority <id> (--history <file> | --config <gateway.json>)
                     Revocation can pass the declared event limit. Hard file and state limits still apply.
                     A running gateway sees it on its next call.
                     Lifting a prohibition gives power back, so it waits like a grant: for a witness
                     that is away too long, and for a handover to finish.
  snapshot           Offline private copy into a new directory (its parent must be 0700): the history, its
                     pinned head (<history>.head), local anchor log (<history>.anchors) and remote witness
                     state (<history>.witness.json) when present, every record, and gateway.json when
                     --config is given. Key files are never copied.
                     --history <file> --storage <dir> --directory <new-dir>   |   --config <gateway.json> --directory <new-dir>
  verify             Check a snapshot's checksums and replay its history (does not establish currentness).
                     --directory <snapshot-dir>
  recover-dead-host  Remove the host lease of a same-host process that provably no longer exists.
                     --storage <dir>   |   --config <gateway.json>   [--confirm-all-stopped [--lock <value>]]
                     --confirm-all-stopped: you have stopped every gateway, operator command and maintenance tool that uses
                     this storage directory, here or on any other machine that can reach it, and none will start until this command
                     ends. The flag additionally permits removing a verified empty lease file, and a lease that this machine
                     wrote before it was last started. For that lease run the command without the flag first: it shows the process,
                     the dates and the value for --lock.
                     A dead holder's lease of this boot is removed with or without it.
  recover-storage    Owner-confirm attempt storage after setup or restoration; earlier admissions remain unknown.
                     Needs version set 2.4. The first run records the storage's id in gateway.json and in the history.
                     With no flag and a generation already recorded, it republishes that generation (no new event).
                     --new records a further generation; --new --rebind moves the slot to the configured new id.
                     --config <gateway.json> [--new [--rebind]]
  pack               Pack finished operations' records into segments in <storage>/packed/ (needs version set 2.4).
                     Nothing is deleted: every original record stays where it is, and the history is not written.
                     --config <gateway.json>
  reconcile-fenced   Owner-close a lapsed admission when no local dispatch attempt or contrary evidence exists.
                     If its session is current, the configured session key must be absent and the host lease held.
                     A missing key file does not establish that another host or programmatic signer lacks the key.
                     --operation <id> --config <gateway.json>
                     When the call may already have been sent, the command changes nothing and says where to look. After looking:
                     [--allow-possible-second-send]  permit one more send, for 15 minutes
                     [--provider-shows-no-call]      close the job as not sent, on your word
                     Exit code 0: the job is closed, or a permit is there. 2: neither.
                     4: a closure may be written, but not confirmed.
  relay-queue        List live waits, or storage-recovered waits with --recovered; inspect one operation in any state.
                     (--history <file> | --config <gateway.json>) [--operation <id>] [--after <cursor>] [--recovered]
  relay-cancel       Cancel a wait before dispatch starts.
                     --config <gateway.json> --operation <id> --command-id <id> --reason <identifier>
                     --operator-session <session> --operator-key <file>
  relay-reschedule   Set an absolute deadline, from one second to thirty days after now.
                     --config <gateway.json> --operation <id> --command-id <id> --expires-at <time>
                     --operator-session <session> --operator-key <file>
  relay-hold         Hold a wait while its deadline continues to run.
                     --config <gateway.json> --operation <id> --command-id <id> --reason <identifier>
                     --operator-session <session> --operator-key <file>
  relay-release      Release a held wait.
                     --config <gateway.json> --operation <id> --command-id <id> --reason <identifier>
                     --operator-session <session> --operator-key <file>
  help, --help, -h   This text.
  --version          The package version.

Every result is JSON. A refusal is {"status":"REFUSED","reason":<CODE>,"detail":<why>} on stderr with exit code 2.
A revocation that is recorded but whose pin attestation failed is {"status":"WRITTEN_UNATTESTED",...} with exit code 4:
run \`irontrellis repin\` once the owner's signer works.
A revocation that is recorded and then found a problem (rollback or tamper evidence) is {"status":"COMMITTED_WITH_FINDING",...}
with exit code 4: do not revoke again; run \`irontrellis verify\` and treat the finding as a security event.
A reconciliation that was appended but whose post-write settlement failed is {"status":"WRITTEN_PENDING",...} with exit code 4:
retain its stop marker and inspect the history before another action.
A reconciliation whose append could not be confirmed is {"status":"WRITE_UNCONFIRMED",...} with exit code 4:
retain the stop and inspect the history before retrying.
Relay commands print one JSON object on stdout, including refusals (exit 2), committed findings and unknown writes (exit 4).
Use the same --command-id only to repeat the same command; choose a new id for a new decision.
--expires-at is RFC 3339 with an offset, for example 2026-11-12T09:00:00Z.
`;

type Options = OpsOptions;
const usage = (detail: string): never => { throw new GatewayError("USAGE", false, detail); };
const FLAGS = OPS_FLAGS;

/** These work on the paths as given, so a path beside --config must be the one gateway.json names: otherwise the owner would change
 * or copy another case than the one named. (inspect compares them itself; the commands that take only --config refuse a path.) */
const WORKS_ON_PATHS: ReadonlySet<string> = new Set(["revoke", "snapshot", "recover-dead-host"]);
const physical = (path: string): string => { try { return realpathSync(path); } catch { return resolve(path); } };
function sameCase(flag: string, field: string, given: string | undefined, configured: string | undefined): void {
  if (given !== undefined && configured !== undefined && physical(given) !== physical(configured))
    throw withFields(new GatewayError("USAGE", false, `${flag} names another case than --config: "path" is what ${flag} gives, "target" is the ${field} of gateway.json. Give one of the two`), { path: given, target: configured });
}
function parse(command: string, args: readonly string[], loadMetadata = true): Options {
  const parsed = parseOpsValued(args);
  if (!parsed.ok) return usage(parsed.detail);
  const options: Options = parsed.options;
  if (loadMetadata && options.config !== undefined) {
    const config = explained("gateway.json:", () => readGatewayConfig(options.config!));
    if (WORKS_ON_PATHS.has(command)) { sameCase("--history", "historyFile", options.historyFile, config.historyFile); sameCase("--storage", "storage", options.storage, config.storage); }
    options.historyFile ??= config.historyFile;
    if (config.storage !== undefined) options.storage ??= config.storage;
  }
  return options;
}
/** The switches (ops-argv.ts), a USAGE refusal when they do not parse. */
function splitSwitches(command: string, args: readonly string[]): Readonly<{ valued: string[]; switches: ReadonlySet<string> }> {
  const split = splitOpsSwitches(command, args);
  if (!split.ok) return usage(split.detail);
  return split;
}
const NO_RECORDS_STEP = "Check the history itself with irontrellis --history <file> verify (historyFile in gateway.json is the file). To back the case up, stop the gateway and copy the history, gateway.json and the files beside the history except the key files; keep those apart (docs/OPERATOR.md, Backups). Key files have owner-key or owner-next-key in the name or end in .key, and a folder ending in .sessions holds more of them.";
const need = (options: Options, keys: readonly (keyof Options)[]): void => {
  const flag = (key: keyof Options): string => Object.keys(FLAGS).find((f) => FLAGS[f] === key)!;
  // A case that create made without --record-calls: gateway.json was read and names no record directory.
  if (keys.includes("storage") && options.config !== undefined && options.storage === undefined)
    throw withOperatorStep(new GatewayError("USAGE", false, "this case keeps no call records: gateway.json names no storage directory, so this command has nothing to work on"), NO_RECORDS_STEP);
  for (const key of keys) if (options[key] === undefined) usage(`missing ${flag(key)}${key === "historyFile" || key === "storage" ? " (or --config <gateway.json>)" : ""}`);
};

/** Relay deadlines are absolute instants. Date.parse alone accepts and normalizes non-RFC3339 inputs. */
function relayDeadline(text: string): number {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|([+-])(\d{2}):(\d{2}))$/i.exec(text);
  if (match === null) return usage("--expires-at needs an RFC 3339 time with an offset");
  const year = Number(match[1]), month = Number(match[2]), day = Number(match[3]);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  if (days === undefined || day < 1 || day > days || Number(match[4]) > 23 || Number(match[5]) > 59 || Number(match[6]) > 59 ||
      (match[7] !== undefined && (Number(match[8]) > 23 || Number(match[9]) > 59)))
    usage("--expires-at needs a valid RFC 3339 time with an offset");
  const value = Date.parse(text);
  if (!Number.isSafeInteger(value) || value < 0) usage("--expires-at is outside the supported time range");
  return value;
}
const only = (options: Options, keys: readonly (keyof Options)[]): void => {
  for (const key of Object.keys(options)) if (!keys.some((allowed) => allowed === key))
    usage(`${Object.keys(FLAGS).find((flag) => FLAGS[flag] === key)} is not an option for this command`);
};
const relayExit = (result: Readonly<{ status: string }>): void => {
  if (result.status === "REFUSED" || result.status === "HALTED") process.exitCode = 2;
  else if (result.status === "COMMITTED_WITH_FINDING" || result.status === "WRITE_UNCONFIRMED") process.exitCode = 4;
};

/** The results of reconcile-fenced that settle something: the job is closed, or the owner's permit is there. Any other result: exit code 2. */
const RECONCILED: ReadonlySet<string> = new Set(["NOT_DISPATCHED_AUTHORITY_LAPSED", "RECOVERY_PERMIT_ISSUED", "RECOVERY_PERMIT_RENEWED", "AMBIGUOUS_STOP_CLEARED"]);

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  if (command === "--version" && rest.length === 0) {
    const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    process.stdout.write(`irontrellis-mcp-ops ${version}\n`);
    return;
  }
  const first = command === "help" || command === "--help" || command === "-h";
  if (command === undefined || first || rest.some((a) => a === "--help" || a === "-h")) {
    // Beside another argument it may be a value that a script passes on, and exit 0 would read as the command's own answer.
    if (rest.length > (first ? 0 : 1)) usage("--help stands alone or directly after the command");
    process.stdout.write(USAGE);
    if (command === undefined) process.exitCode = 2;
    return;
  }
  const { valued, switches } = splitSwitches(command, rest);
  const relayCommand = command.startsWith("relay-");
  const options = parse(command, valued, !relayCommand);
  namedInputs = { ...(options.historyFile === undefined ? {} : { historyFile: options.historyFile }), ...(options.storage === undefined ? {} : { storage: options.storage }),
    ...(options.config === undefined ? {} : { config: options.config }), ...(options.directory === undefined ? {} : { directory: options.directory }) };
  if (!relayCommand) only(options, ["historyFile", "storage", "directory", "authority", "config", "operation", ...(command === "recover-dead-host" ? ["lock" as const] : [])]);
  let result: unknown;
  switch (command) {
    case "relay-queue": {
      only(options, ["historyFile", "config", "operation", "after"]);
      if ((options.config === undefined) === (options.historyFile === undefined)) usage("relay-queue needs exactly one of --history or --config");
      const location = options.config === undefined ? { historyFile: options.historyFile! } : { configFile: options.config };
      const queue = await relayQueue(location, { ...(options.operation === undefined ? {} : { operation: options.operation }),
        ...(options.after === undefined ? {} : { after: options.after }), ...(switches.has("--recovered") ? { recovered: true } : {}) });
      result = queue;
      if (queue.health === "HALTED") process.exitCode = 2;
      break;
    }
    case "relay-cancel": case "relay-hold": case "relay-release": case "relay-reschedule": {
      const reschedule = command === "relay-reschedule";
      only(options, ["config", "operation", "commandId", "operatorSession", "operatorKey", reschedule ? "expiresAt" : "reason"]);
      need(options, ["config", "operation", "commandId", "operatorSession", "operatorKey", reschedule ? "expiresAt" : "reason"]);
      const input = { configFile: options.config!, operationId: options.operation!, commandId: options.commandId!,
        operatorSession: options.operatorSession!, operatorKey: options.operatorKey! };
      const recorded = command === "relay-cancel" ? await relayCancel({ ...input, reason: options.reason! })
        : command === "relay-hold" ? await relayHold({ ...input, reason: options.reason! })
        : command === "relay-release" ? await relayRelease({ ...input, reason: options.reason! })
        : await relayReschedule({ ...input, expiresAt: relayDeadline(options.expiresAt!) });
      result = recorded; relayExit(recorded); break;
    }
    case "inspect": need(options, ["historyFile", "storage"]); result = inspectCaseWithOwnedFacts({ historyFile: options.historyFile!, storage: options.storage!, ...(options.config === undefined ? {} : { configFile: options.config }) }); break;
    case "revoke": need(options, ["historyFile", "authority"]);
      // A revocation whose pin attestation failed is recorded: an answer on stdout with exit 4 (the irontrellis CLI's code), not a refusal.
      result = await revokeAuthority({ historyFile: options.historyFile!, authority: options.authority! }).catch((error: unknown) => {
        const code = codeOf(error);
        // CHECKPOINT-OUTCOME-01: COMMITTED_WITH_FINDING is recorded too (and a finding after it needs attention): exit 4, never a refusal.
        if (code !== "WRITTEN_UNATTESTED" && code !== "COMMITTED_WITH_FINDING") throw error;
        process.exitCode = 4;
        // H3 (FABLE-REVIEW-01): a recorded revocation with a finding names the finding's code as its reason (keys added only):
        // the flush's own (GatewayError reason) or Core's (detail.finding.code). A value that is not a closed token is not shown.
        const finding = code === "COMMITTED_WITH_FINDING" ? (error instanceof GatewayError ? error.reason : (error as { detail?: { finding?: { code?: unknown } } }).detail?.finding?.code) : undefined;
        return { status: code, authorityId: options.authority!, written: true, ...(typeof finding === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(finding) ? { reason: finding } : {}), detail: describeError(error) };
      });
      break;
    case "snapshot": { need(options, ["historyFile", "storage", "directory"]);
      const attempt = await attemptSnapshotCaseAwaited({ historyFile: options.historyFile!, storage: options.storage!, directory: options.directory!, ...(options.config === undefined ? {} : { configFile: options.config }) });
      if (!attempt.ok) { snapshotDiagnostic = attempt.diagnostic; throw attempt.error; }
      snapshotCompleted = true; result = attempt.value; break;
    }
    case "verify": need(options, ["directory"]); result = verifySnapshot(options.directory!); break;
    case "recover-dead-host": need(options, ["storage"]); if (options.lock !== undefined && !switches.has("--confirm-all-stopped")) usage("--lock goes with --confirm-all-stopped");
      result = recoverDeadHost(options.storage!, { ...(switches.has("--confirm-all-stopped") ? { confirmAllStopped: true } : {}), ...(options.lock === undefined ? {} : { lock: options.lock }) }); break;
    case "recover-storage": need(options, ["config"]);
      if (rest.includes("--history") || rest.includes("--storage")) usage("recover-storage takes its history and storage only from --config");
      result = await recoverAttemptStorage(options.config!, { ...(switches.has("--new") ? { new: true } : {}), ...(switches.has("--rebind") ? { rebind: true } : {}) });
      // Design 02 §2.5: written but not yet published is a committed write that needs attention: exit 4, never a refusal.
      if ((result as { status?: unknown }).status === "COMMITTED") process.exitCode = 4;
      break;
    case "pack": need(options, ["config"]);
      if (rest.includes("--history") || rest.includes("--storage")) usage("pack takes its history and storage only from --config");
      result = await packCase(options.config!);
      break;
    case "reconcile-fenced": need(options, ["config", "operation"]);
      if (rest.includes("--history") || rest.includes("--storage")) usage("reconcile-fenced takes its history and storage only from --config");
      result = await reconcileFencedAdmission({ configFile: options.config!, operationId: options.operation!,
        ...(switches.has(OWNER_WORDS.permit) ? { allowPossibleSecondSend: true } : {}), ...(switches.has(OWNER_WORDS.close) ? { providerShowsNoCall: true } : {}) },
        (historyFile, act) => { if (!recordBeforeOwnerAct(act, options.operation!, historyFile)) throw withOwnerSteps(new GatewayError("STORAGE_UNAVAILABLE", false, act === "permit" ? NO_LINE_NO_PERMIT : NO_LINE_NO_CLOSURE), wayOutWithoutLine(historyFile)); }).then((answer) => {
        if (!RECONCILED.has(answer.status)) process.exitCode = 2;
        return answer;
      }).catch((error: unknown) => {
        const code = codeOf(error);
        if (code !== "WRITTEN_PENDING" && code !== "WRITE_UNCONFIRMED") throw error;
        process.exitCode = 4;
        return { status: code, operationId: options.operation!, written: code === "WRITTEN_PENDING" ? true : "UNKNOWN", detail: describeError(error) };
      });
      result = { ...(result as object), ...recordOwnerWord(switches, result, options.operation!, () => readGatewayConfig(options.config!).historyFile) };
      break;
    default: usage(`unknown command ${JSON.stringify(command.slice(0, 64))}`);
  }
  // MR-218 item 1: a cleanup pass that stopped at its cap is reported in the output and on stderr, with its next step.
  const notices = workCleanupNotices();
  if (notices.length > 0) {
    writeWorkCleanupNotices(process.stderr, notices);
    if (result !== null && typeof result === "object" && !Array.isArray(result)) result = { ...(result as object), notices };
  }
  if (snapshotCompleted) await writeSnapshotOutput(process.stdout, JSON.stringify(result, null, 2) + "\n");
  else process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  // f25 P2: a relay command's own refused result (REFUSED, HALTED) leaves one operator-record line once it is written.
  // Every other command's success leaves no line and makes no f25 file call (test 45).
  if (relayCommand) recordRelayResult(command, result, options.historyFile);
}

try {
  await main();
} catch (error) {
  // f22 step 1: the output step is ops-refusal-output.ts (moved unchanged), so a test runs the same code.
  await writeOpsRefusal(error, { command: process.argv[2], usage: USAGE, snapshotDiagnostic, snapshotCompleted, ...(namedInputs === undefined ? {} : { inputs: namedInputs }),
    stdout: process.stdout, stderr: process.stderr, setExitCode: (code) => { process.exitCode = code; } });
  writeWorkCleanupNotices(process.stderr, workCleanupNotices());
}
