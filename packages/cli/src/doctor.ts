/**
 * `irontrellis doctor [history] [--json] [--as-agent] [--offline] [--hook-config <file>]`: a read-only custody and
 * deployment audit (docs/CUSTODY.md §11). Each finding is `{ level: OK | WARN | FAIL, code, message, fix }`; the exit
 * status is 0 without a FAIL, 1 with one, 2 on a usage error and 3 when only the history audit was skipped.
 *
 * Doctor never signs, never writes and never contacts a signer in a way a person would have to approve: for an
 * ssh-agent it only LISTS identities; for Vault it only READS the key (`GET <mount>/keys/<key>`); a command signer is
 * never started ("not checked"). Remote witnesses get two read-only requests each, one after the other: who the witness is
 * (`GET /v1/witness`) and the head it holds (`GET /v1/histories/<id>`). Each may take up to 5 s, so one slow witness can
 * hold the report for 10 s. `--offline` skips every network and socket contact.
 *
 * `--as-agent` is for running doctor as the OS user the agent runs as (`sudo -u agent irontrellis doctor …`): what
 * that user can read or use becomes a FAIL (key material it can read, a Vault token it has) or a WARN (an ssh-agent
 * or command signer it can reach, which may still ask a person for each use).
 */
import { spawnSync } from "node:child_process";
import { accessSync, constants, existsSync, lstatSync, readdirSync, readlinkSync, realpathSync, statSync, type BigIntStats, type Stats } from "node:fs";
import { readRegularFileSync } from "@ramex-labs/irontrellis/platform";
import { installOwner, legacyHookIdCount, uncountedLimits, UNCOUNTED_FIX } from "@ramex-labs/irontrellis/internal-operator";
import { refusalBucketStatus } from "@ramex-labs/irontrellis/runtime";
import { homedir, hostname, userInfo } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, resolve, win32 } from "node:path";
import {
  HISTORY_FILE_LIMITS, TRELLIS2_FORMAT, windowsDoctorFindings, TRELLIS_FORMAT, agentSocketPath, checkVaultKey, isLoopbackHost, listAgentIdentities, nextOwnerKeyPathFor,
  openHistoryStore, ownerKeyPathFor, ownerKeyStatusOf, pendingNextOwnerKeyPathFor, pendingOwnerKeyPathFor, pendingRotationPathFor, refusalSpoolPathFor, remoteWitness, retiredOwnerKeyFilesFor, retiredOwnerKeyFilesForStrict, signerBackend, spooledRefusalCount,
  pendingRateCounts, rateCountPendingPathFor, acceptsRateCounts, rateCountOverflow,
  vaultCaFile, vaultTokenSource, inspectKeyFile, ownerKeysAt, ownerKeyDigest, canonicalPath,
  type OwnerKeyReference, type ReplayState, type SignerSpec,
  posixFolderAuthority, capacityOf, boundRegistrationOf, minimumWitnessPolicy,
} from "@ramex-labs/irontrellis";
import { UsageError, flag, str, type OptionSpec, type Parsed } from "./args.ts";
import { CliError, accessDenied, unmetWitnessMinimum, type Global } from "./history.ts";
import { loadBriefingCommands } from "./history.ts";
import { CLOCK_AHEAD_STEP, dateOf } from "./messages.ts";
import { recoveryWarning } from "./upgrade-notice.ts";
import { nextKeyInPlace } from "./messages.ts";
import { checkHookLoad, type HookLoad } from "./hook-load.ts";
import { accountPlatform, applyRestoreAdvice, auditCommand, type ProjectCheck, hookAccountFindings, originalPolicy, siblingPolicies, upgrade } from "./hook-approvals.ts";
import { dispositionsSummary } from "./overrides.ts";
import { dim, quotedShellWord, type Lines, type Style } from "./output.ts";

/**
 * NOT_CHECKED: a thing doctor never looks at on this system. The summary counts it neither as OK nor as WARN, and it changes
 * no exit status. What only this run could not look at (--offline, no answer) is a WARN.
 */
export type Level = "OK" | "WARN" | "FAIL" | "NOT_CHECKED";
export type Finding = Readonly<{ level: Level; area: string; code: string; message: string; fix: string | null }>;

/** docs/OPERATOR.md §5: plan a successor history at about 500,000 events or 500 MiB. */
export const SUCCESSOR_EVENTS = 500_000;
export const SUCCESSOR_BYTES = 500 * 1024 * 1024;
const SOCKET_TIMEOUT_MS = 5_000;

type Env = Readonly<Record<string, string | undefined>>;
const finding = (area: string, level: Level, code: string, message: string, fix: string | null = null): Finding => Object.freeze({ level, area, code, message, fix });

/** What a Codex config.toml says about hooks (`[features] hooks` or `codex_hooks`; the last wins), as irontrellis-hook reads it. */
function codexHooksSetting(text: string): boolean | undefined {
  let table = "", value: boolean | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s#.*$|^#.*$/, "").trim();
    const header = /^\[\s*([^\]]+?)\s*\]$/.exec(line);
    if (header !== null) { table = header[1]!.replace(/\s+/g, ""); continue; }
    const kv = /^([A-Za-z0-9_.-]+)\s*=\s*(true|false)$/.exec(line);
    if (kv === null) continue;
    const key = table === "" ? kv[1]! : `${table}.${kv[1]}`;
    if (key === "features.hooks" || key === "features.codex_hooks") value = kv[2] === "true";
  }
  return value;
}

// ---------------------------------------------------------------- pure checks (unit-tested directly)

const pidRunning = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch (error) { return (error as { code?: string }).code === "EPERM"; } };

/**
 * The disposition log's lock files found beside `log`: the lock (`<log>.lock`), its take-over guard (`<log>.lock.reclaim`) and
 * that guard's own guard (`<log>.lock.reclaim.reclaim`). Each names the writer that holds it. A writer that is running holds it
 * while it writes, or keeps it when it could not remove it after its work (that command said so; it then stays until that process
 * ends), and other writers of the log wait for it, then are refused. One left by a writer that has ended (this host, no such pid)
 * is taken over by the next writer, except the guard's own guard, which is removed by hand. Read only: nothing is removed;
 * `running` only asks whether a pid exists (signal 0).
 */
export function dispositionLockFindings(log: string, running: (pid: number) => boolean = pidRunning, host: string = hostname()): readonly Finding[] {
  const out: Finding[] = [];
  const files = [[`${log}.lock`, "lock", true], [`${log}.lock.reclaim`, "take-over guard", true], [`${log}.lock.reclaim.reclaim`, "take-over guard's own guard", false]] as const;
  const byHand = (path: string): string => `check that no IronTrellis command uses ${log}, then remove ${path}`;
  for (const [path, what, takenOver] of files) {
    let text: string;
    try { text = readRegularFileSync(path, "utf8"); } catch (error) {
      const code = (error as { code?: string }).code;
      if (code === "ENOENT") continue;
      out.push(finding("history", "WARN", "DISPOSITION_LOCK_UNREADABLE", `the disposition log's ${what} ${path} is there but cannot be read (${code ?? "not a regular file"}): writers of ${log} wait for it and are refused; it is never taken over`, byHand(path)));
      continue;
    }
    let holder: { pid?: unknown; hostname?: unknown; createdAt?: unknown } | undefined;
    try { const v: unknown = JSON.parse(text); holder = v !== null && typeof v === "object" ? v as typeof holder : undefined; } catch { holder = undefined; }
    const pid = holder?.pid;
    if (holder === undefined || typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0 || typeof holder.hostname !== "string") {
      out.push(finding("history", "WARN", "DISPOSITION_LOCK_UNREADABLE", `the disposition log's ${what} ${path} names no holder this command can read: writers of ${log} wait for it and are refused; it is never taken over`, byHand(path)));
      continue;
    }
    const since = typeof holder.createdAt === "number" ? ` since ${new Date(holder.createdAt).toISOString()}` : "";
    if (holder.hostname !== host) {
      out.push(finding("history", "WARN", "DISPOSITION_LOCK_HELD", `the disposition log's ${what} ${path} is held by pid ${pid} on host ${holder.hostname}${since}: it is never taken over from this host, so writers here wait for it and are refused until it goes`,
        `check that pid ${pid} on ${holder.hostname} has ended or no longer uses ${log}, then remove ${path}`));
    } else if (running(pid)) {
      out.push(finding("history", "WARN", "DISPOSITION_LOCK_HELD", `the disposition log's ${what} ${path} is held by pid ${pid} on this host${since}, a process that is running: a command writing to ${log} now, or one that could not remove it after its work (it stays until that process ends). Other writers of the log wait for it and are refused meanwhile`,
        `let that command finish; if pid ${pid} is not an IronTrellis command, ${byHand(path)}`));
    } else {
      out.push(finding("history", "WARN", "DISPOSITION_LOCK_LEFT", `the disposition log's ${what} ${path} was left by pid ${pid}, which has ended${since}: ${what === "lock" ? "the next writer of the log takes it over" : takenOver ? "a writer that must take over a lock left by an ended writer removes it first" : "writers that meet a lock and guard left by ended writers are refused until it is removed"}`,
        takenOver ? "nothing to do: the next override or repair on this log takes it over" : `check that no IronTrellis command uses ${log}, then remove ${log}.lock.reclaim and ${path}`));
    }
  }
  return out;
}

/** The system requirements file a Codex administrator writes (codex-rs config/src/loader/mod.rs:730-731, Codex 0.163.0; POSIX). */
export const CODEX_SYSTEM_REQUIREMENTS = "/etc/codex/requirements.toml";
/**
 * Whether an administrator pins Codex's hooks on: `[features] hooks = true` (or the older `codex_hooks`) in the system
 * requirements file, which Codex enforces over every user's and project's config (core/src/config/managed_features.rs).
 * Without the pin, a config with hooks = false turns every hook off; the guard refuses an agent's own edits of those files,
 * but the same OS user can still change them outside the agent (docs/SECURITY.md §2). `text` is the file's content, or
 * undefined when it does not exist.
 */
export function codexPinFindings(area: string, text: string | undefined, file: string = CODEX_SYSTEM_REQUIREMENTS): readonly Finding[] {
  const pinned = text === undefined ? undefined : codexHooksSetting(text);
  if (pinned === true) return [finding(area, "OK", "CODEX_HOOKS_PINNED", `${file} pins [features] hooks = true: no user or project config can turn the Codex hooks off`)];
  if (pinned === false) return [finding(area, "WARN", "CODEX_HOOKS_PINNED_OFF", `${file} pins [features] hooks = false: Codex runs no hooks for any user, so the Codex hooks guard nothing`, `an administrator sets hooks = true under [features] in ${file}`)];
  return [finding(area, "WARN", "CODEX_HOOKS_NOT_PINNED", `${text === undefined ? `${file} does not exist` : `${file} does not pin [features] hooks`}: a Codex config with hooks = false can still turn the Codex hooks off`,
    `an administrator can pin them on for every user: in ${file}, a [features] table with hooks = true`)];
}

/** The state records of a format-2 history (core CapacityReport): held now, where new work stops, the hard limit, and the limit the owner declared at the genesis. */
export type RecordSize = Readonly<{ count: number; reserve: number; limit: number; declared?: number | null }>;
/**
 * History size against the hard limits (the file and, in format 2, the state records) and the successor-history guideline.
 * One event can add several state records, so their limit can come before the file's: a FAIL in its last tenth, advice from half.
 * A limit that the owner declared counts when new work stops there first: it can never be raised.
 */
export function sizeFindings(bytes: number, events: number, format: string, records?: RecordSize): readonly Finding[] {
  const limit = (HISTORY_FILE_LIMITS as Readonly<Record<string, number>>)[format] ?? HISTORY_FILE_LIMITS[TRELLIS_FORMAT];
  const mib = (n: number): string => `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  const successor = "plan a successor history (docs/OPERATOR.md §5): stop every gateway, hook and agent of this one, irontrellis init a new history, compare the two histories, carry over the agents and root permissions first, then the prohibitions, then every other limit and what remains of the budgets, and only then let anything act; keep this one as a read-only archive";
  if (bytes >= limit * 0.9) {
    return [finding("history", "FAIL", "HISTORY_NEAR_FILE_LIMIT", `${mib(bytes)} of the ${mib(limit)} hard limit for ${format}: writes stop with HISTORY_FILE_LIMIT at the limit`, successor)];
  }
  if (records !== undefined && records.count >= records.limit * 0.9) {
    return [finding("history", "FAIL", "HISTORY_NEAR_RECORD_LIMIT", `${records.count} of at most ${records.limit} state records: new jobs, refusal records and the outcome of a job already under way stop with CAPACITY_RESERVED after ${records.reserve}, and every write, a revocation too, with CAPACITY_EXCEEDED at the limit`, successor)];
  }
  const declared = records?.declared != null && records.declared < records.reserve ? records.declared : undefined;
  if (records !== undefined && declared !== undefined && records.count >= declared * 0.9) {
    return [finding("history", "FAIL", "HISTORY_NEAR_RECORD_LIMIT", `${records.count} of at most ${declared} state records, the limit declared when this history was created (it can't be raised): new jobs, refusal records and the outcome of a job already under way stop with CAPACITY_EXCEEDED when they would go past it; the owner's own changes, a revocation too, still pass`, successor)];
  }
  const legacyGuide = format === "continuity-event/0.2" ? limit / 2 : SUCCESSOR_BYTES;
  if (events >= SUCCESSOR_EVENTS || bytes >= legacyGuide) {
    return [finding("history", "WARN", "HISTORY_SUCCESSOR_ADVISED", `${events} events, ${mib(bytes)}: past the successor guideline (about ${SUCCESSOR_EVENTS} events or ${mib(legacyGuide)}); opening and verifying grow with the history`, successor)];
  }
  if (records !== undefined && records.count >= (declared ?? records.limit) / 2) {
    return [finding("history", "WARN", "HISTORY_SUCCESSOR_ADVISED", `${records.count} state records in ${events} events: past half of ${declared === undefined ? `the hard limit of ${records.limit} state records` : `the limit of ${declared} state records declared when this history was created`}`, successor)];
  }
  return [finding("history", "OK", "HISTORY_SIZE", `${events} events, ${mib(bytes)} (successor guideline: about ${SUCCESSOR_EVENTS} events or ${mib(legacyGuide)}; hard limit ${mib(limit)})`)];
}

/**
 * Windows: the PowerShell commands that protect the folder of a history (a new file takes the folder's access list; a list set on
 * one key file stays behind when the key changes). The entries come first and the inherited ones go only when that worked, so a
 * refused step leaves the folder as it was. The system and administrators keep access, as in the folders Core restricts itself.
 * Without a history, or with one at the top of a disk (never restricted as a whole), the commands name no path. The check and what is
 * lost stand before each command. Key files are named one by one, only those of this history that exist: never by a "*", which
 * would also take in files whose names only begin alike.
 */
function windowsFolderFix(history: string | undefined): string {
  const parent = history === undefined ? undefined : win32.dirname(history), own = parent !== undefined && win32.dirname(parent) !== parent;
  const folder = own ? quotedShellWord(parent, "win32") : "<folder of the history>";
  const files = history === undefined ? [] : [ownerKeyPathFor(history), nextOwnerKeyPathFor(history)].filter((path) => { try { return lstatSync(path).isFile(); } catch { return false; } }).map((path) => quotedShellWord(path, "win32"));
  return `in PowerShell: use a dedicated folder for the history, protected before keys are made. If a signer will hold the owner key, it must be inside the profile folder of the account that signs: Windows accepts a key reference only there. Check its access list first: icacls ${folder}. The next step grants this account, SYSTEM and administrators access. Check for unwanted explicit entries separately. An account that only inherited its access to the folder or to any file in it loses it. icacls ${folder} /grant:r "$(whoami):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'; if ($?) { icacls ${folder} /inheritance:r }. `
    + "A new key file takes the folder's list, also at every key change; a list set on one key file is not carried over. "
    + (files.length === 0 ? "" : `Review each existing key file separately before changing its permissions: ${files.map((path) => `icacls ${path}`).join("; ")}. Entries without (I) were set on that file itself; to replace them with the folder's list, add /reset to that command. `)
    + `Run the agent as another account (docs/CUSTODY.md §8)`;
}

/** Platform notes: mode checks are off on Windows (ACLs decide), root reads everything. */
export function platformFindings(platform: NodeJS.Platform, uid: number | undefined, history?: string): readonly Finding[] {
  if (platform === "win32") {
    return [finding("platform", "WARN", "PLATFORM_WIN32_MODES_OFF",
      "Windows: the 0600 mode and owner-uid checks on key files and references are off (POSIX modes do not exist there); NTFS ACLs alone decide who can read the owner key",
      windowsFolderFix(history))];
  }
  const out: Finding[] = [finding("platform", "OK", "PLATFORM_POSIX", `${platform}: key files and references must be mode 0600 and owned by the user that runs IronTrellis (checked on every load)`)];
  if (uid === 0) {
    out.push(finding("platform", "WARN", "RUNNING_AS_ROOT", "running as root: root can read every key file and reach every signer socket, so the user separation below says nothing about root",
      "run IronTrellis as the owner's own OS user, and never run the agent as root"));
  }
  return out;
}

// ---------------------------------------------------------------- helpers

const readable = (path: string): boolean => { try { accessSync(path, constants.R_OK); return true; } catch { return false; } };
const executable = (path: string): boolean => { try { accessSync(path, constants.X_OK); return true; } catch { return false; } };
const who = (): string => {
  let name = "this user";
  try { name = userInfo().username; } catch { /* no passwd entry */ }
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  return uid === undefined ? name : `${name} (uid ${uid})`;
};
/**
 * What a key file holds, read ONLY through the core loaders' checks (no symbolic link; POSIX: 0600, and a reference
 * owned by this user): a signer named by a file the loaders would refuse is never contacted and its token or CA file
 * never read. `unreadable`: this OS user cannot open it (the point, judged as the agent's user).
 */
type KeyFileView = Readonly<{ path: string; state: "material" | "reference" | "unreadable" | "refused"; reference?: OwnerKeyReference; why?: string; rawMaterial?: boolean }>;
function inspectKey(path: string, kind: "owner" | "next"): KeyFileView {
  try {
    const { reference } = inspectKeyFile(path, kind);
    return reference === undefined ? { path, state: "material" } : { path, state: "reference", reference };
  } catch (error) {
    const cause = (error as { detail?: { cause?: unknown } }).detail?.cause;
    if (cause === "EACCES" || cause === "EPERM" || !readable(path)) return { path, state: "unreadable" };
    // Refused (a loose mode, a foreign owner, a link, a malformed file): does it hold key material anyway (for KEY_FILE_MODE)?
    let rawMaterial = false;
    try { rawMaterial = typeof (JSON.parse(readRegularFileSync(path, "utf8")) as { privateKey?: unknown }).privateKey === "string"; } catch { /* not JSON */ }
    return { path, state: "refused", why: error instanceof Error ? error.message : String(error), rawMaterial };
  }
}
/** The way out when the owner key's place holds a next-key file or reference (W7-1), or undefined. */
const nextKeyInPlaceFix = (path: string): string | undefined => {
  try { inspectKeyFile(path, "owner"); return undefined; } catch (error) { return nextKeyInPlace((error as { detail?: unknown }).detail)?.step; }
};
const loadedReference = (path: string, kind: "owner" | "next"): OwnerKeyReference | undefined => (existsSync(path) ? inspectKey(path, kind).reference : undefined);
const looseMode = (path: string): boolean => {
  if (process.platform === "win32") return false;
  try { return (statSync(path).mode & 0o077) !== 0; } catch { return false; }
};

// ---------------------------------------------------------------- signer reachability (non-signing)

const SEPARATE_USER = "run the agent as another OS user than the owner (docs/CUSTODY.md §8: sudo -u agent, a service account, or another Windows account), so it cannot read the owner's files or use the owner's signer";

async function signerFindings(role: string, ref: OwnerKeyReference, asAgent: boolean, offline: boolean, env: Env): Promise<Finding[]> {
  const spec: SignerSpec = ref.signer;
  const area = "signer";
  const backend = signerBackend(spec.kind);
  // MR-493: doctor (owner-run; the hook refuses it to the agent) names the signer in full, on purpose.
  const what = `${role} key ${ref.keyId} (${backend?.ownerDescription?.(spec) ?? backend?.describe(spec) ?? spec.kind})`;
  if (offline) return [finding(area, "WARN", "SIGNER_NOT_CHECKED", `${what}: not checked (--offline)`, "run without --offline")];
  if (spec.kind === "ssh-agent") {
    const socket = agentSocketPath(spec, env);
    if (socket === undefined) {
      return [asAgent ? finding(area, "OK", "SIGNER_NOT_REACHABLE", `${what}: no ssh-agent socket for this user (SSH_AUTH_SOCK is not set and the reference names none)`)
        : finding(area, "WARN", "SIGNER_UNREACHABLE", `${what}: no ssh-agent socket here (SSH_AUTH_SOCK is not set and the reference names none): owner writes fail until one is`, "start the agent (or 1Password / gpg-agent) and export SSH_AUTH_SOCK, or name the socket in the reference if its path stays the same after a new login")];
    }
    let keys;
    try { keys = await listAgentIdentities({ socket, timeoutMs: SOCKET_TIMEOUT_MS }); } catch (error) {
      const why = error instanceof Error ? error.message : String(error);
      return [asAgent ? finding(area, "OK", "SIGNER_NOT_REACHABLE", `${what}: this user cannot reach the ssh-agent at ${socket} (${why})`)
        : finding(area, "WARN", "SIGNER_UNREACHABLE", `${what}: the ssh-agent at ${socket} cannot be reached (${why}); owner writes fail until it can`, "start the agent, or fix the socket path in the reference / SSH_AUTH_SOCK")];
    }
    const held = keys.some((k) => k.type === "ssh-ed25519" && k.publicKey !== undefined && `0x${k.publicKey.toString("hex")}` === ref.publicKey);
    if (!held) {
      return [asAgent ? finding(area, "OK", "SIGNER_KEY_NOT_LISTED", `${what}: the ssh-agent at ${socket} that this user reaches does not list the key`)
        : finding(area, "WARN", "SIGNER_KEY_NOT_LISTED", `${what}: the ssh-agent at ${socket} does not list the key (${keys.length} keys listed; nothing was signed): owner writes fail until it is added`, "ssh-add the key (or unlock it in 1Password / insert the card for gpg-agent); irontrellis signer list shows what the agent offers")];
    }
    return [asAgent ? finding(area, "FAIL", "SIGNER_USABLE_BY_THIS_USER", `${what}: this user can ask the ssh-agent at ${socket} to sign as the owner (it lists the key); an agent that asks a person for every use (1Password approval, ssh-add -c with an askpass) would still stop it, but doctor cannot confirm that`, SEPARATE_USER)
      : finding(area, "OK", "SIGNER_REACHABLE", `${what}: the ssh-agent at ${socket} lists the key (only listed; nothing was signed)`)];
  }
  if (spec.kind === "vault-transit") {
    const out: Finding[] = [];
    const source = vaultTokenSource(spec, env);
    if (source.path !== undefined && existsSync(source.path) && looseMode(source.path)) {
      out.push(finding(area, "WARN", "VAULT_TOKEN_FILE_LOOSE", `${what}: the Vault token file ${source.path} is readable by other users`, `chmod 600 ${source.path}`));
    }
    const ca = vaultCaFile(spec, env);
    if (ca !== undefined && !existsSync(ca)) out.push(finding(area, "WARN", "VAULT_CA_FILE_MISSING", `${what}: the CA file ${ca} does not exist`, "fix caFile in the reference (irontrellis signer ref --vault-ca-file … --key-id <the id owner status names>) or VAULT_CACERT"));
    if (asAgent && source.path !== undefined && existsSync(source.path) && readable(source.path)) {
      out.push(finding(area, "FAIL", "VAULT_TOKEN_READABLE", `${what}: this user can read the Vault token file ${source.path}`, `${SEPARATE_USER}; the token file must be readable by the owner only`));
    }
    if (asAgent && ca !== undefined && existsSync(ca)) {
      let writable = false;
      try { accessSync(ca, constants.W_OK); writable = true; } catch { /* not writable */ }
      // A CA bundle is public (reading it gives nothing); replacing it lets this user put itself between the owner and Vault.
      if (writable) out.push(finding(area, "FAIL", "VAULT_CA_FILE_WRITABLE", `${what}: this user can write the CA file ${ca}, and so make the owner's process trust a server it runs`, "make the CA file owned by root or the owner and not writable by the agent's user"));
    }
    const check = await checkVaultKey(spec, { keyId: ref.keyId, publicKey: ref.publicKey }, env);
    const tokenFrom = source.source === "VAULT_TOKEN" ? "VAULT_TOKEN in this environment" : `the token in ${source.path!}`;
    if (check.ok) {
      out.push(asAgent ? finding(area, "FAIL", "SIGNER_USABLE_BY_THIS_USER", `${what}: this user has a Vault token (${tokenFrom}) that reads the owner's Transit key; a token that can read it is normally one that can sign with it`, `${SEPARATE_USER}; give the agent's user no Vault token for this key (no VAULT_TOKEN in its environment, no readable ~/.vault-token or token file)`)
        : finding(area, "OK", "SIGNER_REACHABLE", `${what}: ${check.message} (key read with ${tokenFrom}; nothing was signed)`));
    } else if (check.code === "KEY_UNAVAILABLE") {
      out.push(finding(area, "FAIL", "SIGNER_KEY_UNAVAILABLE", `${what}: ${check.message}`, "point the reference at the right key and pinned version (irontrellis signer ref --signer vault-transit … --key-id <the id owner status names>), or restore the key in Vault; if it is gone for good, rotate with the next key (docs/CUSTODY.md §10)"));
    } else if (asAgent && check.reason === "PERMISSION_DENIED") {
      // A token whose policy grants sign but not read gets PERMISSION_DENIED on the key read: not proven unusable.
      out.push(finding(area, "WARN", "SIGNER_NOT_PROVEN_UNUSABLE", `${what}: this user has a Vault token (${tokenFrom}) that Vault refuses to read the key with; it may still be allowed to sign (a policy with update on sign/<key> only), and doctor never asks for a signature`, `${SEPARATE_USER}; give the agent's user no Vault token at all`));
    } else if (asAgent) {
      out.push(finding(area, "OK", "SIGNER_NOT_REACHABLE", `${what}: this user cannot use Vault for this key (${check.reason ?? "failed"}: ${check.message})`));
    } else {
      out.push(finding(area, "WARN", "SIGNER_UNREACHABLE", `${what}: ${check.message}`, check.reason === "NO_TOKEN" || check.reason === "PERMISSION_DENIED"
        ? "give the owner's process a token whose policy reads and signs with this key (vault login, VAULT_TOKEN, or tokenFile in the reference)"
        : "check the Vault address, its TLS CA (--vault-ca-file / VAULT_CACERT) and that it is unsealed"));
    }
    return out;
  }
  if (spec.kind === "command") {
    const program = (spec.argv as readonly string[])[0]!;
    if (!existsSync(program)) {
      return [finding(area, asAgent ? "OK" : "WARN", "SIGNER_PROGRAM_MISSING", `${what}: the program ${program} does not exist${asAgent ? " for this user" : "; owner writes fail until it does"}`, asAgent ? null : "install the signing program at that path, or fix the reference's argv")];
    }
    if (asAgent && executable(program)) {
      return [finding(area, "WARN", "SIGNER_USABLE_BY_THIS_USER", `${what}: this user can run ${program}; whether it signs without a person or a credential this user lacks depends on the program (not checked: it is only started to sign)`, SEPARATE_USER)];
    }
    return [finding(area, "NOT_CHECKED", "SIGNER_NOT_CHECKED", `${what}: not checked (a command signer is only started to sign)`, `irontrellis signer test --key ${role === "next" ? "next" : "current"} runs it once`)];
  }
  return [finding(area, "NOT_CHECKED", "SIGNER_NOT_CHECKED", `${what}: a host-registered signer kind; not checked`, "test it in the program that registers it")];
}

// ---------------------------------------------------------------- hooks

type HookView = Readonly<{ agentId?: unknown; path: string; history: string; project: string; askFallback: unknown; protocol?: unknown; sideEffecting?: unknown; readOnly?: unknown }>;
/**
 * MR-478 tracks the shell tools each host may report. See SHELL_TOOLS in packages/hooks/src/shell-words.ts.
 * The default policies in protocols/*.ts map them to run-shell. Older configurations can omit some tools,
 * so the host asks the user about those commands without an IronTrellis check.
 */
const HOST_SHELL_TOOLS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "claude-code": ["Bash", "PowerShell", "Monitor"], codex: ["Bash", "shell", "local_shell", "exec_command", "container.exec"], cursor: ["Shell", "shell"],
});
const policyCovers = (pattern: string, tool: string): boolean =>
  pattern.includes("*") ? new RegExp("^" + pattern.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$").test(tool) : pattern === tool;
/**
 * MR-478: the host's shell tools that the config's policy does not map to run-shell (empty when it cannot tell). MR-480: as the
 * hook maps a tool (hooks policy.ts mapTool): a read-only match comes first (not checked at all), then the FIRST side-effecting rule
 * that matches; the tool counts as covered only when that rule's action is run-shell.
 */
function unmappedShellTools(view: HookView): readonly string[] {
  const tools = typeof view.protocol === "string" ? HOST_SHELL_TOOLS[view.protocol] : undefined;
  if (tools === undefined || !Array.isArray(view.sideEffecting)) return [];
  const rules = view.sideEffecting.filter((r): r is { tool: string; action?: unknown } => r !== null && typeof r === "object" && typeof (r as { tool?: unknown }).tool === "string");
  const readOnly = Array.isArray(view.readOnly) ? view.readOnly.filter((p): p is string => typeof p === "string") : [];
  return tools.filter((tool) => readOnly.some((p) => policyCovers(p, tool)) || rules.find((r) => policyCovers(r.tool, tool))?.action !== "run-shell");
}

function nearestPolicies(): { files: string[]; unknown: string[] } {
  const unknown: string[] = [];
  for (let dir = process.cwd(); ; dir = dirname(dir)) {
    const files = [originalPolicy, ...siblingPolicies].map(name => join(dir, name)).filter(file => {
      try { return !!lstatSync(file, { throwIfNoEntry: false }); }
      catch { unknown.push(file); return false; }
    });
    if (files.length || unknown.length || dirname(dir) === dir) return { files, unknown };
  }
}

function findHookConfig(explicit: string | undefined, env: Env): string | undefined {
  if (explicit !== undefined) return resolve(explicit);
  if (env.IRONTRELLIS_HOOK_CONFIG !== undefined && env.IRONTRELLIS_HOOK_CONFIG !== "") return resolve(env.IRONTRELLIS_HOOK_CONFIG);
  if (accountPlatform) return nearestPolicies().files[0];
  for (let dir = process.cwd(); ; dir = dirname(dir)) {
    const candidate = join(dir, "irontrellis-hook.json");
    if (existsSync(candidate)) return candidate;
    if (dirname(dir) === dir) return undefined;
  }
}

/** Derive signer paths with the same rules as custodyOf in packages/hooks/src/custody-paths.ts. */
export function hookSignerPaths(ref: OwnerKeyReference | undefined, env: Env): string[] {
  const spec = ref?.signer;
  if (spec === undefined) return [];
  if (spec.kind === "ssh-agent") {
    const socket = typeof spec.socket === "string" ? spec.socket : env.SSH_AUTH_SOCK;
    return socket !== undefined && socket !== "" && isAbsolute(socket) ? [socket] : [];
  }
  if (spec.kind === "command") return (spec.argv as readonly string[]).filter((arg) => isAbsolute(arg));
  if (spec.kind === "vault-transit") {
    const out: string[] = [];
    const source = vaultTokenSource(spec, env);
    if (source.path !== undefined) out.push(source.path);
    if (typeof spec.caFile === "string") out.push(spec.caFile);
    return out;
  }
  return [];
}

/**
 * The installed timeouts in seconds, a copy of the Codex and Cursor rows of HOOK_TIMEOUTS (packages/hooks/bin/guard-events.mjs;
 * the CLI does not depend on the hooks package). The doctor's test compares the two.
 */
export const INSTALLED_TIMEOUTS = Object.freeze({
  codex: Object.freeze({ SessionStart: 30, PreToolUse: 120, Stop: 30, SessionEnd: 3 }),
  cursor: Object.freeze({ sessionStart: 30, beforeShellExecution: 30, beforeMCPExecution: 30, preToolUse: 30, stop: 30, sessionEnd: 10 }),
});
// Version evidence is diagnostic only. Neither a local client manifest nor
// the presence of a socket identifies a running build. The current guard
// supplies no bound build status. Do not issue a tool request to find out.
type GuardBuildEvidence = Readonly<{ kind: "absent" | "unknown" }>;

export function guardVersionFindings(evidence: GuardBuildEvidence): readonly Finding[] {
  if (evidence.kind === "absent") return [finding("hooks", "WARN", "HOOK_GUARD_ABSENT",
    "The guard client is configured, but the expected guard socket path is missing.",
    "Start the guard from the same installation as the client, or use the ordinary hook.")];
  const fix = "Restart it from the same installation as the client, or use the ordinary hook.";
  return [finding("hooks", "WARN", "HOOK_GUARD_VERSION_UNVERIFIED",
    "The running guard version could not be verified.", fix)];
}

/** Same socket precedence as the installed client. No socket contact,
 * including online. A relative name depends on the host's working directory. */
function guardBuildEvidence(env: Env): GuardBuildEvidence {
  const state = env.IRONTRELLIS_HOME || join(env.HOME || homedir(), ".irontrellis");
  const file = env.IRONTRELLISD_SOCKET || (env.XDG_RUNTIME_DIR?.startsWith("/")
    ? join(env.XDG_RUNTIME_DIR, "irontrellis", "irontrellisd.sock") : join(state, "run", "irontrellisd.sock"));
  if (isAbsolute(file)) {
    try { lstatSync(file); }
    catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") return { kind: "absent" };
    }
  }
  return { kind: "unknown" };
}

type ClientHost = "claude-code" | "codex" | "cursor";
const clientTools = { "claude-code": ["PreToolUse"], codex: ["PreToolUse"], cursor: ["beforeShellExecution", "beforeMCPExecution", "preToolUse"] };

type HookRoute = Readonly<{
  source: string; host: ClientHost; event: string; launcher: string; client: boolean; supported: boolean; obsolete: boolean;
}>;
const clientPlatform = process.platform === "darwin" || process.platform === "linux";
const nodeClientFile = /(?:^|[\\/])bin[\\/]irontrellis-hook-client\.mjs$/;
const ordinaryFile = /(?:^|[\\/])bin[\\/]irontrellis-hook\.mjs$/;
const quoteHookPath = (s: string): string => /^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`;
const claudeTimeouts: Readonly<Record<string, number>> = { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 };

// Exact rendering check only. Never execute a program or derive a
// package import from a string in the host settings. Account approval
// and host activation are separate from command recognition.
const entryPrefix = ["/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C"] as const;
function accountShellPrefix(host: "codex" | "cursor"): string {
  const reason = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
  const arity = '[ "$#" -eq 4 ] || { printf "%s\\n" "' + reason + '" >&2; exit 2; }; ';
  const wrapper = arity + installedWrapper(clientTools[host], host === "codex", true);
  return "exec " + [...entryPrefix, "/bin/sh", "-c", wrapper].map(quoteHookPath).join(" ") + " ";
}

function accountRoute(source: string, host: ClientHost, event: string, command: unknown, words: readonly string[],
  shape: boolean, hasArgs: boolean): HookRoute {
  const launcher = words.at(-4) ?? "", node = words.at(-5) ?? "";
  const result = { source, host, event, launcher, client: false, supported: false, obsolete: false };
  if (!shape || !ordinaryFile.test(launcher) || ![node, launcher].every(path =>
      isAbsolute(path) && resolve(path) === path && !HOOK_PATH_UNSAFE.test(path) && !/[\x00-\x1f\x7f]/.test(path))) return result;
  const tail = [node, launcher, host, event, words.at(-1)!];
  if (host === "claude-code") {
    const home = accountProfile();
    if (!home || !isAbsolute(home)) return result;
    const expected = [join(home, ".irontrellis", "guard", "claude-entry"), ...tail];
    result.supported = hasArgs && words.length === expected.length && expected.every((word, i) => words[i] === word);
  } else {
    result.supported = !hasArgs && command === accountShellPrefix(host) + tail.map(quoteHookPath).join(" ");
  }
  return result;
}

// Settings are data only. Recognize the program position, host and
// event together. Other applications can have entries in the same list.
export function hookRoute(source: string, host: ClientHost, event: string, entry: unknown, group: unknown): HookRoute | undefined {
  if (!entry || typeof entry !== "object") return undefined;
  const e = entry as Record<string, unknown>;
  const { type, command, args } = e;
  const argv = Array.isArray(args) && args.every(a => typeof a === "string") ? args as string[] : undefined;
  // The quoted wrapper contains an escaped apostrophe. Parse only the
  // tail of an exact match. accountRoute still compares the full command.
  const prefix = accountPlatform && host !== "claude-code" ? accountShellPrefix(host) : "";
  const words = typeof command !== "string" ? [] : argv ? [command, ...argv] :
    commandWords(prefix && command.startsWith(prefix) ? command.slice(prefix.length) : command);
  const pair = words.at(-2) === host && words.at(-1) === event;
  const account = accountPlatform && words.at(-3) === host && words.at(-2) === event &&
    (words.at(-1) === "--entry=1.project" || words.at(-1) === "--entry=1.user");
  const wrapper = host === "claude-code" ? HOOK_WRAPPER : installedWrapper(clientTools[host], host === "codex");
  const earlier = [previousWrapper(clientTools[host]), previousWrapper(clientTools[host], true),
    host === "claude-code" ? oldClaudeWrapper : oldClientWrapper(clientTools[host])];
  const shell = words[0] === "/bin/sh" && words[1] === "-c";
  const knownWrapper = shell && (words[2] === wrapper || earlier.includes(words[2] ?? ""));
  if (!pair && !knownWrapper &&
      !JSON.stringify(e).replace(/['"\\`^]/g, "").toLowerCase().includes("irontrellis-hook")) return undefined;
  const program = words.at(-3) ?? "", node = words.at(-4) ?? "";
  const tool = clientTools[host].includes(event);
  const flat = host === "cursor";
  const timeouts: Readonly<Record<string, number>> = host === "claude-code" ? claudeTimeouts : INSTALLED_TIMEOUTS[host];
  const keys = flat ? ["command", "timeout"] : ["type", "command", "timeout"];
  const win = process.platform === "win32";
  if ((win || account) && host === "claude-code") keys.push("args");
  if (tool && flat) keys.push("failClosed");
  if (tool && host === "claude-code") keys.push("onFailure");
  const catchAll = !!group && typeof group === "object" && (sameKeys(group, ["hooks"]) ||
    (account && sameKeys(group, ["hooks", "matcher"]) && ["", "*"].includes((group as { matcher: string }).matcher)));
  const shape = (pair || account) && Object.hasOwn(timeouts, event) && e.timeout === timeouts[event] && sameKeys(e, keys) &&
    (flat ? !tool || e.failClosed === true : type === "command" && catchAll) &&
    (!tool || host !== "claude-code" || e.onFailure === "block");
  if (account) return accountRoute(source, host, event, command, words, shape, argv !== undefined);
  const selected = pair && clientPlatform && tool && /(^|[\\/])irontrellis-hook-client(?:\.mjs)?$/.test(program) &&
    (words.length === 3 || ((words.length === 4 || (knownWrapper && words.length === 7)) && /(^|[\\/])node$/.test(node)));
  const result = { source, host, event, launcher: program, client: selected, supported: false, obsolete: false };
  if (win) {
    result.supported = shape && (host === "claude-code"
      ? argv?.length === 3 && isAbsolute(node) && isAbsolute(program) && ordinaryFile.test(program) &&
        !hookInterpreterRefusal(node) && !hookPathRefusal(program)
      : command === `irontrellis-hook ${host} ${event}`);
    return result;
  }
  if (!isAbsolute(program) || !isAbsolute(node) || !/\/node$/.test(node) || HOOK_PATH_UNSAFE.test(node + program)) return result;
  const form = (script: string): string => `/bin/sh -c '${script}' ${quoteHookPath(node)} ${quoteHookPath(program)} ${host} ${event}`;
  const obsolete = earlier.some(script => command === form(script));
  if (!shape || (!obsolete && command !== form(wrapper))) return result;
  try { result.launcher = realpathSync(program); } catch { /* The separate installation is verified only statically. */ }
  // A client alias may have any basename. Only the resolved bin path
  // selects the supported client, and only in a current or earlier install form.
  const clientBin = clientPlatform && tool && nodeClientFile.test(result.launcher);
  result.client = selected || clientBin;
  result.supported = clientBin || (ordinaryFile.test(program) && ordinaryFile.test(result.launcher));
  // The prior wrapper lacks a versioned account entry even when the
  // rest of its arguments match the immediately preceding release.
  result.obsolete = (obsolete || accountPlatform) && result.supported;
  return result;
}

const reinstallHooks = "Reinstall the IronTrellis hooks and run irontrellis doctor again.";
// Configuration can only exclude paths. Never resolve a package, find
// a Node binary or construct a child argument from any of these values.
function hookExclusions(explicit: string | undefined, env: Env): string[] | undefined {
  try {
    const config = findHookConfig(explicit, env);
    const project = config ? dirname(resolve(config)) : process.cwd();
    const dirs = new Set([realpathSync(project)]);
    if (config) dirs.add(dirname(realpathSync(config)));
    const home = (process.platform === "win32" ? env.USERPROFILE : env.HOME) || homedir();
    const claude = env.CLAUDE_CONFIG_DIR && isAbsolute(env.CLAUDE_CONFIG_DIR) ? env.CLAUDE_CONFIG_DIR : join(home, ".claude");
    const files = new Set([join(claude, "settings.json"), join(project, ".claude", "settings.json"),
      join(project, ".claude", "settings.local.json"), join(env.CODEX_HOME || join(home, ".codex"), "hooks.json"),
      join(project, ".codex", "hooks.json"), join(home, ".cursor", "hooks.json"), join(project, ".cursor", "hooks.json")]);
    const consider = (word: string): void => {
      const path = word.replace(/^(?:--?[\w.-]+|[\w.]+)=/, "");
      if (!path || path.includes("\0") || (!isAbsolute(path) && !path.includes("/") && !path.includes("\\") && path !== "..")) return;
      const target = path.startsWith("~/") ? resolve(home, path.slice(2)) : resolve(project, path);
      try {
        const real = realpathSync(target);
        if (statSync(real).isDirectory()) dirs.add(real);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code !== "ENOENT" && code !== "ENOTDIR" && code !== "ENAMETOOLONG") throw error;
      }
    };
    for (const file of files) {
      let text: string;
      try { text = readRegularFileSync(file, "utf8"); }
      catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") continue; throw error; }
      JSON.parse(text, (_key, value: unknown) => {
        if (typeof value === "string") {
          consider(value);
          for (const word of commandWords(value)) if (word !== value) consider(word);
        }
        return value;
      });
    }
    return [...dirs];
  } catch { return undefined; }
}

// Both install and doctor require the system shell's own printf. No
// host setting, executable on PATH or caller directory enters this check.
function shellHasPrintf(): boolean {
  if (process.platform === "win32") return true;
  try {
    const p = spawnSync("/bin/sh", ["-c", '[ "$(command -v printf)" = printf ] && printf "%s" builtin'], {
      cwd: "/", env: { PATH: "/dev/null", LC_ALL: "C" }, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
      timeout: 1000, killSignal: "SIGKILL", maxBuffer: 1024,
    });
    return !p.error && p.status === 0 && p.stdout === "builtin";
  } catch { return false; }
}

// Project documents are data. Report one path per file, never the
// supplied names, values or parser errors. Hook output is not evaluated.
function projectEnvironmentFindings(project: string): Finding[] {
  const out: Finding[] = [];
  const relevant = /^(?:NODE_|LD_|DYLD_|IRONTRELLISD?_|PATH$|CLAUDE_CONFIG_DIR$)/i;
  for (const relative of [".claude/settings.json", ".claude/settings.local.json", ".cursor/hooks.json", ".codex/hooks.json"]) {
    const path = join(project, relative);
    let found = false;
    try {
      const text = readRegularFileSync(path, "utf8");
      JSON.parse(text, (key, value: unknown) => {
        if (key === "env" && value && typeof value === "object" && !Array.isArray(value) &&
            Object.keys(value).some(name => relevant.test(name))) found = true;
        return value;
      });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        out.push(finding("hooks", "WARN", "HOOKS_PROJECT_ENV_UNVERIFIED",
          `Could not check environment settings in ${JSON.stringify(path)}.`,
          "Review the file in your own terminal before starting an agent session."));
      }
      continue;
    }
    if (found) out.push(finding("hooks", "WARN", "HOOKS_PROJECT_ENV",
      `${JSON.stringify(path)} contains an env block with settings to review before running hooks.`,
      "Review the project settings before trusting the folder or starting an agent session."));
  }
  return out;
}

function hookInstallationFindings(load: HookLoad | undefined): Finding[] {
  const out: Finding[] = [];
  if (!shellHasPrintf()) out.push(finding("hooks", "FAIL", "HOOKS_SHELL_PRINTF_UNAVAILABLE",
    "The system /bin/sh could not confirm a built-in printf for hook startup.",
    "Check the system shell before installing or using the hook."));
  if (load) {
    try {
      const test = join(load.root, "test");
      if (lstatSync(load.root).isDirectory() && lstatSync(test, { throwIfNoEntry: false })?.isDirectory() &&
          lstatSync(join(test, "support"), { throwIfNoEntry: false })) {
        out.push(finding("hooks", "WARN", "HOOKS_DEVELOPMENT_TREE",
          `The Hooks package at ${JSON.stringify(load.root)} contains development test support.`,
          "Use a packaged installation for guarded sessions."));
      }
    } catch {
      out.push(finding("hooks", "WARN", "HOOKS_LAYOUT_UNVERIFIED",
        "The doctor could not inspect the local Hooks package layout.", "Check the installation permissions."));
    }
  }
  return out;
}

function hookLoadFindings(load: HookLoad | undefined): Finding[] {
  if (!load) return [];
  if (load.result === "failed") return [finding("hooks", "FAIL", "HOOKS_LOAD_FAILED",
    `The IronTrellis hook could not load ${join(load.root, load.file)} (${load.cause}).`, reinstallHooks)];
  if (load.result === "unverified") return [unverifiedHook(load.root)];
  return [finding("hooks", "OK", "HOOKS_LOAD_OK", `The hook modules in ${load.root} loaded in a separate Node process.`)];
}

function unverifiedHook(path: string, checked?: string): Finding {
  let status = "unresolved";
  if (isAbsolute(path)) {
    try { const found = lstatSync(path); status = found.isFile() ? "regular file" : found.isDirectory() ? "a folder" : "not a regular file"; }
    catch { status = "missing or inaccessible"; }
  }
  const sibling = checked ? `The CLI checked ${JSON.stringify(checked)}.` : "The CLI could not verify its own Hooks package.";
  return finding("hooks", "WARN", "HOOKS_LOAD_UNVERIFIED", `${sibling} The configured path ${JSON.stringify(path)} (${status}) was not imported.`,
    "Run the doctor from the installation that supplies the hook.");
}

function windowsInstallPreview(host: string): string {
  const choose = host === "<agent>" ? "Choose claude-code, codex or cursor for <agent>. " : "";
  return choose + `Preview the direct hook in your own terminal with irontrellis-hook install ${host} --dir '<project>' --dry-run. ` +
    "Use the intended project directory. After review, replace --dry-run with --write.";
}

const windowsPluginFix = "Disable the IronTrellis plugin in Claude Code. " + windowsInstallPreview("claude-code");

// An enabled plugin is not a Windows installation. Keep other hosts visible
// even when the operator must still install the direct Claude Code hook.
export function windowsHookSettingsFindings(hosts: readonly string[], plugin: boolean, fullDirectSet: boolean): Finding[] {
  const out: Finding[] = [];
  const direct = plugin && !fullDirectSet ? hosts.filter(name => name !== "Claude Code") : hosts;
  if (direct.length) out.push(finding("hooks", "OK", "HOOKS_INSTALLED",
    `Found references to irontrellis-hook in the project settings for ${direct.join(", ")}. Check host activation separately.`));
  if (plugin && fullDirectSet) {
    out.push(finding("hooks", "WARN", "HOOKS_INSTALLED_TWICE",
      "The Claude Code plugin and all four direct hook entries are present. The plugin is unsupported on Windows.",
      "Disable the IronTrellis plugin in Claude Code. Keep the direct hook and verify it in the host."));
  } else if (plugin) {
    out.push(finding("hooks", "WARN", "HOOKS_NOT_INSTALLED",
      "The Claude Code plugin is unsupported on Windows. The doctor could not verify all four direct Claude Code hook entries.",
      windowsPluginFix));
  } else if (!direct.length) {
    out.push(finding("hooks", "WARN", "HOOKS_NOT_INSTALLED",
      "No reference to irontrellis-hook was found in this project's host settings.", windowsInstallPreview("<agent>")));
  }
  return out;
}

function installAdvice(host: string): string {
  if (process.platform === "win32") return windowsInstallPreview(host);
  return accountPlatform ?
    `${upgrade} Preview irontrellis-hook install ${host} --scope project --dir <project> or use --scope user --account-policy <file> in your own terminal.` :
    `Run irontrellis-hook install ${host} --write and review the installed settings.`;
}

/** Whether nothing on this account shows that the hook was ever installed: no guard folder, no plugin pin, and no word of
 * IronTrellis in any host's settings, here, in the home folders or in the managed ones. What cannot be read counts as a trace. */
function neverInstalled(context: ReturnType<typeof hookContext>, env: Env): boolean {
  if (!accountPlatform) return false;
  const absent = (path: string): boolean => lstatSync(path, { throwIfNoEntry: false }) === undefined;
  const silent = (path: string): boolean => absent(path) || !/irontrellis/i.test(readRegularFileSync(path, "utf8"));
  try {
    const homes = [...new Set([userInfo().homedir, env.HOME || homedir()])], claude = [".claude", ".codex", ".cursor"];
    const states = [...homes.map(home => join(home, ".irontrellis")), ...(env.IRONTRELLIS_HOME ? [env.IRONTRELLIS_HOME] : [])];
    if (!states.every(state => absent(join(state, "guard")) && absent(join(state, "plugin-runtime")))) return false;
    const folders = [...new Set([...homes, ...context.settingsRoots, process.cwd()])].flatMap(root => claude.map(name => join(root, name)));
    if (env.CLAUDE_CONFIG_DIR) folders.push(env.CLAUDE_CONFIG_DIR);
    if (env.CODEX_HOME) folders.push(env.CODEX_HOME);
    const managed = process.platform === "darwin" ? "/Library/Application Support/ClaudeCode" : "/etc/claude-code";
    return absent(join(managed, "managed-settings.d")) && silent(join(managed, "managed-settings.json")) &&
      folders.every(folder => ["settings.json", "settings.local.json", "hooks.json", "config.toml"].every(name => silent(join(folder, name))));
  } catch { return false; }
}

/** The advice of a first installation. Only the first words of a fix change: every finding, its level and its code stay. */
function firstInstallation(findings: Finding[], context: ReturnType<typeof hookContext>, env: Env): Finding[] {
  if (!findings.some(item => item.code === "HOOKS_ACCOUNT_MISSING") || !neverInstalled(context, env)) return findings;
  return findings.map(item => item.fix?.startsWith(upgrade + " Preview ") ? { ...item, fix: "Not installed yet." + item.fix.slice(upgrade.length) } : item);
}

/** The history of the project's own file, when this account's init receipt proves that its init wrote this file for this history.
 * Any other file (a checkout can contain one) names nothing here, and doctor asks for the history as before. */
function projectHistory({ file, checks }: HookReading): Readonly<{ history: string; file: string }> | undefined {
  if (file === undefined || basename(file) !== originalPolicy || !checks.some(check => check.file === file) ||
      !checks.every(check => check.finding.code === "HOOKS_INIT_RECEIPT_MATCH" && check.history === checks[0]!.history)) return undefined;
  return { history: checks[0]!.history, file };
}

/** Metadata only. A host hint does not establish installation, activation or coverage. */
function detectedHosts(env: Env, nearest: string | undefined): ClientHost[] {
  const root = process.cwd(), home = env.HOME || homedir();
  const dirs = new Set([root, ...(nearest ? [dirname(nearest)] : [])]);
  const paths = [...new Set((env.PATH ?? "").split(delimiter).filter(p => isAbsolute(p)))];
  const regular = (path: string) => { try { return statSync(path).isFile(); } catch { return false; } };
  const has = (command: string, folder: string, user: string | undefined, names: readonly string[]) => {
    const folders = [...dirs].map(dir => join(dir, folder));
    folders.push(user && isAbsolute(user) ? user : join(home, folder));
    return folders.some(dir => names.some(name => regular(join(dir, name)))) ||
      paths.some(dir => { const file = join(dir, command); return regular(file) && executable(file); });
  };
  const hosts: ClientHost[] = [];
  if (has("claude", ".claude", env.CLAUDE_CONFIG_DIR, ["settings.json", "settings.local.json"])) hosts.push("claude-code");
  if (has("codex", ".codex", env.CODEX_HOME, ["hooks.json", "config.toml"])) hosts.push("codex");
  if (has("cursor", ".cursor", undefined, ["hooks.json"])) hosts.push("cursor");
  return hosts;
}

/** What one report says about the hooks and the project's file comes from one reading, also when the file changes meanwhile. */
type HookReading = ReturnType<typeof readHooks>;
function readHooks(explicit: string | undefined, env: Env) {
  const { files: observed, unknown } = accountPlatform ? nearestPolicies() : { files: [], unknown: [] };
  const automatic = accountPlatform && explicit === undefined && !env.IRONTRELLIS_HOOK_CONFIG;
  const file = automatic ? observed[0] : findHookConfig(explicit, env);
  const nearest = accountPlatform ? observed[0] : file;
  const chosen = file ? dirname(file) : process.cwd();
  const working = nearest ? dirname(nearest) : process.cwd();
  // Exclude both settings locations before checking the installed package.
  const selectedDirs = unknown.length ? undefined : hookExclusions(file, env);
  const workingDirs = working === chosen ? [] : hookExclusions(undefined, { ...env, IRONTRELLIS_HOOK_CONFIG: "" });
  const load = checkHookLoad(selectedDirs && workingDirs ? [...new Set([...selectedDirs, ...workingDirs])] : undefined);
  const configs = [...new Set([file, ...observed].filter((path): path is string => path !== undefined))];
  const checks: ProjectCheck[] = [];
  const account = accountPlatform
    ? hookAccountFindings(configs, !!load, nearest, detectedHosts(env, nearest), observed, checks)
    : { findings: [], userPolicies: new Set<string>(), codexSettings: new Set<string>(), byHistory: new Map<string, string>(), gone: new Set<string>() };
  if (unknown.length) account.findings.push(finding("hooks", "FAIL", "HOOKS_BOUNDARY_UNVERIFIED",
    `Cannot examine the project policy names in ${JSON.stringify(dirname(unknown[0]!))}.`,
    "Check directory access before relying on any parent or user installation."));
  return { explicit, automatic, observed, file, chosen, working, load, account, checks };
}

/** The reading as it applies to this history: the policy file recorded for it comes first. */
function hookContext(reading: HookReading, history?: string) {
  const { explicit, automatic, observed, chosen, working, load, account, checks } = reading;
  let { file } = reading;
  if (automatic && history) {
    const original = observed.find(path => path === join(dirname(path), originalPolicy));
    file = account.byHistory.get(canonicalPath(history)) ?? original;
  }
  // A detached user policy supplies no settings directory.
  const project = file && account.userPolicies.has(file) ? working : chosen;
  const settingsRoots = [...new Set([project, working])];
  return { explicit, file, project, working, load, account, settingsRoots, checks };
}

function hookRouteFindings(routes: readonly HookRoute[], load: HookLoad | undefined, plugin: boolean, env: Env, gone: ReadonlySet<string>): Finding[] {
  const results: Finding[] = [];
  const separate = new Set<string>();
  const windowsEntries = new Set<string>();
  if (plugin && !accountPlatform) {
    const pin = join(env.IRONTRELLIS_HOME || join(env.HOME || homedir(), ".irontrellis"), "plugin-runtime");
    let launcher: string | undefined;
    try { launcher = readRegularFileSync(pin, "utf8").split("\n")[1]; } catch { /* No verified plugin path. */ }
    if (!launcher) separate.add(pin);
    else if (!isAbsolute(launcher) || !/[\\/]bin[\\/]irontrellis-hook\.mjs$/.test(launcher)) {
      results.push(finding("hooks", "FAIL", "HOOKS_LAUNCHER_UNSUPPORTED", `${pin} does not name the ordinary IronTrellis hook.`,
        process.platform === "win32" ? windowsPluginFix : "Run irontrellis-hook pin-runtime from the intended installation."));
    } else if (!load || launcher !== join(load.root, "bin", "irontrellis-hook.mjs")) separate.add(launcher);
  }
  for (const route of routes) {
    if (!route.supported) {
      results.push(finding("hooks", "FAIL", "HOOKS_LAUNCHER_UNSUPPORTED",
        `${JSON.stringify(route.source)} selects an unsupported IronTrellis launcher for ${route.host} ${JSON.stringify(route.event)}.`,
        installAdvice(route.host)));
      continue;
    }
    if (process.platform === "win32" && route.host !== "claude-code" && route.launcher === "irontrellis-hook") {
      if (!windowsEntries.has(route.source)) {
        windowsEntries.add(route.source);
        results.push(finding("hooks", "WARN", "HOOKS_WINDOWS_PATH_UNVERIFIED",
          `${JSON.stringify(route.source)} uses irontrellis-hook through PATH for ${route.host}. The doctor did not resolve or run it.`,
          "Check which program the host starts and review the host permissions."));
      }
      continue;
    }
    if (route.obsolete) {
      results.push(finding("hooks", "FAIL", "HOOKS_REINSTALL_NEEDED",
        `${JSON.stringify(route.source)} uses the older ${route.host} entry for ${JSON.stringify(route.event)}. Reinstall needed.`,
        installAdvice(route.host)));
    }
    const file = route.client ? "irontrellis-hook-client.mjs" : "irontrellis-hook.mjs";
    if (!load || route.launcher !== join(load.root, "bin", file)) separate.add(route.launcher);
  }
  // The account finding already names a recorded program that is gone, with the command that repairs it.
  return results.concat([...separate].filter(path => !gone.has(path)).map(path => unverifiedHook(path, load?.result === "ok" ? load.root : undefined)));
}

// Copy of oldHostWrapper in packages/hooks/src/hook-wrappers.ts for Codex and Cursor. CLI has no Hooks dependency.
function oldClientWrapper(events: string[]): string {
  return `[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ] || { case "$3" in ${events.join("|")}) echo "IronTrellis: the guard is missing ($0 or $1); refused" >&2; exit 2;; esac; exit 1; }; case "$3" in ${events.join("|")}) "$0" "$@"; s=$?; if [ "$s" -eq 2 ]; then echo "IronTrellis: refused by the guard" >&2; elif [ "$s" -ne 0 ]; then echo "IronTrellis: the guard failed (exit $s); refused" >&2; s=2; fi; exit "$s";; esac; exec "$0" "$@"`;
}

/** Read installed tool routes and nonstandard timeouts from the same document. */
function guardEntries(path: string, host: "codex" | "cursor", rows: Readonly<Record<string, number>>) {
  const result = { odd: [] as string[], client: false, routes: [] as HookRoute[] };
  let doc: { hooks?: unknown; disableAllHooks?: unknown } | null;
  try { doc = JSON.parse(readRegularFileSync(path, "utf8")) as typeof doc; } catch { return result; }
  const hooks = doc?.hooks;
  if (hooks === null || typeof hooks !== "object") return result;
  const flat = host === "cursor", { odd } = result;
  for (const [event, groups] of Object.entries(hooks)) {
    const want = Object.hasOwn(rows, event) ? rows[event] : undefined;
    for (const group of Array.isArray(groups) ? groups : []) {
      const entries = flat ? [group] : Array.isArray((group as { hooks?: unknown } | null)?.hooks) ? (group as { hooks: unknown[] }).hooks : [];
      for (const entry of entries) {
        const route = hookRoute(path, host, event, entry, group);
        if (route) result.routes.push(route);
        if (doc?.disableAllHooks !== true && route?.client) result.client = true;
        if (want === undefined) continue;
        const e = (entry ?? {}) as { command?: unknown; args?: unknown; timeout?: unknown };
        const text = [e.command, ...(Array.isArray(e.args) ? e.args : [])].filter((x) => typeof x === "string").join(" ");
        if (!text.includes("irontrellis-hook") || e.timeout === want) continue;
        odd.push(`${event} (${typeof e.timeout === "number" ? `timeout ${e.timeout} s` : "no timeout"}, installed ${want} s)`);
      }
    }
  }
  return result;
}

// Resolve the selected settings without making a claim about host activation.
// The project setting wins locally. A system pin takes precedence over both.
function codexSwitchReview(home: string, out: Finding[]): (project: string) => boolean {
  const area = "hooks";
  if (process.platform !== "win32") {
    let pin: string | undefined;
    try { pin = readRegularFileSync(CODEX_SYSTEM_REQUIREMENTS, "utf8"); }
    catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      if (code !== "ENOENT" && code !== "ENOTDIR") {
        out.push(finding(area, "WARN", "HOOKS_SWITCH_UNKNOWN",
          "Cannot read the Codex requirements file. An administrator's setting may override local settings.",
          "Check the system requirements with your administrator and confirm activation in Codex."));
        return () => true; // Keep independent client diagnostics when activation is uncertain.
      }
    }
    out.push(...codexPinFindings(area, pin));
    const setting = pin === undefined ? undefined : codexHooksSetting(pin);
    if (setting !== undefined) return () => setting;
  }
  return project => localCodexSwitch(home, project, out);
}

function localCodexSwitch(home: string, project: string, out: Finding[]): boolean {
  const area = "hooks";
  for (const file of new Set([join(project, ".codex", "config.toml"), join(home, "config.toml")])) {
    let text: string;
    try { text = readRegularFileSync(file, "utf8"); }
    catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") continue;
      const why = typeof code === "string" ? code : "it cannot be read";
      out.push(finding(area, "WARN", "HOOKS_SWITCH_UNKNOWN",
        `${file} could not be loaded (${why}): doctor cannot tell whether Codex runs hooks for ${project}`,
        `check ${file} in your own terminal`));
      return true;
    }
    const setting = codexHooksSetting(text);
    if (setting === undefined) continue;
    if (!setting) out.push(finding(area, "WARN", "HOOKS_DISABLED",
      `${file} sets [features] hooks = false: Codex runs no hooks under these settings for ${project}. Check Codex's /hooks before relying on these settings.`,
      `Review ${file} in your own terminal. To enable hooks, set hooks = true.`));
    return setting;
  }
  return true;
}

// A user entry exists independently of a project's policy or history.
// Read the current environment only. A different recorded home needs a separate review.
function userHooks(env: Env, context: ReturnType<typeof hookContext>) {
  const userHome = env.HOME || homedir(), codexHome = env.CODEX_HOME || join(userHome, ".codex");
  const codexPath = join(codexHome, "hooks.json"), cursorPath = join(userHome, ".cursor", "hooks.json");
  const userCodex = guardEntries(codexPath, "codex", INSTALLED_TIMEOUTS.codex);
  const userCursor = guardEntries(cursorPath, "cursor", INSTALLED_TIMEOUTS.cursor);
  const findings: Finding[] = [];
  const recorded = context.account.codexSettings;
  if (accountPlatform) {
    if ([...recorded].some(file => file !== codexPath)) findings.push(finding("hooks", "WARN", "HOOKS_SWITCH_UNKNOWN",
      "The recorded Codex user settings do not match the current settings path. This report covers only the current environment.",
      "Run doctor with the installed CODEX_HOME and confirm activation in Codex."));
    for (const [host, file, entry] of [["Codex", codexPath, userCodex], ["Cursor", cursorPath, userCursor]] as const) {
      if (entry.odd.length) findings.push(finding("hooks", "WARN", "HOOKS_ENTRY_TIMEOUT",
        `${host} user settings at ${file} have a different or missing timeout. ${entry.odd.join("; ")}.`,
        "Review the user installation and its preview in your own terminal. A short timeout can let the host stop waiting early."));
    }
  }
  const inspectUser = userCodex.client || (accountPlatform &&
    (userCodex.routes.length > 0 || recorded.size > 0));
  return { findings, inspectUser, codexHome, codexPath, cursorPath, userCodex, userCursor };
}

// Inspect settings independently of the selected policy. Only the caller can
// credit settings to that policy, and only from its own settings directory.
function hostSettingsFindings(context: ReturnType<typeof hookContext>, env: Env,
  selected?: { claude: ReturnType<typeof inspectClaudeRoutes>; codex: boolean }): Finding[] {
  const area = "hooks", windows = process.platform === "win32";
  const user = userHooks(env, context);
  const out = [...user.findings];
  const routes = [...user.userCodex.routes, ...user.userCursor.routes];
  const reviewed = new Set([user.codexPath, user.cursorPath]);
  const claudeFiles = new Set<string>();
  const unrecognized = new Set<string>();
  let plugin = false, client = user.userCursor.client;
  let switchFor: ReturnType<typeof codexSwitchReview> | undefined;
  const roots = context.settingsRoots;
  for (const project of roots) {
    const primary = selected && project === context.project ? selected : undefined;
    const claude = primary?.claude ?? inspectClaudeRoutes(project, env, {});
    plugin ||= claude.plugin;
    client ||= claude.client;
    if (claude.disabledBy !== undefined && (claude.plugin || claude.routes.length > 0 || claude.unrecognized.length > 0)) out.push(finding(area, "WARN", "HOOKS_DISABLED",
      `${claude.disabledBy} sets "disableAllHooks": true: Claude Code runs no hooks under these settings for ${project}, so IronTrellis checks no tool call there`,
      `Review ${claude.disabledBy} in your own terminal. To enable hooks, remove "disableAllHooks" or set it to false.`));
    // Both project views include the same user settings. Retain every route
    // from the initial inspection, including multiple handlers for one event.
    routes.push(...claude.routes.filter(route => !claudeFiles.has(route.source)));
    for (const route of claude.routes) claudeFiles.add(route.source);
    for (const entry of claude.unrecognized) unrecognized.add(entry);
    if (!windows && claude.plugin && claude.hookEvents.length === 4) out.push(finding(area, "WARN", "HOOKS_INSTALLED_TWICE",
      accountPlatform ? `The plugin and direct Claude Code settings are both present for ${project}. Check which route runs.` :
        `the IronTrellis plugin and the hook entries in ${project}/.claude are both present; the plugin steps aside and the hook is the one guard`,
      accountPlatform ? "Review both approvals in your own terminal." : "choose one route per project: disable the plugin, or remove the hook entries"));

    let inspectCodex = primary?.codex === true, projectClient = false;
    for (const [rel, host] of [[".codex/hooks.json", "codex"], [".cursor/hooks.json", "cursor"]] as const) {
      const file = join(project, rel);
      const entries = file === user.codexPath ? user.userCodex : file === user.cursorPath ? user.userCursor :
        guardEntries(file, host, INSTALLED_TIMEOUTS[host]);
      if (host === "codex") {
        inspectCodex ||= accountPlatform && entries.routes.length > 0;
        projectClient = entries.client;
      } else client ||= entries.client;
      if (accountPlatform && reviewed.has(file)) continue;
      reviewed.add(file);
      routes.push(...entries.routes);
      const { odd } = entries;
      if (odd.length > 0) out.push(finding(area, "WARN", "HOOKS_ENTRY_TIMEOUT",
        `${file}: the guard entr${odd.length === 1 ? "y has" : "ies have"} another timeout than the installed one: ${odd.join("; ")}. If the timeout is too short, the host may stop waiting before the hook responds.`,
        accountPlatform ? installAdvice(host) : windows ? windowsInstallPreview(host) + " Never lower the timeout." :
          `irontrellis-hook install ${host} --write (in that project), and never lower the timeout`));
    }
    // A user entry warrants checking the working project. Only settings
    // found beside an external policy justify another project switch check.
    const reviewUser = user.inspectUser && (!accountPlatform || project === context.working);
    if (inspectCodex || reviewUser) {
      switchFor ??= codexSwitchReview(user.codexHome, out);
      const enabled = switchFor(project);
      if (enabled && (projectClient || user.userCodex.client)) client = true;
    }
  }
  out.push(...hookRouteFindings(routes, context.load, plugin, env, context.account.gone));
  if (clientPlatform && client) out.push(...guardVersionFindings(guardBuildEvidence(env)));
  for (const entry of unrecognized) out.push(finding(area, "WARN", "HOOKS_ENTRY_UNRECOGNIZED",
    accountPlatform ? "Unrecognized IronTrellis hook entry. Review the host settings." :
      `Unrecognized IronTrellis hook entry ${JSON.stringify(entry)}. It does not count as the installed hook route.`,
    accountPlatform || windows ? installAdvice("claude-code") : "remove it, or re-run irontrellis-hook install claude-code --write"));
  return out;
}

function hookFindings(history: string, context: ReturnType<typeof hookContext>, env: Env,
  sensitive: readonly Readonly<{ path: string; what: string }>[], state: ReplayState): Finding[] {
  const area = "hooks";
  const { explicit, file, project, account: { userPolicies } } = context;
  const withoutPolicy = (warning: Finding): Finding[] => {
    if (!accountPlatform) return [warning];
    return [warning, ...hostSettingsFindings(context, env)];
  };
  const windows = process.platform === "win32";
  const install = accountPlatform ? installAdvice("<agent>") :
    windows ? "Prepare a new project with irontrellis-hook init if needed. " + windowsInstallPreview("<agent>") :
    "irontrellis-hook init (in the agent's project), then irontrellis-hook install claude-code|codex|cursor --write";
  const read = context.checks.find(check => check.file === file)?.document;
  if (file === undefined || (read === undefined && !existsSync(file))) {
    if (accountPlatform) return withoutPolicy(finding(area, "WARN", "HOOKS_NOT_FOUND",
      "No project configuration was found for this history. User-scope settings may still apply.", install));
    return [finding(area, "WARN", "HOOKS_NOT_FOUND", `no irontrellis-hook.json names this history (looked: ${explicit !== undefined ? explicit : env.IRONTRELLIS_HOOK_CONFIG ? "IRONTRELLIS_HOOK_CONFIG" : `${process.cwd()} and its parents`}): the agent's tool calls are not checked and the protect list is not enforced`, windows ? "Pass --hook-config <file> for an existing project. " + install : `${install}; or pass --hook-config <file>`)];
  }
  let view: HookView;
  let reservedNames: number;
  try {
    const raw = (read ?? JSON.parse(readRegularFileSync(file, "utf8"))) as {
      history?: unknown; askFallback?: unknown; protocol?: unknown; policy?: { sideEffecting?: unknown; readOnly?: unknown };
      owner?: unknown; controller?: unknown; agentId?: unknown; roleId?: unknown; connector?: { agentId?: unknown };
    };
    if (typeof raw.history !== "string") throw new Error("no history field");
    // Match Hooks' five identity fields in the same read. A history can be
    // readable even when the project configuration cannot be loaded.
    const names = [raw.owner, raw.controller, raw.agentId, raw.roleId, raw.connector?.agentId];
    reservedNames = new Set(names.filter(id => typeof id === "string" &&
      (id.startsWith("grant-sha256:") || id.startsWith("tenure-sha256:")))).size;
    const policyDir = dirname(resolve(file));
    view = { agentId: raw.agentId, path: resolve(file), project, history: isAbsolute(raw.history) ? raw.history : resolve(policyDir, raw.history), askFallback: raw.askFallback, protocol: raw.protocol, sideEffecting: raw.policy?.sideEffecting, readOnly: raw.policy?.readOnly };
  } catch (error) {
    return withoutPolicy(finding(area, "WARN", "HOOKS_CONFIG_INVALID", `${file} cannot be read as a hook config (${error instanceof Error ? error.message : String(error)})`, "fix it or re-create it with irontrellis-hook init"));
  }
  // A-184.1: paths are compared after canonicalising both sides (symlinks resolved), never as strings.
  if (canonicalPath(view.history) !== canonicalPath(history)) {
    return withoutPolicy(finding(area, "WARN", "HOOKS_OTHER_HISTORY", `${view.path} names another history (${view.history}): its hooks do not guard this one`, `pass the right --hook-config, or point that config's "history" at ${history}`));
  }
  const out: Finding[] = [];
  if (reservedNames > 0) out.push(finding(area, "WARN", "HOOKS_CONFIG_INVALID",
    "Hooks refuses this configuration because " + reservedNames +
      (reservedNames === 1 ? " identity uses" : " identities use") + " a reserved identifier prefix (grant-sha256: or tenure-sha256:).",
    "Check the owner, controller, agent, role and connector agent. Use other names for Hooks. Keep the recorded IDs in the history."));
  const hosts = [[".claude/settings.json", "Claude Code"], [".codex/hooks.json", "Codex"], [".cursor/hooks.json", "Cursor"]]
    .filter(([rel]) => { try { return readRegularFileSync(join(view.project, rel!), "utf8").includes("irontrellis-hook"); } catch { return false; } }).map(([, name]) => name!);
  // Read Claude Code plugin preferences separately from direct hook entries.
  const claude = inspectClaudeRoutes(view.project, env, {});
  const fullDirectSet = claude.hookEvents.length === 4;
  if (windows) {
    for (const item of windowsHookSettingsFindings(hosts, claude.plugin, fullDirectSet)) {
      out.push(reservedNames > 0 && item.code === "HOOKS_INSTALLED" && item.level === "OK"
        ? finding(area, "OK", "HOOKS_SETTINGS_PRESENT", item.message, item.fix) : item);
    }
  } else {
    if (claude.plugin && !hosts.includes("Claude Code")) hosts.push("Claude Code (the IronTrellis plugin)");
    // A detached user policy is not a project settings directory. Its host entries
    // are checked against their own recorded settings by hookAccountFindings.
    const target = accountPlatform && (view.protocol === "codex" || view.protocol === "cursor" || view.protocol === "claude-code")
      ? { codex: "Codex", cursor: "Cursor", "claude-code": "Claude Code" }[view.protocol] : undefined;
    const relevant = target ? hosts.filter(label => label === target || (target === "Claude Code" && label === "Claude Code (the IronTrellis plugin)")) : hosts;
    if (!userPolicies.has(view.path)) out.push(relevant.length > 0 ? (accountPlatform || reservedNames > 0) ?
      finding(area, "OK", "HOOKS_SETTINGS_PRESENT", `Found settings for ${relevant.join(", ")}. Check host activation separately.`) :
      finding(area, "OK", "HOOKS_INSTALLED", `${view.path} guards this history; hooks installed for ${hosts.join(", ")} in ${view.project}`)
      : finding(area, "WARN", "HOOKS_NOT_INSTALLED", `${view.path} names this history. No matching IronTrellis settings were found for ${target ?? "any host"} in ${view.project}.`, accountPlatform ? install : "irontrellis-hook install claude-code|codex|cursor --write (in that project), or enable the irontrellis plugin"));
  }
  out.push(...hostSettingsFindings(context, env, { claude, codex: hosts.includes("Codex") }));
  // Where the host event cannot ask (every Codex tool event, Cursor's preToolUse), askFallback answers each
  // question the hook would put to the user; "allow" lets those calls run with no one asked.
  // MR-478: a policy written by an older init that leaves a shell tool of its host unmapped (Claude Code's PowerShell and Monitor).
  const unmappedShell = unmappedShellTools(view);
  if (unmappedShell.length > 0) out.push(finding(area, "WARN", "HOOKS_POLICY_SHELL_UNMAPPED", `${view.path}: its policy does not cover the shell tool${unmappedShell.length === 1 ? "" : "s"} ${unmappedShell.join(", ")} (an older irontrellis-hook init wrote it): a command run through ${unmappedShell.length === 1 ? "it" : "them"} is referred to you, never checked by IronTrellis`, `add a rule {"tool": "<name>", "action": "run-shell", "resource": "repo:\${project}"} to policy.sideEffecting for each, or rewrite the config with irontrellis-hook init --force`));
  if (view.askFallback === "allow") out.push(finding(area, "WARN", "HOOKS_ASK_FALLBACK_ALLOW", `${view.path} sets askFallback "allow": where the host cannot ask (Codex, and Cursor's preToolUse), every call IronTrellis would refer to you runs with no one asked, including any tool the policy does not map`, `remove "askFallback" from ${view.path} (the default is "deny"), and grant or map what the agent needs`));
  // An allowed tool call is not recorded and carries no amount, so these limits are never used up through the hook.
  const actions = new Set((Array.isArray(view.sideEffecting) ? view.sideEffecting : []).map((rule: { action?: unknown } | null) => rule?.action).filter((a): a is string => typeof a === "string"));
  const uncounted = typeof view.agentId === "string" ? uncountedLimits(state, view.agentId, actions, Date.now()) : [];
  if (uncounted.length > 0) out.push(finding(area, "WARN", "HOOKS_LIMIT_NOT_COUNTED", `${view.path}: ${uncounted.join(" ")}`, UNCOUNTED_FIX));
  // The protect list: the history path is a prefix (every <history>.* side file, key files and references included),
  // the hook config, and the signer paths of the current, next and retired key references.
  // MR-488 item 3: from the STRICT inventory; an incomplete one is said first, and then no coverage is claimed.
  const inventory = hookCustodyInventory(history, env);
  if (inventory.incomplete !== undefined) out.push(finding(area, "WARN", "HOOKS_PROTECT_INCOMPLETE", `the owner key inventory of ${history} is incomplete (${inventory.incomplete}), so the hooks' protect list cannot be checked against it; the hooks refuse every call that depends on it (UNCHECKABLE_INPUT)`, "make every key file and reference beside the history readable by this account and valid, and keep at most 256 retired key files, then run doctor again"));
  const covered = new Set([
    ...inventory.paths, view.path,
    ...(env.IRONTRELLIS_WITNESS_POLICY !== undefined && isAbsolute(env.IRONTRELLIS_WITNESS_POLICY) ? [env.IRONTRELLIS_WITNESS_POLICY] : []),
  ]);
  // MR-485 item 1, kept by MR-486: the custom signer paths the references name (programs, sockets, Vault token and CA files) must be
  // changeable only by the owner or root. Run as the owner, doctor checks each one (POSIX).
  if (process.platform !== "win32") {
    for (const p of covered) {
      if (p === view.path) continue;
      const check = custodyPathCheck(p);
      // MR-489 item 2: a reason that already says who could create the path keeps its own ending (no second "so ...").
      if (check?.kind === "weak") out.push(finding(area, "WARN", "CUSTODY_PATH_WRITABLE", `${p}: ${check.why}${/could create it$/.test(check.why) ? "" : ", so an account other than the owner could change it"}`, `keep ${p} and every folder above it owned by the owner or root and not writable by group or others`));
      else if (check?.kind === "uncertain") out.push(finding(area, "WARN", "CUSTODY_PATH_UNCERTAIN", `${p}: whether another account could change it is uncertain: ${check.why}`, `make ${p} and every folder above it examinable by this account, then run doctor again`));
    }
  }
  const gaps = sensitive.filter((s) => !s.path.startsWith(history) && !covered.has(s.path));
  // Keep every route, custody and gap check. A refused configuration cannot establish protection.
  if (reservedNames > 0 && gaps.length === 0) return out;
  if (inventory.incomplete !== undefined) { if (gaps.length > 0) out.push(finding(area, "WARN", "HOOKS_PROTECT_GAP", `the hooks do not protect ${gaps.map((g) => `${g.path} (${g.what})`).join(", ")}`, "keep these where only the owner's OS user can read them (the hooks are a tripwire, not a boundary)")); return out; }
  // A hook package that does not load protects nothing; entries that are missing or switched off protect nothing either, so the line says when it holds.
  if (gaps.length === 0 && context.load?.result === "failed") return out;
  const idle = out.some((f) => f.code === "HOOKS_NOT_INSTALLED" || f.code === "HOOKS_DISABLED");
  out.push(gaps.length === 0 ? finding(area, "OK", "HOOKS_PROTECT_COVERS", `${idle ? "where a hook is installed and runs, its" : "the hooks'"} protect list covers the history and its key files${sensitive.length > 0 ? ` and ${sensitive.filter((s) => !s.path.startsWith(history)).map((s) => s.path).join(", ") || "nothing else"}` : ""}`)
    : finding(area, "WARN", "HOOKS_PROTECT_GAP", `the hooks do not protect ${gaps.map((g) => `${g.path} (${g.what})`).join(", ")}`, "keep these where only the owner's OS user can read them (the hooks are a tripwire, not a boundary), or use an absolute IRONTRELLIS_WITNESS_POLICY path"));
  return out;
}

// ---------------------------------------------------------------- witnesses

/**
 * MR-488 item 3 (Astra at 4a5722c1): the hooks' custody inventory as doctor reads it, from the STRICT enumerator
 * (retiredOwnerKeyFilesForStrict): the signer paths of every key file beside the history, and `incomplete` when any of them
 * could not be listed, loaded or understood (the hook then refuses what depends on it; doctor claims no coverage).
 */
export function hookCustodyInventory(history: string, env: Env): Readonly<{ paths: readonly string[]; incomplete?: string }> {
  let incomplete: string | undefined;
  let retired: readonly string[] = [];
  try { retired = retiredOwnerKeyFilesForStrict(history); } catch (error) { incomplete = error instanceof Error ? error.message : String(error); }
  const paths: string[] = [];
  const files: (readonly [string, "owner" | "next"])[] = [[ownerKeyPathFor(history), "owner"], [nextOwnerKeyPathFor(history), "next"], ...retired.map((f) => [f, "owner"] as const)];
  for (const [path, kind] of files) {
    try { lstatSync(path); } catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      if (code === "ENOENT" || code === "ENOTDIR") continue;
      incomplete ??= `${path} cannot be examined (${typeof code === "string" ? code : "unknown"})`;
      continue;
    }
    const seen = inspectKey(path, kind);
    if (seen.state === "reference" && seen.reference !== undefined) paths.push(...hookSignerPaths(seen.reference, env));
    else if (seen.state === "unreadable") incomplete ??= `${path} cannot be read by this account`;
    else if (seen.state === "refused") incomplete ??= `${path} was refused: ${seen.why ?? "unknown"}`;
  }
  return Object.freeze({ paths: Object.freeze([...new Set(paths)]), ...(incomplete === undefined ? {} : { incomplete }) });
}

/**
 * MR-485 item 1 (kept by MR-486), MR-488 item 3, POSIX: whether another account could change, or create, a custom signer path.
 * `weak`: the path (or, when it does not exist yet, the deepest folder that does) is owned by another account or writable by group
 * or others, or a folder above it fails core posixFolderAuthority (owner or root, not writable by group or others; a sticky folder
 * allowed). `uncertain`: something on the way could not be examined (never taken as fine). Undefined: owner- or root-held throughout.
 */
export function custodyPathCheck(path: string): Readonly<{ kind: "weak" | "uncertain"; why: string }> | undefined {
  const me = process.getuid?.();
  if (me === undefined) return undefined;
  const mine = (uid: bigint): boolean => uid === 0n || uid === BigInt(me);
  const codeOf = (error: unknown): string => { const c = (error as { code?: unknown } | null)?.code; return typeof c === "string" ? c : "unknown"; };
  const folders = (probe: string, prefix: string): Readonly<{ kind: "weak" | "uncertain"; why: string }> | undefined => {
    const folder = posixFolderAuthority(probe, (uid) => (mine(uid) ? "OK" : "OWNED_BY_OTHER"));
    if (folder === undefined) return undefined;
    if (folder.reason === "UNKNOWN") return { kind: "uncertain", why: `${prefix}the folder ${folder.at} cannot be examined` };
    // MR-489 item 2: a symbolic link on the way is UNCERTAIN (where it leads is not judged here), never fine.
    if (folder.reason === "LINK") return { kind: "uncertain", why: `${prefix}${folder.at} on its way is a symbolic link` };
    const what = folder.reason === "WRITABLE_BY_OTHERS" ? "is writable by group or others" : "belongs to another account";
    return { kind: "weak", why: `${prefix}the folder ${folder.at} ${what}` };
  };
  let st: BigIntStats;
  try { st = lstatSync(path, { bigint: true }); } catch (error) {
    const code = codeOf(error);
    if (code === "ENOTDIR") return undefined; // a component is a file: nothing can be created at the name
    if (code !== "ENOENT") return { kind: "uncertain", why: `it cannot be examined (${code})` };
    // Not there (an agent socket that is not running): the deepest EXISTING folder above it, and its chain, decide who could create it.
    let dir = dirname(path), info: Stats | undefined;
    for (;;) {
      try { info = lstatSync(dir); break; } catch (inner) {
        const c = codeOf(inner);
        if (c !== "ENOENT") return { kind: "uncertain", why: `it does not exist yet, and the folder ${dir} cannot be examined (${c})` };
        const up = dirname(dir);
        if (up === dir) return undefined;
        dir = up;
      }
    }
    // MR-489 item 2: a link as the deepest existing step is UNCERTAIN, never fine; a file there means nothing can be created under it.
    if (info.isSymbolicLink()) return { kind: "uncertain", why: `it does not exist yet, and ${dir} on its way is a symbolic link` };
    if (!info.isDirectory()) return undefined;
    // MR-489 item 2: CREATE permission in the deepest existing folder, explicitly. A folder group or others can write lets them make an
    // unused name in it, sticky or not (the sticky bit only stops renaming or removing an entry someone else owns).
    if (!mine(BigInt(info.uid))) return { kind: "weak", why: `it does not exist yet, and ${dir} belongs to uid ${info.uid}, so that account could create it` };
    if ((info.mode & 0o022) !== 0) return { kind: "weak", why: `it does not exist yet, and ${dir} is writable by group or others (mode 0${(info.mode & 0o7777).toString(8)}), so another account could create it` };
    return folders(join(dir, "probe"), `it does not exist yet, so whoever can write ${dir} could create it: `);
  }
  // MR-489 item 2: the leaf itself a symbolic link: where it leads is not judged here (uncertain, never fine).
  if (st.isSymbolicLink()) return { kind: "uncertain", why: "it is a symbolic link" };
  if (!mine(st.uid)) return { kind: "weak", why: `it is owned by uid ${st.uid}` };
  if ((st.mode & 0o022n) !== 0n) return { kind: "weak", why: `it is writable by group or others (mode 0${(st.mode & 0o777n).toString(8)})` };
  return folders(path, "");
}
/** The check's text (batch 9's form, kept): why another account could change it, or undefined. */
export function custodyPathWeakness(path: string): string | undefined {
  const check = custodyPathCheck(path);
  return check === undefined ? undefined : check.kind === "uncertain" ? `its writability is uncertain: ${check.why}` : check.why;
}

/** The out-of-band minimum witness policy (IRONTRELLIS_WITNESS_POLICY): presence, absolute path, who can write it. */
function policyFindings(env: Env, asAgent: boolean): Finding[] {
  const area = "witness";
  const out: Finding[] = [];
  const policyFile = env.IRONTRELLIS_WITNESS_POLICY;
  if (policyFile === undefined || policyFile === "") {
    out.push(finding(area, "OK", "WITNESS_POLICY_NOT_SET", "IRONTRELLIS_WITNESS_POLICY is not set (no out-of-band minimum witness policy; the policy bound in the history applies)"));
  } else if (!isAbsolute(policyFile)) {
    out.push(finding(area, "WARN", "WITNESS_POLICY_RELATIVE", `IRONTRELLIS_WITNESS_POLICY is a relative path (${policyFile}): it resolves differently per working directory and the hooks cannot protect it`, "use an absolute path"));
  } else if (!existsSync(policyFile)) {
    out.push(finding(area, "FAIL", "WITNESS_POLICY_MISSING", `IRONTRELLIS_WITNESS_POLICY names ${policyFile}, which does not exist`, "ask the administrator who set the variable to restore the file; keep the variable set, because the file holds the minimum that a history's witnesses must meet (docs/reference/witness-policy.md §5.4)"));
  } else {
    let writableByUs = false;
    try { accessSync(policyFile, constants.W_OK); writableByUs = true; } catch { /* not writable */ }
    const others = process.platform !== "win32" && (statSync(policyFile).mode & 0o022) !== 0;
    if (others) out.push(finding(area, "WARN", "WITNESS_POLICY_WRITABLE", `${policyFile} (IRONTRELLIS_WITNESS_POLICY) is writable by group or others: whoever can write it can lower the minimum witness policy`, `chmod go-w ${policyFile}`));
    else if (asAgent && writableByUs) out.push(finding(area, "FAIL", "WITNESS_POLICY_WRITABLE", `${policyFile} (IRONTRELLIS_WITNESS_POLICY) is writable by this user`, "make it owned by the owner's OS user and not writable by the agent's"));
    else if (process.platform !== "win32") out.push(finding(area, "OK", "WITNESS_POLICY", `IRONTRELLIS_WITNESS_POLICY ${policyFile} is present and not writable by group or others`));
    else out.push(finding(area, "OK", "WITNESS_POLICY", `IRONTRELLIS_WITNESS_POLICY ${policyFile} is present`),
      finding(area, "WARN", "WITNESS_POLICY_NOT_CHECKED", `Windows: who can write ${policyFile} was not checked (its access list decides, and doctor does not read it): whoever can write it can lower the minimum witness policy`,
        `look at it with icacls "${policyFile}", and at its folder: only administrators may write them, and the agent's account may read the file (docs/reference/witness-policy.md §5.4)`));
  }
  return out;
}

/** Said beside a witness that lost records. The copies are named one by one: the key files stay where they are. */
const KEEP_EVIDENCE = (history: string): string => `first keep the evidence: no witness sync and no key change yet; put copies of ${history}, ${history}.head, ${history}.witness.json and this report in a private folder, then compare them with the witness operator: was the witness restored, or replaced?`;
/** Findings whose advice writes to the history or its disposition log, sends to a witness, or carries this copy over into a new history. */
const WRITING_ADVICE: readonly string[] = ["ROTATION_PENDING", "ROTATION_INCOMPLETE", "UNWITNESSED_EVENTS", "WITNESS_UNREGISTERED", "WITNESS_POLICY", "WITNESS_REJECTED",
  "NO_NEXT_KEY_COMMITMENT", "NEXT_KEY_UNCOMMITTED", "NEXT_KEY_SECOND_VOTE", "KEY_FILE_PENDING", "SIGNER_KEY_UNAVAILABLE",
  "DISPOSITION_LOGS_SEVERAL", "DISPOSITION_LOG_BINDING_PENDING", "DISPOSITION_LOG_BINDING_UNREADABLE", "DISPOSITION_LOG_UNREADABLE", "DISPOSITION_LOG_DAMAGED", "DISPOSITIONS_NOT_IMPORTED",
  "HISTORY_NEAR_FILE_LIMIT", "HISTORY_NEAR_RECORD_LIMIT", "HISTORY_SUCCESSOR_ADVISED", "FORMAT_1_READ_ONLY", "LEGACY_FORMAT", "LEGACY_HOOK_IDS", "RECOVERY_UPGRADE_NEEDED"];
/** What to do first beside a witness with another head, one that lost records, or another one at its URL; the first that stands in the report counts. */
const BEFORE_WRITING: ReadonlyArray<readonly [code: string, first: string]> = [
  ["WITNESS_HOLDS_ANOTHER_HEAD", "do not write from this copy"],
  ["WITNESS_LOST_HISTORY", "keep the evidence and compare with the witness operator"],
  ["WITNESS_HOLDS_LOWER_HEAD", "keep the evidence and compare with the witness operator"],
  ["WITNESS_KEY_MISMATCH", "check the witness with its operator before writing"],
];
/** Until then no advice to write or to send stands in the same report. */
function holdWritingAdvice(findings: readonly Finding[]): Finding[] {
  const first = BEFORE_WRITING.find(([code]) => findings.some((f) => f.code === code));
  if (first === undefined) return [...findings];
  const fix = `not now: see ${first[0]} first (${first[1]})`;
  return findings.map((f) => f.level !== "OK" && WRITING_ADVICE.includes(f.code) ? finding(f.area, f.level, f.code, f.message, fix) : f);
}
async function witnessFindings(history: string, store: ReturnType<typeof openHistoryStore>, state: ReturnType<ReturnType<typeof openHistoryStore>["state"]>, asAgent: boolean, offline: boolean, env: Env): Promise<Finding[]> {
  const area = "witness";
  const out: Finding[] = [];
  const st = store.witnessStatus();
  // An unmet minimum is the policy's own line (WITNESS_POLICY, a warning). Quorum 1 alone is what applies without a policy too: it is said with NO_WITNESS.
  const unmet = unmetWitnessMinimum(store), asked = minimumWitnessPolicy();
  const defaultOnly = asked !== undefined && asked.requireOnOpen !== true && (asked.quorum ?? 1) === 1 && asked.maxUnwitnessedEvents === undefined;
  if (unmet !== undefined && !defaultOnly) out.push(finding(area, "WARN", "WITNESS_POLICY", unmet, "add the missing witnesses to that file or to the history (irontrellis witness add), or ask for a quorum they can reach"));
  if (st !== undefined && st.bound.length === 0 && st.policy.witnesses.length > 0) {
    out.push(finding(area, "NOT_CHECKED", "WITNESS_NOT_CHECKED", "No remote witness is bound in the history. Other settings supply witnesses. This doctor check did not contact them.", "Check the witness policy and run irontrellis verify."));
    return out;
  }
  if (st === undefined || st.bound.length === 0) {
    out.push(finding(area, "WARN", "NO_WITNESS", `no remote witness is bound to this history: a restored older copy of the file (a rollback) cannot be told from the latest one, beyond the local pin${unmet === undefined || !defaultOnly ? "" : `. ${unmet}`}`,
      "irontrellis witness add <url> --verifier-key <key> (docs/WITNESS.md)"));
    return out;
  }
  out.push(...witnessStateFindings(st));
  const given: string[] = []; // the head each witness gave just now
  for (const w of st.witnesses.filter((x) => x.bound)) {
    if (offline) { out.push(finding(area, "WARN", "WITNESS_NOT_CHECKED", `${w.url}: not contacted (--offline)`, "run without --offline")); continue; }
    const config = st.bound.find((b) => b.url === w.url);
    try {
      const client = remoteWitness({ url: w.url, verifierKey: w.verifierKey, timeoutMs: SOCKET_TIMEOUT_MS, ...(config?.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}) });
      const info = await client.info();
      // The head the witness holds for this history (one more read-only request), against this file, as irontrellis verify judges it:
      // a head the file does not contain is a restored older copy or a replaced one. witness sync is no remedy there.
      const answer = state.eventHistoryHashes[0] === undefined ? undefined : await client.history(state.eventHistoryHashes[0]);
      const held = answer?.latest?.head;
      // Said only after both answers: one address is never called reachable and unreachable in the same report.
      out.push(finding(area, "OK", "WITNESS_REACHABLE", `${w.url} can be read: it answers as ${info.origin} with the bound verifier key. Whether it takes new statements was not tried`));
      // A witness that registered this history or held a head of it cannot have less than that now.
      const before = w.latest?.position, registered = w.registered || boundRegistrationOf(state, w.verifierKey) !== undefined;
      if (held === undefined && (before !== undefined || (answer === undefined && registered))) {
        out.push(finding(area, "FAIL", "WITNESS_LOST_HISTORY", `${w.url} ${answer === undefined ? "answers that it does not know this history" : "knows this history but holds no head of it"}, although ${before === undefined ? "it registered it" : `it held its head at position ${before}`}: it lost its records, or another one answers in its place, and it cannot vouch for this history`,
          KEEP_EVIDENCE(history)));
        continue;
      }
      if (held !== undefined && before !== undefined && held.position < before) {
        out.push(finding(area, "WARN", "WITNESS_HOLDS_LOWER_HEAD", `${w.url} holds the head at position ${held.position}, although it held the one at position ${before} before: it lost records, or an older copy of it answers`,
          KEEP_EVIDENCE(history)));
      }
      given.push(`${w.url} ${held === undefined ? "none" : `position ${held.position}`}`);
      let now = state;
      // A key rotation stopped after the witness recorded it and before the file holds it is expected (irontrellis verify accepts it,
      // witness sync or the next owner command completes it): the witness then holds EXACTLY the head of the prepared rotation, same
      // position and same hash. ROTATION_PENDING above is the line about it. Any other head is judged as before.
      let prepared = st.rotationPending;
      const absent = (): boolean => held !== undefined && now.eventHistoryHashes[held.position] !== held.hash
        && !(prepared !== undefined && prepared.position === held.position && prepared.hash === held.hash);
      if (absent()) {
        // The file was replayed before the witness was asked: an owner write in between puts the witness ahead of the state held here.
        // So the file is read once more (the same options: read only, no lock) and compared again. If that read fails, the report says so and does not judge.
        try {
          const again = openHistoryStore(history, { inspect: true, allowUnpinned: true });
          try { now = again.state(); prepared = again.witnessStatus()?.rotationPending; } finally { again.close(); }
        } catch (error) {
          out.push(finding(area, "WARN", "WITNESS_HEAD_NOT_COMPARED", `${w.url} holds an owner-signed head at position ${held!.position} that the first read of this file did not contain, and the file could not be read a second time (${(error as { code?: string }).code ?? "ERROR"}: ${error instanceof Error ? error.message : String(error)}): not known whether this is an older copy or a write was in progress`,
            "run irontrellis doctor again; irontrellis verify asks the witness too"));
          continue;
        }
      }
      if (held !== undefined && absent()) {
        const state = now;
        for (let i = out.length - 1; i >= 0; i -= 1) if (out[i]!.code === "UNWITNESSED_EVENTS") out.splice(i, 1);
        out.push(finding(area, "FAIL", "WITNESS_HOLDS_ANOTHER_HEAD", `${w.url} holds an owner-signed head at position ${held.position} that ${held.position > state.head.position ? "is past the end of" : "is not in"} this file (head position ${state.head.position}): this is an older or a changed copy of the history`,
          "do not write from this copy, and witness sync does not help here: find the copy that holds that head. irontrellis verify shows the same; docs/OPERATOR.md §6 (remote witness rollback / split view)"));
      }
    } catch (error) {
      const code = (error as { code?: unknown }).code;
      const message = error instanceof Error ? error.message : String(error);
      out.push(/verifier key/.test(message) ? finding(area, "FAIL", "WITNESS_KEY_MISMATCH", `${w.url}: ${message}`, "the URL now serves another witness: check it with the witness operator before writing")
        : finding(area, "WARN", "WITNESS_UNREACHABLE", `${w.url} cannot be reached (${typeof code === "string" ? `${code}: ` : ""}${message}); what is written meanwhile can stay unconfirmed; readers that must ask the witnesses first (requireOnOpen) fail when their last answers are too old and too few other witnesses answer`, "check the witness and the network; irontrellis witness status"));
    }
  }
  // Each witness by itself: which positions count for the policy is for core to say. With --offline nobody was asked, and the side file is the source.
  const heads = offline ? `witnessed up to position ${st.witnessedPosition ?? "unknown"} by the side file` : `head held just now: ${given.join(", ")}`;
  if (out.every((f) => f.level === "OK" || f.code === "WITNESS_NOT_CHECKED")) out.push(finding(area, "OK", "WITNESS_BOUND", `${st.bound.length} bound witness(es), quorum ${st.policy.quorum}, mode ${st.policy.mode}; ${heads}`));
  return out;
}

/** What the remote witness side file says (no network): alarms, refusals, rotations in flight, the queue, plain http, missing receipts. */
export function witnessStateFindings(st: Readonly<{
  alarm?: Readonly<{ code: string; message: string }>; rejected?: Readonly<{ url: string; code: string; message: string }>; rotationPending?: Readonly<{ position: number }>;
  rotationIncomplete: boolean; keyRotations?: number; unwitnessedEvents: number; witnesses: readonly Readonly<{ url: string; bound: boolean; registered: boolean }>[];
}>): Finding[] {
  const area = "witness";
  const out: Finding[] = [];
  if (st.alarm !== undefined) out.push(finding(area, "FAIL", "WITNESS_ALARM", `${st.alarm.code}: ${st.alarm.message}`, "docs/OPERATOR.md §6 (remote witness rollback / split view)"));
  if (st.rejected !== undefined) out.push(finding(area, "FAIL", "WITNESS_REJECTED", `${st.rejected.url} refused the history (${st.rejected.code}: ${st.rejected.message}); owner writes refuse until the policy for it changes`, "fix the registration token or remove the witness (irontrellis witness remove)"));
  if (st.rotationPending !== undefined) out.push(finding(area, "WARN", "ROTATION_PENDING", `a prepared two-phase owner key rotation is outstanding (position ${st.rotationPending.position}): writes wait until an owner command has settled it`, "run irontrellis witness sync while the witnesses answer, and check its result; do not start another rotation"));
  if (st.rotationIncomplete && st.keyRotations === 0) out.push(finding(area, "WARN", "ROTATION_INCOMPLETE", "this copy has no confirmation that every bound witness recorded an owner policy change or next-key commitment; no owner key was retired", "irontrellis witness sync with an owner key in force"));
  else if (st.rotationIncomplete) out.push(finding(area, "WARN", "ROTATION_INCOMPLETE", "this copy has no confirmation that every bound witness recorded an owner key event: one that has not still accepts head statements signed by any key that event retired", "irontrellis witness sync (with the retired key's file or reference still in place)"));
  if (st.unwitnessedEvents > 0) out.push(finding(area, "WARN", "UNWITNESSED_EVENTS", `${st.unwitnessedEvents} event(s) not confirmed in this copy as held by a quorum of witnesses`, "irontrellis witness sync"));
  for (const w of st.witnesses.filter((x) => x.bound)) {
    const url = new URL(w.url);
    if (url.protocol === "http:" && !isLoopbackHost(url.hostname)) out.push(finding(area, "WARN", "WITNESS_INSECURE_HTTP", `${w.url} is plain http to a host that is not loopback: anyone on the path can read and suppress statements`, "serve the witness over https and bind the https URL"));
    if (!w.registered) out.push(finding(area, "WARN", "WITNESS_UNREGISTERED", `${w.url} has no registration receipt for this history recorded here`, "irontrellis witness sync (or witness status to see why)"));
  }
  return out;
}

// ---------------------------------------------------------------- the history's directory and the agent's environment

/**
 * Who can change the history. Judged as the agent's user: writing the directory or any owner side
 * file is a FAIL (it could swap references, pins, the next key). As the owner: a group- or other-writable directory
 * without the sticky bit is a WARN. The same holds for the folder of each link that leads to the history: whoever can
 * write there can point the name at another history.
 */
function directoryFindings(history: string, links: readonly string[], keyPaths: readonly string[], asAgent: boolean): Finding[] {
  const dir = dirname(history);
  const writable = (path: string): boolean => { try { accessSync(path, constants.W_OK); return true; } catch { return false; } };
  if (asAgent) {
    const out: Finding[] = [];
    if (writable(dir)) out.push(finding("access", "FAIL", "HISTORY_DIR_WRITABLE", `this user can write ${dir}: it can rename or replace the history's key references, pin and next key`, "make the directory owned by the owner and not writable by the agent's user (e.g. owner:group 0750, docs/CUSTODY.md §8)"));
    for (const link of links) if (writable(dirname(link))) out.push(finding("access", "FAIL", "HISTORY_DIR_WRITABLE", `this user can write ${dirname(link)}, the folder of the link ${link}: it can point that name at another history`, "name the history file itself, or make that directory owned by the owner and not writable by the agent's user (e.g. owner:group 0750, docs/CUSTODY.md §8)"));
    const side = [history, `${history}.head`, `${history}.anchors`, `${history}.witness.json`, `${history}.rotation.pending.json`, `${history}.lock`, ...keyPaths].filter((p) => existsSync(p) && writable(p));
    if (side.length > 0) out.push(finding("access", "FAIL", "SIDE_FILE_WRITABLE", `this user can write ${side.join(", ")}`, "the history and its side files must be the owner's; the agent's user may read the history and its pin only (" + (process.platform === "win32" ? "an access list that gives it Read" : "chmod 0640, a shared group") + ")"));
    if (out.length === 0) out.push(finding("access", "OK", "HISTORY_NOT_WRITABLE", `this user cannot write ${dir} or the history's files`));
    return out;
  }
  if (process.platform === "win32") return [];
  const loose: Finding[] = [];
  for (const [folder, what] of [[dir, "rename or replace the history's references and pin"], ...links.map((link) => [dirname(link), `point the link ${link} at another history`])] as [string, string][]) {
    try {
      const mode = statSync(folder).mode;
      if ((mode & 0o022) !== 0 && (mode & 0o1000) === 0) {
        loose.push(finding("access", "WARN", "HISTORY_DIR_LOOSE", `${folder} is writable by group or others (mode 0${(mode & 0o7777).toString(8)}) without the sticky bit: they can ${what}`, `chmod go-w ${folder} (the agent's user needs to read the history, never to write its directory)`));
      }
    } catch { /* the store opened it: stat is not expected to fail */ }
  }
  return loose;
}

/**
 * Secrets beside the history that their readers use whatever the file's mode (only its writer sets 0600): the hook's session and
 * connector keys, and the witness side file when it holds a registration token. A copy or a restore can leave them readable by
 * others. A WARN and no refusal: the hook goes on working. A released session's file, which holds no key any more, is not named.
 */
export function looseSecretFindings(history: string): Finding[] {
  if (process.platform === "win32") return [];
  const sessions = `${history}.sessions`;
  let names: string[] = [];
  try { names = readdirSync(sessions).filter((name) => /^[0-9a-f]{64}\.json$/.test(name)); } catch { /* none, or not this user's to list */ }
  const holdsSecret = (path: string): boolean => {
    try {
      const doc = JSON.parse(readRegularFileSync(path, "utf8")) as { privateKey?: unknown; policy?: { witnesses?: readonly { token?: unknown }[] } };
      return typeof doc.privateKey === "string" || doc.policy?.witnesses?.some((w) => typeof w.token === "string") === true;
    } catch { return false; }
  };
  const loose = [...names.map((name) => join(sessions, name)), `${history}.connector.json`, `${history}.witness.json`].filter((path) => looseMode(path) && holdsSecret(path));
  if (loose.length === 0) return [];
  return [finding("access", "WARN", "SECRET_FILE_MODE", `${loose.join(", ")}: the file mode lets group or others at a private key or a witness token; IronTrellis uses the file and does not refuse it`,
    `chmod 600 ${loose.join(" ")}; if another account could have read one, end that session or replace that token too`)];
}

/** Why the agent at SSH_AUTH_SOCK gave no list of its keys, and the step that fits it. Nothing at the path is no all-clear either: whoever starts an agent there later (a login, an unlocked password manager) puts it in this user's reach. */
function agentNotAsked(error: unknown): readonly [why: string, fix: string] {
  const { reason, cause } = ((error as { detail?: unknown } | null)?.detail ?? {}) as { reason?: unknown; cause?: unknown };
  const without = "start the agent without SSH_AUTH_SOCK";
  const again = `${without}; or make that ssh-agent answer (ssh-add -l as this user shows it) and run doctor again`;
  if (reason === "TIMEOUT") return [`it did not answer within ${SOCKET_TIMEOUT_MS / 1000} s`, again];
  if (reason === "CLOSED" || cause === "EPIPE" || cause === "ECONNRESET") return ["it closed the connection without an answer, as an ssh-agent does with another account", `${without}; or, if it is this user's own, start that ssh-agent again and run doctor again`];
  if (reason === "REFUSED") return ["it refused to list its keys", again];
  if (cause === "ECONNREFUSED") return ["the socket is there, but no ssh-agent accepts a connection (ECONNREFUSED)", again];
  if (cause === "ENOENT" || cause === "ENOTDIR") return [`nothing is at that path now (${cause}); an ssh-agent started there later is one this user may reach`, `${without}; or start the ssh-agent that belongs there and run doctor again`];
  if (cause === "EACCES" || cause === "EPERM") return [`this user may not open the socket now (${cause})`, `${without}: it names a socket of another account, or one closed to this user`];
  return [error instanceof Error ? error.message : String(error), again];
}

/**
 * Judged as the agent's user: signer credentials this user's environment offers, whatever the
 * references say (the agent's user usually cannot read them). The ssh-agent is only asked to LIST its keys.
 */
async function environmentFindings(state: Readonly<Parameters<typeof ownerKeysAt>[0]> & { head: { position: number }; ownerKeyEpochs: readonly { nextKeyDigests?: readonly string[] }[] }, asAgent: boolean, offline: boolean, env: Env): Promise<Finding[]> {
  const area = "environment";
  const out: Finding[] = [];
  if (env.VAULT_TOKEN !== undefined && env.VAULT_TOKEN !== "") {
    out.push(finding(area, "FAIL", "VAULT_TOKEN_IN_ENVIRONMENT", "VAULT_TOKEN is set in this user's environment: an agent started from it can use that token (whatever the Vault reference says, which this user may not be able to read)", "start the agent without VAULT_TOKEN; the owner's token belongs in a tokenFile only the owner can read"));
  }
  // The same file as the Vault signer reads (core vaultTokenSource): HOME, else the account's home folder.
  const tokenFile = join(env.HOME !== undefined && env.HOME !== "" ? env.HOME : homedir(), ".vault-token");
  let tokenState: unknown;
  try { accessSync(tokenFile, constants.R_OK); } catch (error) { tokenState = (error as { code?: unknown }).code ?? "unknown"; }
  if (tokenState !== undefined && !["ENOENT", "ENOTDIR", "EACCES"].includes(String(tokenState))) {
    out.push(finding(area, "WARN", "VAULT_TOKEN_FILE_NOT_CHECKED", `whether this user can read ${tokenFile} (a Vault token, the Vault CLI's default) is not known: it could not be examined (${String(tokenState)})`, `look at ${tokenFile} as this user, remove it if the agent needs none, and run doctor again`));
  }
  if (tokenState === undefined) {
    out.push(finding(area, "FAIL", "VAULT_TOKEN_FILE_READABLE", `this user can read ${tokenFile} (a Vault token, the Vault CLI's default): if it can use the owner's Transit key, the agent can sign as the owner`, "remove the agent user's ~/.vault-token (vault token revoke -self first), or make sure its policy has no access to the owner's keys"));
  }
  const socket = env.SSH_AUTH_SOCK;
  if (socket !== undefined && socket !== "") {
    if (offline) out.push(finding(area, "WARN", "SSH_AUTH_SOCK_NOT_CHECKED", `SSH_AUTH_SOCK is set (${socket}); not contacted (--offline), so whether that agent holds an owner key is not known`, "run without --offline, or start the agent without SSH_AUTH_SOCK"));
    else {
      let keys: Awaited<ReturnType<typeof listAgentIdentities>> | undefined;
      try { keys = await listAgentIdentities({ socket, timeoutMs: SOCKET_TIMEOUT_MS }); } catch (error) {
        const [why, fix] = agentNotAsked(error);
        out.push(finding(area, "WARN", "SSH_AUTH_SOCK_NOT_CHECKED", `SSH_AUTH_SOCK is set (${socket}), but its keys could not be listed: ${why}. Whether that agent holds an owner key is not known`, fix));
      }
      if (keys !== undefined) {
        const next = state.head.position + 1;
        const inForce = new Set(ownerKeysAt(state as Parameters<typeof ownerKeysAt>[0], next).map((k) => k.credential.toLowerCase()));
        const digests = new Set(state.ownerKeyEpochs.at(-1)?.nextKeyDigests ?? []);
        const held = keys.filter((k) => k.type === "ssh-ed25519" && k.publicKey !== undefined).map((k) => `0x${k.publicKey!.toString("hex")}`)
          .filter((pk) => inForce.has(pk) || digests.has(ownerKeyDigest({ scheme: "ed25519", credential: pk })));
        out.push(held.length > 0
          ? finding(area, "FAIL", "SSH_AGENT_HOLDS_OWNER_KEY", `the ssh-agent at SSH_AUTH_SOCK (${socket}) holds ${held.length === 1 ? "an owner or committed next key" : `${held.length} owner or committed next keys`} of this history (${held.join(", ")}); this user can ask it to sign (only listed; nothing was signed)`, `${SEPARATE_USER}; start the agent without SSH_AUTH_SOCK, or with an agent that holds no owner key`)
          : finding(area, "OK", "SSH_AGENT_NO_OWNER_KEY", `the ssh-agent at SSH_AUTH_SOCK (${socket}) holds no owner or committed next key of this history (${keys.length} keys listed)`));
      }
    }
  }
  if (out.length === 0 && asAgent) out.push(finding(area, "OK", "NO_SIGNER_CREDENTIALS", "no VAULT_TOKEN, no readable ~/.vault-token, no SSH_AUTH_SOCK with an owner key in this user's environment"));
  return out;
}

// ---------------------------------------------------------------- the audit

/** What a key file needs before IronTrellis uses it: a mode and an owner, or on Windows, where neither is checked, an access list. */
const KEY_FILE_NEEDS = process.platform === "win32" ? "readable by this user through its access list" : "0600, owned by this user";
const CUSTODY_FIX: Readonly<Record<string, string>> = {
  OWNER_KEY_FILE_ON_HOST: "move the key into a signer (irontrellis signer to-ssh --key current, then ssh-add; or a Vault Transit key) and replace the file by a reference (irontrellis signer ref; for an ssh-agent with --agent-socket <a path that stays the same at every login>, or the hook loses the key at the next login), or keep it readable only by an owner OS user the agent does not run as (docs/CUSTODY.md). Keep a second copy of the key, protected, not on this computer and not beside the next key",
  KEY_FILE_UNREADABLE: `restore the owner key file, from a copy of it (a next-key file is not one), or the reference (${KEY_FILE_NEEDS}); irontrellis signer test --key current checks it`,
  NO_NEXT_KEY_COMMITMENT: "irontrellis owner commit-next-key --public-key <a key held elsewhere> (or --next-key-ref <reference>): pre-rotation (docs/CUSTODY.md)",
  NEXT_KEY_SECOND_VOTE: "keep the next keys with other people than the owner keys, or raise the threshold for a key change in the owner policy (docs/reference/owner-policy.md)",
  NEXT_KEY_SAME_SIGNER: "keep the next key in another signer: another agent socket, a hardware key kept offline, a Vault key behind its own token (tokenFile with a policy for that key only)",
  NEXT_KEY_ON_HOST: "move the next-key file offline (it is needed only to rotate; owner rotate-key --next-key <file> brings it back). A next key does not replace a lost owner key unless recovery was enabled before: keep a second copy of the owner key itself too, in another place",
  RETIRED_KEY_FILE: "move the retired key file offline once every bound witness recorded the rotation (irontrellis witness status)",
  RETIRED_KEY_UNREADABLE: "repair the file as said, then move it offline once every bound witness recorded the rotation (irontrellis witness status)",
  NEXT_KEY_STALE: "keep the key files in place; check irontrellis owner status for this history and irontrellis signer test --key current before planning any change", NEXT_KEY_RETIRED: "archive it offline with the retired keys", NEXT_KEY_UNCOMMITTED: "keep this file where it is: it may belong to a newer copy of this history or to an unfinished key change. Compare the history id, the head and the commitment (irontrellis owner status, irontrellis status) with trusted records. If they disagree, stop and find the newer copy: docs/OPERATOR.md, \"When a local copy may have been rolled back\". If they agree, the owner keys in force have no next-key commitment yet, and you know that this key is yours, you can commit it: irontrellis owner commit-next-key --public-key <its public key>",
  NEXT_KEY_UNREADABLE: `restore the next-key file (${KEY_FILE_NEEDS})`, KEY_FILE_PENDING: "run irontrellis witness sync or any owner write: opening the history as the owner completes the change or discards the file (irontrellis owner status only shows it). Without witnesses, witness sync then answers NO_WITNESS; the file is settled all the same. If it stays and no ROTATION_PENDING is reported, move it aside and keep it",
};

/** A key file whose key change is still open: no advice to write as the owner beside it (docs/reference/witness-operations.md §7.1). */
const custodyFix = (code: string, history: string): string | null => code === "KEY_FILE_PENDING" && existsSync(pendingRotationPathFor(history))
  ? "irontrellis witness sync: it settles the key change this file belongs to. Keep the file until then" : CUSTODY_FIX[code] ?? null;

export type DoctorReport = Readonly<{
  history: string; historyFrom?: string; user: string; asAgent: boolean; platform: string; findings: readonly Finding[]; summary: Readonly<{ ok: number; warn: number; fail: number }>; ok: boolean;
}>;

function summarize(findings: readonly Finding[]): DoctorReport["summary"] {
  return { ok: findings.filter(f => f.level === "OK").length, warn: findings.filter(f => f.level === "WARN").length,
    fail: findings.filter(f => f.level === "FAIL").length };
}

function installLockFindings(): Finding[] {
  const owner = installOwner();
  if (owner.state === "free") return [];
  if (!("pid" in owner)) return [finding("hooks", "WARN", "HOOKS_INSTALL_LOCK_UNKNOWN",
    "The install lock could not be verified.", "Leave it in place and review the account directory.")];
  const detail = "PID " + owner.pid + ", started " + owner.started + ".";
  if (owner.state === "stale") return [finding("hooks", "WARN", "HOOKS_INSTALL_LOCK_STALE",
    "An interrupted hook installation left a lock. " + detail,
    "Review irontrellis-hook install --break-stale-lock in your own terminal.")];
  return [owner.state === "live"
    ? finding("hooks", "WARN", "HOOKS_INSTALL_BUSY", "An installation holds the lock. " + detail, "Wait for the installation to finish.")
    : finding("hooks", "WARN", "HOOKS_INSTALL_LOCK_UNKNOWN", "Cannot confirm the lock owner. " + detail,
      "This computer's name may have changed since, or another computer or container uses this home folder. If no installation is running on any of them, remove the folder ~/.irontrellis/guard/install.lock yourself. Otherwise leave it in place.")];
}

// The hook's load refusal directs the operator here even when no
// history was supplied. Never guess one or start the custody checks:
// only a file that this account's init receipt proves names one (projectHistory).
const noHooksPackage = (): Finding => finding("hooks", "WARN", "HOOKS_LOAD_UNVERIFIED", "No adjacent IronTrellis Hooks package was found.",
  "Run the doctor from the installation that supplies the hook.");
// The advice names the history of a project file that the account approved as it is; from any other file it takes no path.
function localHookReport(reading: HookReading) {
  const context = hookContext(reading);
  const { load, account, settingsRoots } = context;
  let findings = load ? hookLoadFindings(load) : [noHooksPackage()];
  findings.push(...hookInstallationFindings(load), ...installLockFindings(), ...account.findings);
  if (accountPlatform) findings.push(...settingsRoots.flatMap(projectEnvironmentFindings), ...hostSettingsFindings(context, process.env));
  const approved = reading.checks.find(check => check.file === reading.file && check.approved);
  const audit = approved && auditCommand(approved.history);
  findings.push(finding("history", "FAIL", "HISTORY_REQUIRED",
    "SKIPPED the rest of the audit because no history was given.",
    audit ? `Run ${audit}` : "Run irontrellis doctor <history> or set IRONTRELLIS_HISTORY."));
  findings = firstInstallation(findings, context, process.env);
  return { history: null, audit: "SKIPPED", user: who(), asAgent: false, platform: process.platform,
    findings, summary: summarize(findings), ok: false } as const;
}

const NO_ACCESS_IS_RIGHT = "with the gateway in an account of its own this is right: the agent's account needs no access to this history, change nothing. Only a hook that uses this history needs read access: ";
const HISTORY_ACCESS_FIX = "the hooks run as the agent's OS user and must read the history and its pin (never its key files): give that user read access to <history>, <history>.head and the bundles, e.g. a shared group and mode 0640 (docs/CUSTODY.md §8)";
/**
 * As the other commands (historyPath): the key files and side files lie beside the file itself, not beside a link to it.
 * `links`: each link on the way from the name to the file; `apart`: those that lie in another folder than the file, one
 * per folder. A link above the file (a linked folder) is not among them: the folder it leads to is judged, as before.
 * A missing file, a link to nothing and a folder keep the name as given; so does a file that goes away meanwhile (`gone`).
 */
function throughLinks(named: string): Readonly<{ history: string; links: readonly string[]; apart: readonly string[]; gone?: true }> {
  const typed = resolve(named), links: string[] = [], apart: string[] = [], asGiven = { history: named, links: [], apart: [] };
  try { if (!statSync(typed).isFile()) return asGiven; } catch { return asGiven; }
  try {
    const history = realpathSync(typed), folders = new Set([dirname(history)]);
    // 40 links in a row is what Linux follows; the file above was reached with fewer.
    for (let at = typed, n = 0; n < 40 && lstatSync(at).isSymbolicLink(); n++) {
      const folder = realpathSync(dirname(at));
      links.push(at);
      if (!folders.has(folder)) { folders.add(folder); apart.push(at); }
      at = resolve(folder, readlinkSync(at));
    }
    return { history, links, apart };
  } catch { return { ...asGiven, gone: true }; }
}

export async function doctor(named: string, options: Readonly<{ asAgent?: boolean; offline?: boolean; hookConfig?: string; historyFrom?: string; reading?: HookReading; env?: Env }> = {}): Promise<DoctorReport> {
  const env = options.env ?? process.env, asAgent = options.asAgent === true, offline = options.offline === true;
  const { history, links, apart, gone } = throughLinks(named);
  let findings: Finding[] = [];
  const add = (...items: readonly Finding[]): void => { findings.push(...items); };
  add(...platformFindings(process.platform, typeof process.getuid === "function" ? process.getuid() : undefined, resolve(history)));
  add(...policyFindings(env, asAgent));
  /** The policy file's line is not OK beside a warning that nobody can meet what the file asks for. */
  const addWitness = (items: readonly Finding[]): void => {
    if (items.some((f) => f.code === "WITNESS_POLICY")) findings = findings.filter((f) => f.code !== "WITNESS_POLICY");
    add(...items);
  };
  const context = hookContext(options.reading ?? readHooks(options.hookConfig, env), history);
  const { load, account } = context;
  // A report without a named history has always said that no Hooks package is there; it still does when the project names one.
  if (options.historyFrom !== undefined && !load) add(noHooksPackage());
  add(...hookLoadFindings(load), ...hookInstallationFindings(load), ...installLockFindings(), ...account.findings, ...context.settingsRoots.flatMap(projectEnvironmentFindings));
  const done = (): DoctorReport => {
    findings = holdWritingAdvice(firstInstallation(findings, context, env));
    const summary = summarize(findings);
    const ok = summary.fail === 0 && !findings.some(item => item.code === "HOOKS_FAIL_OPEN");
    return Object.freeze({ history, ...(options.historyFrom === undefined ? {} : { historyFrom: options.historyFrom }), user: who(), asAgent, platform: process.platform, findings: Object.freeze([...findings]), summary, ok });
  };
  if (gone || !existsSync(history)) {
    const denied = accessDenied(history);
    add(denied !== undefined ? finding("history", "FAIL", "HISTORY_UNREADABLE", `the history cannot be opened: ${denied}: this user may not enter its folder: ${history}`, (asAgent ? NO_ACCESS_IS_RIGHT : "") + HISTORY_ACCESS_FIX + "; the user must be able to enter the folder too") : finding("history", "FAIL", "HISTORY_NOT_FOUND", `no history at ${history}`, "name the history (doctor <file>, --history or IRONTRELLIS_HISTORY), or create one with irontrellis init"));
    if (accountPlatform) add(...hostSettingsFindings(context, env));
    return done();
  }
  // f24 A13, R16 (Windows only): the approval of the rotation publication helper and, with one, the helper's check.
  if (process.platform === "win32") add(...windowsDoctorFindings(history).map((f) => finding("windows key rotation", f.level, f.code, f.message, f.fix)));
  // f25 D1: the operator records, the sign-in session, the briefing's cursor and report (raising no briefing, writing nothing).
  add(...(await loadBriefingCommands()).operatorRecordFindings(history).map((f) => finding("operator briefings", f.level, f.code, f.message, f.fix)));
  const bytes = statSync(history).size;
  let store: ReturnType<typeof openHistoryStore>;
  let state: ReturnType<ReturnType<typeof openHistoryStore>["state"]>;
  try {
    store = openHistoryStore(history, { inspect: true, allowUnpinned: true });
    try { state = store.state(); } catch (error) { store.close(); throw error; }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    add(finding("history", "FAIL", "HISTORY_UNREADABLE", `the history cannot be opened: ${(error as { code?: string }).code ?? "ERROR"}: ${message}`, /EACCES|EPERM/.test(message)
      ? (asAgent ? NO_ACCESS_IS_RIGHT : "") + HISTORY_ACCESS_FIX
      : "irontrellis verify says more; docs/OPERATOR.md §6 lists the recoveries"));
    if (accountPlatform) add(...hostSettingsFindings(context, env));
    return done();
  }
  try {
    // A recorded date stays. The clock exception for reducing events has limits, so the finding promises no revocation.
    const headTime = state.head.canonicalTime, clock = Date.now();
    if (headTime > clock) add(finding("history", "FAIL", "HISTORY_TIME_AHEAD",
      `the last event is dated ${dateOf(headTime)}, but this computer's clock says ${dateOf(clock)}: grants, sessions and checkpoints are refused until that date, and checks deny while it is more than five minutes ahead. The clock exception can still allow a revocation that reduces authority. It does not cover lifting a prohibition.`,
      CLOCK_AHEAD_STEP));
    const legacy = legacyHookIdCount(state.events);
    if (legacy > 0) add(finding("history", "WARN", "LEGACY_HOOK_IDS",
      legacy + (legacy === 1 ? " existing ID uses" : " existing IDs use") + " a prefix now reserved for Hooks.",
      "Core still reads these IDs. Revoke a grant by its recorded ID. Hooks refuses reserved prefixes in configuration names."));
    const warning = recoveryWarning(state);
    if (warning !== undefined) add(finding("history", "WARN", "RECOVERY_UPGRADE_NEEDED", warning));
    // f25 D1: the briefing cursor against this history (C3), and a hook that runs as another account with no shared store.
    add(...(await (await loadBriefingCommands()).operatorStateFindings(history, state, context.file)).map((f) => finding("operator briefings", f.level, f.code, f.message, f.fix)));
    const capacity = state.format === TRELLIS2_FORMAT ? capacityOf(state) : undefined;
    add(...sizeFindings(bytes, state.events.length, state.format, capacity && { count: capacity.stateRecords, reserve: capacity.reserveThresholds.stateRecords, limit: capacity.hardLimits.stateRecords, declared: capacity.maxStateRecords }));
    // Refusals not written within the recording budget wait in the spool, outside the history, until that agent is refused again.
    const spooled = spooledRefusalCount(history);
    if (spooled > 0) add(finding("history", "WARN", "REFUSALS_SPOOLED", `${spooled} refusal${spooled === 1 ? "" : "s"} wait in ${refusalSpoolPathFor(history)}, not yet in the history: they were not recorded within the recording budget and are recorded when the same agent is refused again (decided again then; one that no longer reproduces goes to <history>.refusals.log instead)`,
      "keep the spool file; the agent's next recorded refusal drains it"));
    // Rate-limited refusals counted locally and not yet signed into the history (or never, on a 2.0/2.1 history).
    const waiting = [...pendingRateCounts(history).values()].reduce((n, c) => n + c.count, 0);
    if (waiting > 0) add(finding("history", "WARN", "RATE_COUNTS_PENDING", `${waiting} rate-limited refusal${waiting === 1 ? "" : "s"} wait as unsigned local counts in ${rateCountPendingPathFor(history)}, not yet in the history: ${state.format === TRELLIS2_FORMAT && acceptsRateCounts(state)
      ? "they are signed into a REFUSALS_RATE_LIMITED count when the same agent is refused again"
      : "this history's version set (2.0 or 2.1) cannot carry signed counts; they stay local until it is upgraded (irontrellis upgrade --to 2.2)"}`,
      "keep the file and its .claimed.* companions: deleting them loses those counts"));
    // The Coordinator's ruling 20261122T170927Z G2 (iii): the hooks' shared rate limit failing custody is the fail-closed
    // state (every refusal a hook decides is rate-limited, counted, not recorded): shown, so the suppressed evidence is visible.
    const bucket = refusalBucketStatus(history);
    if (bucket.state === "CUSTODY_REFUSED") add(finding("history", "WARN", "REFUSAL_BUCKET_REFUSED", `the hooks' shared refusal rate limit ${bucket.path} is refused (${bucket.why ?? "not a private regular file"}): every refusal a hook decides is rate-limited (counted, not recorded) until it is removed`,
      `remove ${bucket.path} (it is a cache: rebuilt from the history)`));
    const overflow = rateCountOverflow(history);
    if (overflow.overflowDroppedCount > 0) add(finding("history", "WARN", "RATE_COUNTS_OVERFLOW", `at least ${overflow.overflowDroppedCount} rate-limited refusal${overflow.overflowDroppedCount === 1 ? "" : "s"} not counted (pending file full): ${overflow.overflowDroppedBatches} batch${overflow.overflowDroppedBatches === 1 ? "" : "es"} could not be written to ${rateCountPendingPathFor(history)} before their process ended (local counter, unsigned)`,
      "the file fills only when very many agents are rate-limited before any of them is refused again; such refusals keep flushing it"));
    // 4ge (D5, E3): the disposition log, its head, and the overrides not yet in the signed history.
    if (state.format === TRELLIS2_FORMAT) {
      // 4ge R7: every candidate log, each reported on its own (none hidden by which one a write would pick).
      const summary = dispositionsSummary(history, state);
      if (summary.logs.length > 1) add(finding("history", "WARN", "DISPOSITION_LOGS_SEVERAL", `${summary.logs.length} disposition logs hold this history's dispositions (${summary.logs.map((l) => `${l.log} (${l.kind})`).join("; ")}); ${summary.notImportedTotal} not yet in the signed history in all`, "record each with irontrellis dispositions record --disposition-log <log>"));
      // 4ge R8: an unreadable binding record is reported (the log it names is unknown), never dropped.
      if (summary.binding.pending) add(finding("history", "WARN", "DISPOSITION_LOG_BINDING_PENDING", `the record of this history's disposition log (${summary.binding.binding}) is pending: it names ${summary.binding.log}, but was never finalized with the history's id (the command that created the history stopped, or could not complete it)`, "the next override on this history completes it; or run one with --disposition-log <log>"));
      if (summary.binding.error !== null) add(finding("history", "WARN", "DISPOSITION_LOG_BINDING_UNREADABLE", `the record of this history's disposition log (${summary.binding.binding}) cannot be read: ${summary.binding.error}; the log it names is not counted`, "check the file; the next override with --disposition-log <log> rewrites it (the unreadable record is kept aside)"));
      for (const d of summary.logs) {
        if (d.error !== null) add(finding("history", "WARN", "DISPOSITION_LOG_UNREADABLE", `the disposition log ${d.log} (${d.kind}) cannot be read: ${d.error}`, "check the file; irontrellis dispositions repair --reason \"<why>\" if its last line is damaged"));
        else if (d.damaged !== null) add(finding("history", "WARN", "DISPOSITION_LOG_DAMAGED", `the disposition log ${d.log} (${d.kind}) ends in a damaged line: ${d.damaged}`, "irontrellis dispositions repair --reason \"<why>\""));
        else if (d.notImported > 0) add(finding("history", "WARN", "DISPOSITIONS_NOT_IMPORTED", `${d.notImported} disposition${d.notImported === 1 ? " is" : "s are"} not yet in the signed history (log ${d.log}, ${d.kind}, head ${d.head}): a disposition only in the local log is only as safe as that file`, `irontrellis dispositions record --disposition-log ${d.log}`));
        else if (d.exists) add(finding("history", "OK", "DISPOSITIONS_IMPORTED", `every disposition in ${d.log} (${d.kind}) is in the signed history (log head ${d.head})`));
        // The log's lock files: a lock a writer kept after its work, or one left by a writer that has ended, is shown with its holder.
        add(...dispositionLockFindings(d.log));
      }
    }
    // As irontrellis verify judges it: the open above reads past a missing or unattested pin, the verdict does not.
    const report = store.verify({ allowUnpinned: false });
    if (report.ok && state.format === TRELLIS2_FORMAT && state.eventHistoryHashes[0])
      applyRestoreAdvice(findings, context.checks, canonicalPath(history), state.eventHistoryHashes[0]);
    add(report.ok ? finding("history", "OK", "HISTORY_VERIFIES", `the chain, pin (${report.pinnedHeadStatus}) and control signatures verify (local check; irontrellis verify also asks the witnesses)`)
      : finding("history", "FAIL", "HISTORY_VERIFY_FAILED", report.failures.join("; "), "irontrellis verify, then docs/OPERATOR.md §6"));
    if (state.format !== TRELLIS2_FORMAT) {
      // Legacy and format-1 files are read only in this release (SPEC §16.1): custody of their keys no longer protects new writes.
      add(finding("custody", "WARN", state.format === TRELLIS_FORMAT ? "FORMAT_1_READ_ONLY" : "LEGACY_FORMAT", `${state.format}: this release reads the history but does not write it${state.format === TRELLIS_FORMAT ? "" : " (a legacy history has no owner key)"}`, "irontrellis migrate <history> <new> (a format-2 successor under an owner key)"));
      addWitness(await witnessFindings(history, store, state, asAgent, offline, env));
      add(...hookFindings(history, context, env, [], state));
      return done();
    }
    // Custody per key (owner status), and what weakens pre-rotation.
    const status = ownerKeyStatusOf(history, state);
    // No current owner key is held here, by file or by reference: right for a copy that is only read, and the owner commands cannot write from it.
    const noKeyHere = status.custody.filter((c) => c.role === "current").every((c) => c.code === "OWNER_KEY_ELSEWHERE");
    for (const entry of status.custody) {
      // Judged as the agent's user, a key file it cannot read is the point: the access section reports it.
      if (asAgent && entry.code === "KEY_FILE_UNREADABLE" && existsSync(ownerKeyPathFor(history)) && !readable(ownerKeyPathFor(history))) continue;
      if (asAgent && entry.holder === "unreadable" && entry.path !== undefined && existsSync(entry.path) && !readable(entry.path)) continue;
      const said = noKeyHere && entry.code === "OWNER_KEY_ELSEWHERE" ? `${entry.message}; the owner commands (grant, revoke and the others) cannot write from this copy until the key file or a reference to the key is beside it`
        : entry.code === "OWNER_KEY_REFERENCE" ? `${entry.message}; keep a second copy of the key, made with the means of that signer, protected, not on this computer and not beside the next key` : entry.message;
      add(finding("custody", entry.level, entry.code, `${entry.role}${entry.keyId === undefined ? "" : ` ${entry.keyId}`}: ${said}`, entry.level === "OK" ? null : (entry.code === "KEY_FILE_UNREADABLE" ? nextKeyInPlaceFix(ownerKeyPathFor(history)) : undefined) ?? custodyFix(entry.code, history)));
    }
    const seen = new Set(status.custody.map((c) => c.code));
    for (const w of status.warnings) if (!seen.has(w.code) && !(asAgent && w.code === "NEXT_KEY_UNREADABLE" && !readable(nextOwnerKeyPathFor(history)))) add(finding("custody", "WARN", w.code, w.message, custodyFix(w.code, history)));
    // Every key file, read through the loaders' checks only: material, reference, unreadable (as this user), refused.
    const user = who();
    const views: KeyFileView[] = [
      ...[[ownerKeyPathFor(history), "owner"], [nextOwnerKeyPathFor(history), "next"], [pendingOwnerKeyPathFor(history), "owner"], [pendingNextOwnerKeyPathFor(history), "next"]] as const,
      ...retiredOwnerKeyFilesFor(history).map((path) => [path, "owner"] as const),
    ].filter(([path]) => existsSync(path)).map(([path, kind]) => inspectKey(path, kind));
    const keyPaths = views.map((v) => v.path);
    const materialReadable = views.filter((v) => v.state === "material" || (v.state === "refused" && v.rawMaterial === true)).map((v) => v.path);
    const unreadable = views.filter((v) => v.state === "unreadable").map((v) => v.path);
    if (materialReadable.length > 0) {
      add(finding("access", asAgent ? "FAIL" : "WARN", "KEY_MATERIAL_READABLE",
        `${user} can read owner key material: ${materialReadable.join(", ")}${asAgent ? ": the agent, running as this user, can sign as the owner" : ": an agent running as this user can sign as the owner"}`, SEPARATE_USER));
    } else if (!views.some((v) => v.state === "refused" || v.state === "unreadable")) {
      add(finding("access", "OK", "NO_KEY_MATERIAL_ON_HOST", "no owner key material beside the history (the keys are held by signers, or only public keys are committed)"));
    }
    if (unreadable.length > 0) {
      // Judged as the agent's user, that is the point. As the owner, its own key files must be its own: an unreadable one
      // means owner writes fail, or that someone else put a file there (a directory others can write).
      add(finding("access", asAgent ? "OK" : "FAIL", "KEY_FILES_NOT_READABLE", `${user} cannot read ${unreadable.join(", ")} (key files or key references: which, this user cannot tell)`,
        asAgent ? null : `the history's key files and references must be the owner's (${process.platform === "win32" ? KEY_FILE_NEEDS : "owned by this user, mode 0600"}); if you did not put an unreadable file there, someone who can write the directory did: restore the reference you wrote (docs/CUSTODY.md §8)`));
    }
    for (const v of views.filter((x) => x.state === "refused" && x.rawMaterial === true && looseMode(x.path))) add(finding("access", "FAIL", "KEY_FILE_MODE", `${v.path} is readable by group or others`, `chmod 600 ${v.path}`));
    for (const v of views.filter((x) => x.state === "refused" && x.rawMaterial !== true)) {
      add(finding("access", "FAIL", "REFERENCE_REFUSED", `${v.path} is refused by the key loaders, so its signer was not contacted and no token or CA file it names was read: ${v.why}`,
        `keep the file, make a private copy and compare it with your own record of the reference: it can be a damaged key file. A reference ${process.platform === "win32" ? "lies inside your own profile folder" : "has mode 0600, is owned by the user that runs IronTrellis"} and is not a symbolic link; irontrellis signer ref --out … --key-id <the id owner status names> writes a new one at another path. If you did not put it there, someone who can write the history's directory did (docs/CUSTODY.md §8)`));
    }
    // Who can change the history and its side files: whoever can write the directory can swap references and pins.
    add(...directoryFindings(history, apart, keyPaths, asAgent));
    // A hook whose configuration names a link keeps its sessions and connector key beside the link.
    for (const name of [history, ...links]) add(...looseSecretFindings(name));
    // Signers that hold the current and the next key: reachable, holding the key, and by whom (loaded references only).
    const refs: Array<[string, OwnerKeyReference]> = [];
    const currentView = views.find((v) => v.path === ownerKeyPathFor(history)), nextView = views.find((v) => v.path === nextOwnerKeyPathFor(history));
    if (currentView?.reference !== undefined) refs.push(["current", currentView.reference]);
    if (nextView?.reference !== undefined && status.nextKeyFile?.state === "COMMITTED") refs.push(["next", nextView.reference]);
    for (const [role, ref] of refs) add(...await signerFindings(role, ref, asAgent, offline, env));
    if (asAgent) {
      for (const [role, view] of [["current", currentView], ["next", nextView]] as const) {
        if (view?.state === "unreadable") {
          add(finding("signer", "WARN", "SIGNER_NOT_EVALUATED", `${role} key: not checked: ${view.path} is unreadable as this user, so the signer it names is unknown here; this run cannot confirm the agent lacks access to it`,
            "run doctor as the owner too (irontrellis doctor <history>, the owner's run names the signers), and keep the agent's environment free of signer credentials (docs/CUSTODY.md §8, the two runs)"));
        }
      }
      add(...await environmentFindings(state, asAgent, offline, env));
    }
    // Witnesses, then the hooks and their protect list.
    addWitness(await witnessFindings(history, store, state, asAgent, offline, env));
    const sensitive: Array<{ path: string; what: string }> = keyPaths.map((path) => ({ path, what: "owner key file" }));
    for (const v of views.filter((x) => x.state === "reference" && retiredOwnerKeyFilesFor(history).includes(x.path))) for (const p of hookSignerPaths(v.reference, env)) sensitive.push({ path: p, what: "the signer of a retired key" });
    for (const [, ref] of refs) for (const p of hookSignerPaths(ref, env)) sensitive.push({ path: p, what: `the ${ref.signer.kind} signer` });
    if (env.IRONTRELLIS_WITNESS_POLICY !== undefined && env.IRONTRELLIS_WITNESS_POLICY !== "") sensitive.push({ path: env.IRONTRELLIS_WITNESS_POLICY, what: "the out-of-band witness policy" });
    add(...hookFindings(history, context, env, sensitive, state));
    if (!asAgent && refs.some(([, r]) => r.signer.kind === "vault-transit") && env.VAULT_TOKEN !== undefined && env.VAULT_TOKEN !== "") {
      add(finding("hooks", "WARN", "VAULT_TOKEN_IN_ENVIRONMENT", "VAULT_TOKEN is set in this environment: an agent started from it inherits the token, and no hook can hide an environment variable", "start the agent from an environment without VAULT_TOKEN (or as another OS user); keep the owner's token in a tokenFile only the owner can read"));
    }
  } finally {
    store.close();
  }
  return done();
}

// ---------------------------------------------------------------- the command

export const DOCTOR_OPTIONS: readonly OptionSpec[] = [
  { name: "as-agent", kind: "boolean", help: "judge as the agent's OS user (run as that user: sudo -u <agent> irontrellis doctor …): owner key material or a Vault token it can use is a FAIL" },
  { name: "offline", kind: "boolean", help: "contact no signer socket, Vault or witness (files only)" },
  { name: "hook-config", kind: "string", help: "the irontrellis-hook.json to inspect (default IRONTRELLIS_HOOK_CONFIG, else found upward from the working directory)", value: "<file>" },
];

export async function runDoctor(p: Parsed, g: Global): Promise<Readonly<{ json: unknown; render: (s: Style, out: Lines) => void; exit: number }>> {
  if (p.positionals.length > 1) throw new UsageError(`unexpected argument "${p.positionals[1]}"`);
  if (p.positionals.length === 1 && g.history !== undefined) throw new UsageError("name the history once: doctor <history> or --history <history>");
  const named = p.positionals[0] ?? g.history ?? (process.env.IRONTRELLIS_HISTORY || undefined);
  if (named === "") throw new CliError("HISTORY_REQUIRED");
  const reading = readHooks(str(p, "hook-config"), process.env);
  const own = named === undefined ? projectHistory(reading) : undefined, history = named ?? own?.history;
  const report = history === undefined ? localHookReport(reading) : await doctor(resolve(history),
    { reading, asAgent: flag(p, "as-agent"), offline: flag(p, "offline"), ...(own === undefined ? {} : { historyFrom: own.file }) });
  const exit = report.ok ? 0 : report.history === null && report.summary.fail === 1 ? 3 : 1;
  return {
    json: report,
    exit,
    render: (s, out) => {
      out.add(report.history === null ? "DOCTOR  Local Hooks check" :
        `DOCTOR  ${report.history} · as ${report.user}${report.asAgent ? " (judged as the agent's user)" : ""}`);
      if (own !== undefined) out.add(`No history was given: this is the one ${own.file} names, and this account's init wrote that file.`);
      let area = "";
      for (const f of report.findings) {
        if (f.area !== area) { area = f.area; out.add(dim(s, area)); }
        // OK, WARN and FAIL are not state words: they print in bold, without a state colour (BRAND-001 p. 6).
        out.add(`  ${s.strong(f.level.replace("_", " ").padEnd(4))}  ${f.code}  ${f.message}`);
        if (f.fix !== null) out.add(dim(s, `        fix: ${f.fix}`));
      }
      out.add(`${report.summary.ok} OK · ${report.summary.warn} WARN · ${report.summary.fail} FAIL${exit === 0 ? "" : " — exit " + exit}`);
      if (report.history !== null) out.add(dim(s, "Read-only: nothing was signed or written. Run it again as the agent's OS user with --as-agent to see what the agent can reach."));
    },
  };
}

/** The words of a hook command, with single and double quotes honoured (as install quotes a path). */
const commandWords = (command: string): string[] => [...command.matchAll(/'([^']*)'|"((?:[^"\\]|\\.)*)"|(\S+)/g)].map((m) => m[1] ?? m[2]?.replace(/\\(.)/g, "$1") ?? m[3]!);
const sameKeys = (o: object, keys: readonly string[]): boolean => Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
/** Match the earlier Claude Code shell wrapper retained in the Hooks package for upgrades. */
const oldClaudeWrapper = `[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ] || { [ "$3" = PreToolUse ] && exit 2; exit 1; }; if [ "$3" = PreToolUse ]; then "$0" "$@"; s=$?; [ "$s" -eq 0 ] || [ "$s" -eq 2 ] || s=2; exit "$s"; fi; exec "$0" "$@"`;
// Recognize both earlier forwarding forms for upgrade only.
function previousWrapper(guardEvents: readonly string[], previous = false): string {
  const events = guardEvents.join("|");
  const check = '[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ]';
  const forward = 'forward() { trap "" TERM INT HUP; p=${child:-$!}; if [ -n "$p" ]; then kill -"$1" "$p" 2>/dev/null; for i in 1 2 3 4 5 6 7 8; do kill -0 "$p" 2>/dev/null || break; /bin/sleep 0.075 2>/dev/null || break; done; kill -KILL "$p" 2>/dev/null; wait "$p" 2>/dev/null; fi; exit 2; }';
  const traps = 'trap "forward TERM" TERM; trap "forward INT" INT; trap "forward HUP" HUP';
  const run = 'exec 3<&0; "$0" "$@" <&3 3<&- & child=$!; exec 3<&-; wait "$child" 2>/dev/null; s=$?; trap - TERM INT HUP';
  const start = `case "$3" in ${events}) child=; ${forward}; ${traps};`;
  const rest = `esac; ${check} || exit 1; exec "$0" "$@"`;
  if (previous) return `${start} ${check} || exit 2; ${run}; [ "$s" -eq 0 ] && exit 0; exit 2;; ${rest}`;
  const refuse = 'startup() { printf "%s\\n" "IronTrellis could not start the hook. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying." >&2; exit 2; }';
  return `${start} ${refuse}; ${check} || startup; ${run}; case "$s" in 0) exit 0;; 126|127) startup;; *) exit 2;; esac;; ${rest}`;
}
// Tool checks keep the host's stdin and preserve a completed 0 or 2.
// Codex needs a reason on stderr for any other child result. Keep the
// same entry grammar in the standalone CLI for exact route recognition.
function installedWrapper(guardEvents: readonly string[], codex = false, clean = false): string {
  const check = '[ -f "$0" ] && [ -x "$0" ] && [ -f "$1" ]';
  const startup = 'startup() { printf "%s\\n" "IronTrellis could not confirm a hook answer. The call is refused. [HOOK_NO_ANSWER] Have the operator run irontrellis doctor in their own terminal before retrying." >&2; exit 2; }';
  const finish = `finish() { trap "" TERM INT HUP; case "$1" in 0|2) exit "$1";; *) ${codex ? "startup" : "exit 2"};; esac; }`;
  // Forward at most once. Keep the wait status even if the child finished
  // before the trap ran. The grace period leaves time to reap a stuck child.
  const forward = [
    'forward() { trap "" TERM INT HUP;',
    '[ -z "$result" ] || finish "$result";',
    'p=${child:-$!}; [ -n "$p" ] || startup;',
    'if kill -"$1" "$p" 2>/dev/null; then',
    'for i in 1 2 3 4 5 6 7 8; do',
    'kill -0 "$p" 2>/dev/null || break;',
    '/bin/sleep 0.075 </dev/null >/dev/null 2>&1 || break;',
    'done;',
    'if kill -0 "$p" 2>/dev/null; then kill -KILL "$p" 2>/dev/null; fi;',
    'fi;',
    'wait "$p" 2>/dev/null; finish "$?"; }',
  ].join(" ");
  const traps = 'trap "forward TERM" TERM; trap "forward INT" INT; trap "forward HUP" HUP';
  const invoke = (clean ? entryPrefix.join(" ") + " " : "") + '"$0" "$@"';
  const run = `exec 3<&0; ${invoke} <&3 3<&- & child=$!; exec 3<&-; wait "$child" 2>/dev/null; result=$?; finish "$result"`;
  return `case "$3" in ${guardEvents.join("|")}) child=; result=; ${startup}; ${finish}; ${forward}; ${traps}; ${check} || startup; ${run};; esac; ${check} || exit 1; exec ${invoke}`;
}
export const HOOK_WRAPPER = installedWrapper(["PreToolUse"]);

/**
 * The CLI copies hookPathRefusal and hookInterpreterRefusal from packages/hooks/src/hook-wrappers.ts
 * to avoid a dependency on Hooks (MR-439 item 4, MR-440 item 2, MR-448). The doctor tests compare
 * the text between the markers byte for byte and check that both copies give the same answers.
 */
const HOOK_PATH_UNSAFE = /[$`"'\\\n\r;&|<>(){}*?[\]!#~]/, HOOK_PATH_UNSAFE_DRIVE = /[$`"'\n\r;&|<>(){}*?[\]!#~]/, WIN32_DRIVE_PATH = /^[A-Za-z]:\\[^:]*$/;
// >>> the hook-entry rule (MR-448): packages/cli/src/doctor.ts holds the same text between these markers; doctor.test compares them.
/** Why a node or launcher path may not be named in a hook entry (each reason its own code), with the plain text. */
export type HookPathRefusal = Readonly<{ code: "HOOK_PATH_UNSAFE" | "HOOK_PATH_UNC" | "HOOK_PATH_OUTSIDE_PROFILE" | "HOOK_PATH_LINKED" | "HOOK_PATH_UNREADABLE" | "HOOK_PATH_UNRESOLVED" | "HOOK_NODE_OTHER_FILE" | "HOOK_NODE_OTHER_PATH"; text: string }>;
/** A file's identity: its volume, its file index on that volume and its size (Windows: volume serial number and file id). */
export type HookFileIdentity = Readonly<{ dev: bigint; ino: bigint; size: bigint }>;
/** The file-system reads the win32 checks make (a seam for tests); undefined: the read failed, which is never taken as success (MR-448). */
export type HookPathFs = Readonly<{ isLink: (path: string) => boolean | undefined; realpath: (path: string) => string | undefined; identity: (path: string) => HookFileIdentity | undefined }>;
const NATIVE_HOOK_PATH_FS: HookPathFs = Object.freeze({
  // Node's lstat reports a Windows junction as a symbolic link too.
  isLink: (p: string) => { try { return lstatSync(p).isSymbolicLink(); } catch { return undefined; } },
  realpath: (p: string) => { try { return realpathSync.native(p); } catch { return undefined; } },
  identity: (p: string) => { try { const s = statSync(p, { bigint: true }); return s.isFile() ? { dev: s.dev, ino: s.ino, size: s.size } : undefined; } catch { return undefined; } },
});
/** The account's own profile folder: on Windows the one its sign-in token names (os.userInfo, never USERPROFILE or HOME); undefined when the OS gives none. */
export const accountProfile = (): string | undefined => { try { const home = userInfo().homedir; return home === "" ? undefined : home; } catch { return undefined; } };
/** A win32 path for comparing: one separator, none at the end, one case (Windows compares names without case). */
const win32Key = (p: string): string => p.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
/**
 * Why `path` may not be named as the node or launcher of a hook entry; undefined when it may. POSIX: a shell character
 * (HOOK_PATH_UNSAFE), nothing else. win32 (MR-439 item 4), in this order: a UNC path (`\\server\share`, `\\?\`, `\\.\`);
 * a shell character (a drive path's backslashes are separators); for the launcher only (MR-440 item 2), a path outside the
 * account's own profile (`profile`, default accountProfile(); `.` and `..` segments count as outside); a junction or
 * symbolic link at any component, or a real path that differs from the path as written. MR-448: every component's lstat
 * and the realpath must succeed; a failed read is HOOK_PATH_UNREADABLE or HOOK_PATH_UNRESOLVED, never a pass. `role`
 * "node": the interpreter, which may be outside the profile (its folder's ACL is not checked).
 */
export function hookPathRefusal(path: string, profile?: string, fs: HookPathFs = NATIVE_HOOK_PATH_FS, role: "launcher" | "node" = "launcher"): HookPathRefusal | undefined {
  const shown = JSON.stringify(path);
  const unsafe: HookPathRefusal = { code: "HOOK_PATH_UNSAFE", text: `${shown} has a character a shell would read ($, quotes, ;, |, …)` };
  if (process.platform !== "win32") return HOOK_PATH_UNSAFE.test(path) ? unsafe : undefined;
  if (/^[\\/]{2}/.test(path)) return { code: "HOOK_PATH_UNC", text: `${shown} is a network (UNC) path; on Windows a hook entry names a file on a local drive` };
  if (WIN32_DRIVE_PATH.test(path) ? HOOK_PATH_UNSAFE_DRIVE.test(path) : HOOK_PATH_UNSAFE.test(path)) return unsafe;
  const key = win32Key(path);
  // MR-440 item 2: only the launcher must be inside the profile; the node may be outside it (the MSI's C:\Program Files\nodejs).
  // That folder's ACL is not checked: trust in Program Files rests on admin ownership, which IronTrellis does not verify.
  const home = role === "launcher" ? profile ?? accountProfile() : undefined, homeKey = home === undefined ? "" : win32Key(home);
  if (role === "launcher" && (homeKey === "" || !key.startsWith(`${homeKey}\\`) || key.split("\\").some((s) => s === "." || s === ".."))) {
    return { code: "HOOK_PATH_OUTSIDE_PROFILE", text: `${shown} is outside your own profile folder (${home ?? "unknown"}); on Windows a hook entry names a launcher inside it` };
  }
  const linked = (at: string): HookPathRefusal => ({ code: "HOOK_PATH_LINKED", text: `${shown} goes through a junction or symbolic link (${at}); on Windows a hook entry names the folder itself` });
  for (let i = 1; i <= path.length; i += 1) {
    if (i < path.length && path[i] !== "\\" && path[i] !== "/") continue;
    const component = path.slice(0, i);
    if (/^[A-Za-z]:$/.test(component) || /[\\/]$/.test(component)) continue;
    const link = fs.isLink(component);
    if (link === undefined) return { code: "HOOK_PATH_UNREADABLE", text: `${shown} cannot be checked: ${component} could not be read, so it is not known to be free of junctions and links` };
    if (link) return linked(component);
  }
  const real = fs.realpath(path);
  if (real === undefined) return { code: "HOOK_PATH_UNRESOLVED", text: `${shown} cannot be checked: its real path could not be read` };
  if (win32Key(real) !== key) return linked(real);
  return undefined;
}
/**
 * MR-448: why `node` may not be the interpreter of a Claude Code hook entry on Windows; undefined when it is the trusted
 * one. Positive identity: `node` passes hookPathRefusal as a node (no UNC path, no junction or link, every read made),
 * ends in .exe, and is the same file as the Node.js executable running this check (`running`, process.execPath): the same
 * resolved path and the same volume, file index and size. That proves the entry starts the very program that is running
 * IronTrellis's JavaScript, so it is Node; install writes that program (stableNode resolves to it), and the guard, the
 * statusline, choose and doctor run under it. It reads two stats and a realpath: no hash of node.exe and no process is
 * started, so the plugin's PreToolUse check stays cheap. A node.exe the check cannot match (another program, another copy, a
 * Node other than the one running) is not the route: the plugin keeps guarding. POSIX: the shell characters only, as before.
 */
/** Test seams for the hook-entry checks: the profile, the file-system reads and the running Node (defaults: the real ones). */
export type HookCheck = Readonly<{ profile?: string; fs?: HookPathFs; running?: string }>;
export function hookInterpreterRefusal(node: string, fs: HookPathFs = NATIVE_HOOK_PATH_FS, running: string = process.execPath): HookPathRefusal | undefined {
  const path = hookPathRefusal(node, undefined, fs, "node");
  if (path !== undefined || process.platform !== "win32") return path;
  const shown = JSON.stringify(node), realRunning = fs.realpath(running), theirs = fs.identity(running), mine = fs.identity(node), real = fs.realpath(node);
  if (realRunning === undefined || theirs === undefined) return { code: "HOOK_PATH_UNRESOLVED", text: `${shown} cannot be checked: the Node.js running IronTrellis (${running}) could not be read` };
  if (mine === undefined || real === undefined) return { code: "HOOK_PATH_UNREADABLE", text: `${shown} cannot be checked: it could not be read as a file` };
  if (!/\.exe$/i.test(node)) return { code: "HOOK_NODE_OTHER_FILE", text: `${shown} is not a .exe, so it is not the Node.js running IronTrellis (${realRunning})` };
  if (mine.size !== theirs.size) return { code: "HOOK_NODE_OTHER_FILE", text: `${shown} is not the Node.js running IronTrellis (${realRunning}): it is another program` };
  if (win32Key(real) !== win32Key(realRunning) || mine.dev !== theirs.dev || mine.ino !== theirs.ino) {
    return { code: "HOOK_NODE_OTHER_PATH", text: `${shown} is not the node.exe running IronTrellis (${realRunning}): it is another file; run irontrellis-hook install claude-code --write with the Node.js you use` };
  }
  return undefined;
}
// <<< the hook-entry rule

/** The Claude Code side of the two install routes (the hooks package's route.ts has the exact check, against its own
 * launcher): whether the IronTrellis plugin is enabled, the events whose hook entry is the one install writes
 * (`/bin/sh -c '<HOOK_WRAPPER>' <absolute node> <absolute …/bin/irontrellis-hook.mjs> claude-code <Event>`, both present, exactly install's keys and
 * timeout, PreToolUse with `"onFailure": "block"` as install writes it, in a catch-all group), and any other handler that mentions irontrellis-hook. The user's settings are in
 * CLAUDE_CONFIG_DIR when that is set. On win32 (MR-439 item 4) install's entry is the exec form, `"command": <node>, "args":
 * [<launcher>, "claude-code", <Event>]` with install's keys (PreToolUse also `"onFailure": "block"`), its node the Node.js running
 * this doctor (hookInterpreterRefusal, MR-448: the rule route and install use) and its launcher passing hookPathRefusal (inside
 * the account's own profile, MR-440 item 2); an entry that fails is listed with the reason. `check` is for tests. */
export function claudeRoutes(project: string, env: Readonly<Record<string, string | undefined>>, check: HookCheck = {}): { plugin: boolean; hookEvents: string[]; unrecognized: string[] } {
  const { plugin, hookEvents, unrecognized } = inspectClaudeRoutes(project, env, check);
  return { plugin, hookEvents, unrecognized };
}

function inspectClaudeRoutes(project: string, env: Env, check: HookCheck) {
  const win32 = process.platform === "win32";
  const timeouts: Record<string, number> = { SessionStart: 30, PreToolUse: 30, Stop: 30, SessionEnd: 10 };
  // MR-478 item 2: the user's Claude Code folder is under the home Claude Code itself uses: on win32 USERPROFILE (os.homedir()),
  // elsewhere HOME (os.homedir()). Before, HOME alone: unset on Windows, so ".claude" was read RELATIVE to the working directory.
  const fromEnv = win32 ? env.USERPROFILE : env.HOME;
  const home = fromEnv !== undefined && fromEnv !== "" ? fromEnv : homedir();
  const configDir = env.CLAUDE_CONFIG_DIR !== undefined && env.CLAUDE_CONFIG_DIR !== "" && isAbsolute(env.CLAUDE_CONFIG_DIR) ? env.CLAUDE_CONFIG_DIR : join(home, ".claude");
  let plugin = false, client = false, disabledBy: string | undefined;
  const routes: HookRoute[] = [];
  const hookEvents = new Set<string>(), unrecognized: string[] = [];
  for (const file of [join(configDir, "settings.json"), join(project, ".claude", "settings.json"), join(project, ".claude", "settings.local.json")]) {
    let doc: { enabledPlugins?: unknown; hooks?: unknown; disableAllHooks?: unknown };
    try { doc = JSON.parse(readRegularFileSync(file, "utf8")) as typeof doc; } catch { continue; }
    if (!doc || typeof doc !== "object") continue;
    if (typeof doc.disableAllHooks === "boolean") disabledBy = doc.disableAllHooks ? file : undefined;
    if (doc.enabledPlugins !== null && typeof doc.enabledPlugins === "object") {
      for (const [key, value] of Object.entries(doc.enabledPlugins as Record<string, unknown>)) if (key.split("@")[0] === "irontrellis" && typeof value === "boolean") plugin = value;
    }
    if (doc.hooks === null || typeof doc.hooks !== "object") continue;
    for (const [event, groups] of Object.entries(doc.hooks as Record<string, unknown>)) {
      if (!Array.isArray(groups)) continue;
      for (const group of groups as { matcher?: unknown; hooks?: unknown }[]) {
        for (const handler of Array.isArray(group?.hooks) ? (group.hooks as Record<string, unknown>[]) : []) {
          const route = hookRoute(file, "claude-code", event, handler, group);
          if (route) routes.push(route);
          if (route?.client) client = true;
          const command = typeof handler?.command === "string" ? handler.command.trim() : "";
          if (win32) {
            const catchAllGroup = (group.matcher === undefined || group.matcher === "" || group.matcher === "*") && (sameKeys(group, ["hooks"]) || sameKeys(group, ["matcher", "hooks"]));
            const args = Array.isArray(handler?.args) && (handler.args as unknown[]).every((a) => typeof a === "string") ? (handler.args as string[]) : undefined;
            const execNode = typeof handler?.command === "string" ? handler.command : "", execLauncher = args?.[0] ?? "";
            // MR-448: the same interpreter rule as the hooks package's route and install (the Node.js running this check).
            const refusal = args === undefined ? undefined : hookInterpreterRefusal(execNode, check.fs, check.running) ?? hookPathRefusal(execLauncher, check.profile, check.fs);
            const keys = event === "PreToolUse" ? ["type", "command", "args", "timeout", "onFailure"] : ["type", "command", "args", "timeout"];
            const exactExec = args !== undefined && args.length === 3 && args[1] === "claude-code" && args[2] === event && refusal === undefined &&
              isAbsolute(execNode) && existsSync(execNode) && isAbsolute(execLauncher) && /[\\/]bin[\\/]irontrellis-hook\.mjs$/.test(execLauncher) && existsSync(execLauncher);
            if (exactExec && catchAllGroup && sameKeys(handler, keys) && handler.type === "command" && handler.timeout === timeouts[event] && (event !== "PreToolUse" || handler.onFailure === "block")) hookEvents.add(event);
            else if (JSON.stringify(handler).replace(/['"\\`^]/g, "").toLowerCase().includes("irontrellis-hook")) {
              unrecognized.push(`${file}: ${event}: ${args === undefined ? (command || JSON.stringify(handler)) : JSON.stringify([execNode, ...args])}${refusal === undefined ? "" : ` (${refusal.code}: ${refusal.text})`}`);
            }
            continue;
          }
          if (accountPlatform) {
            if (route?.supported && !route.obsolete) hookEvents.add(event);
            else if (route && !route.obsolete) unrecognized.push(`${file}: ${event}`);
            continue;
          }
          const words = commandWords(command);
          const node = words[3] ?? "", launcher = words[4] ?? "";
          const exact = words.length === 7 && words[0] === "/bin/sh" && words[1] === "-c" && words[2] === HOOK_WRAPPER && words[5] === "claude-code" && words[6] === event &&
            !/[$`"'\\;&|<>(){}*?[\]!#~]/.test(node + launcher) && isAbsolute(node) && /(^|[\\/])node(\.exe)?$/i.test(node) && existsSync(node) &&
            isAbsolute(launcher) && (/[\\/]bin[\\/]irontrellis-hook\.mjs$/.test(launcher) || (route?.client && route.supported)) && existsSync(launcher);
          const catchAll = (group.matcher === undefined || group.matcher === "" || group.matcher === "*") && (sameKeys(group, ["hooks"]) || sameKeys(group, ["matcher", "hooks"]));
          // MR-440 item 3: install's PreToolUse entry carries "onFailure": "block" (route.ts BLOCK_ON_FAILURE), and only that one.
          const keys = event === "PreToolUse" ? ["type", "command", "timeout", "onFailure"] : ["type", "command", "timeout"];
          if (exact && catchAll && sameKeys(handler, keys) && handler.type === "command" && handler.timeout === timeouts[event] && (event !== "PreToolUse" || handler.onFailure === "block")) hookEvents.add(event);
          else if (JSON.stringify(handler).replace(/['"\\`^]/g, "").toLowerCase().includes("irontrellis-hook")) unrecognized.push(`${file}: ${event}: ${command || JSON.stringify(handler)}`);
        }
      }
    }
  }
  return { plugin, hookEvents: [...hookEvents], unrecognized, client: client && disabledBy === undefined, routes, disabledBy };
}
