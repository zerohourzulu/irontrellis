/**
 * EXPERIMENTAL, opt-in and off by default: the resident guard, `irontrellis-hook daemon`. One long-lived process of the
 * user keeps each history's owner handle open and answers the hook's events over a Unix socket; the host's hook command
 * becomes the thin client `irontrellis-hook-client` (bin/irontrellis-hook-client.mjs), which runs today's hook instead
 * whenever the daemon cannot answer. Nothing changes for a user who does not start it.
 *
 * The same decision, nothing weakened: every event runs the hook's own `runHook` (config, route-session record,
 * protective rules, CONFIG_CHANGED, witness check, decideTool, refusal recording, reply text). Two inputs differ, both
 * through `HookIo`: the owner handle comes from a cache (`ownerFor`), and the protective rules read the client's
 * environment (`protectEnv`), never the daemon's. A cached handle is reused only while the files a fresh verifying open
 * trusts (the history, the side files in `TRUSTED_SUFFIXES`, the retired owner key files, and the out-of-band witness policy file) have the same
 * content (a SHA-256 of their bytes, read with bounded, non-blocking, no-follow reads: `historyContentDigest`), and every
 * entry named like the history keeps the same identity (dev, inode, mode, size, mtime ns, ctime ns); any change, the
 * guard's own writes included, means the full verifying open on the next event. Identity alone is not enough: file times
 * come from a coarse clock, so a same-size edit inside one tick can leave every identity field unchanged. A history or
 * policy reached through a symbolic link, a history beside a file a fresh open reconciles (a pending rotation, a staged
 * owner key) or an unknown side file, a directory or a side-file family over NAMESPACE_CAPS, and a trusted file that can't be hashed
 * safely are never served from the cache (the event goes to the hook), and when the
 * history's identity changes while a warm decision is made, an allow is not sent: the hook decides that event.
 *
 * What the engine reads from the process environment (the witness policy, the challenge profile, the ssh-agent socket)
 * is the daemon's own. A client whose values differ is told to run the hook (`fallback`), so its answer stays the hook's.
 *
 * Same-user mode only: the socket's directory must belong to this user with no group or other access, and the socket is
 * 0600, so only this user (and root) can connect. Node has no peer-credential call, so a separate-user mode (the daemon
 * under the owner's OS user, the agent under another) waits for a reviewed peer-identity proof; see the hooks README.
 * Requests are served one at a time: the handle is shared, and a session start writes through it.
 *
 * Wire format, one request per connection: a JSON line {v, protocol, event, stdin, env, cwd} in (`stdin`: the hook's
 * standard input as text, parsed here exactly as cli.ts parses it), a JSON line out: {stdout, stderr, exitCode} as cli.ts
 * would write them, or {fallback: reason} when the client must run the hook itself.
 */
import { createHash } from "node:crypto";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import { chmodSync, closeSync, fstatSync, lstatSync, mkdirSync, opendirSync, openSync, readSync, realpathSync, statSync, unlinkSync, constants as fsConstants } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { OWNER_KEY_VERSION, enforcementWarning, readGenesisLine, type LocalOwner } from "@ramex-labs/irontrellis";
import { CONFIG_ENV, loadConfig, type HookConfig } from "./config.ts";
import { STATE_HOME_ENV, defaultStateHome } from "./paths.ts";
import { failOpenForRoute, openOwner, replyFailure, runHook } from "./hook.ts";
import type { Protocol, Reply } from "./protocols/types.ts";
import { protocolFor } from "./protocols/index.ts";
import { HookError, hookFailureText } from "./failure-text.ts";
import { causeToken } from "./cause-token.ts";

export const DAEMON_PROTOCOL = 1;
export const MAX_REQUEST_BYTES = 4 * 1024 * 1024;
export const SOCKET_ENV = "IRONTRELLISD_SOCKET";
/**
 * IRONTRELLISD_SOCKET; else `$XDG_RUNTIME_DIR/irontrellis/irontrellisd.sock` (the per-user runtime directory, 0700 under
 * root's /run/user); else `<state home>/run/irontrellisd.sock`. Both clients apply the same rule to their own environment.
 */
export const defaultSocketPath = (env: Readonly<Record<string, string | undefined>>): string => {
  const named = env[SOCKET_ENV], runtime = env.XDG_RUNTIME_DIR;
  if (named !== undefined && named !== "") return named;
  if (runtime !== undefined && runtime.startsWith("/")) return join(runtime, "irontrellis", "irontrellisd.sock");
  return join(defaultStateHome(env), "run", "irontrellisd.sock");
};
/** What the hook reads from its environment (config.ts, paths.ts, route.ts, protect.ts): the only variables a request may carry. */
export const CLIENT_ENV: readonly string[] = Object.freeze([
  "CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CODEX_HOME", "HOME", "PATH", "SSH_AUTH_SOCK",
  CONFIG_ENV, STATE_HOME_ENV, "IRONTRELLIS_WITNESS_POLICY", "IRONTRELLIS_CHALLENGE_PROFILE",
]);
/** What the engine reads from the process environment: the daemon's own; a client with other values runs the hook. */
export const ENGINE_ENV: readonly string[] = Object.freeze(["IRONTRELLIS_WITNESS_POLICY", "IRONTRELLIS_CHALLENGE_PROFILE", "SSH_AUTH_SOCK"]);

const identity = (path: string): string => {
  const s = lstatSync(path, { bigint: true });
  return `${s.dev}:${s.ino}:${s.mode}:${s.size}:${s.mtimeNs}:${s.ctimeNs}`;
};

/** The directory walk is bounded: entries read from the history's directory, and side files named like the history. */
// Per family (Astra-Sec, GUARD-RETIRED-01 integration note 1): every rotation leaves one retired key file AND one key-event
// bundle, so one shared count stopped 256 rotations at 160. Each family has its own budget; the walk stops at the first
// family over it. `ordinarySideFiles` counts every other name like the history, the history itself excluded (21 known
// names; an unknown one makes the history ineligible anyway): 64 other names are served, the 65th is not.
export const NAMESPACE_CAPS = Object.freeze({ entries: 4096, ordinarySideFiles: 64, retiredKeys: 256, keyEventBundles: 256 });
/**
 * Retired owner key files, `<history>.owner-key.<fragment>[-N].retired.json` (signer.ts retiredOwnerKeyPathFor: the key id
 * with every character outside [A-Za-z0-9._-] replaced, then the clash suffix). The witness path reads up to 256 of them
 * (retiredOwnerKeyFilesFor), so they are trusted inputs: hashed with the others, each read capped at 64 KiB. A name that
 * starts and ends like one but has another character is not this grammar: an unknown side file (the hook decides).
 */
const RETIRED = /^\.owner-key\.[A-Za-z0-9._-]+\.retired\.json$/;
export const RETIRED_KEY_CAP = 64 * 1024;
/**
 * Side files a fresh open (or the witness path) reconciles: a rotation that crashed half-way, and staged owner keys.
 * While any is present, the history is never served from the cache (the event goes to the hook), so the reconciliation a
 * fresh open does is never skipped (Astra-Sec's read of 422dcca, the Coordinator's ruling). Retired owner key files are not
 * here: they are trusted inputs, hashed with the others (RETIRED above; GUARD-RETIRED-01, ruling (a): any change refetches).
 */
const RECONCILED = /^\.(?:rotation\.pending\.json|owner-key\.pending\.json|owner-next-key\.pending\.json)$/;
/**
 * Every other side-file name that may sit beside a history the cache serves. A name outside TRUSTED_SUFFIXES and this list
 * makes the history ineligible too (fail closed): a side file a later release starts to trust can't be skipped silently.
 */
export const UNTRUSTED_SUFFIXES: readonly string[] = Object.freeze([
  ".writer-lock", ".witness.json.lock", ".sessions", ".handovers", ".connector.json",
  // Appended by the hook when it records a denial whose resource renders tool input (hooks/src/refusals.ts); no open reads it.
  ".refusals.rendered.log",
  // A-23.2's bucket shared by the hook processes (Core refusal-counts.ts takeRefusalToken); read by the rate limit only, no open trusts it.
  ".refusals.bucket",
]);
/**
 * Key-event bundles, `<history>.key-event-<position>.bundle.json` (transparency/bundle.ts keyEventBundlePathFor): written by
 * the owner API after a key event for an offline hand-off to a witness operator (owner.ts writeBundle); no open and no
 * witness path reads them. Known non-trust names, so a rotated history is not sent to the hook for them.
 */
const KEY_EVENT_BUNDLE = /^\.key-event-(?:0|[1-9][0-9]*)\.bundle\.json$/;

type Namespace = Readonly<{ print: string }> | Readonly<{ ineligible: string }>;
/**
 * One bounded pass over the history's directory: the identity (dev, inode, mode, size, mtime ns, ctime ns) of every entry
 * named like the history, and of the witness policy file, or why the history can't be served from the cache (a directory
 * or name count over NAMESPACE_CAPS, a side file a fresh open reconciles, an unknown side file, an unreadable directory).
 * Reads no file content: content is `historyContentDigest`'s, with its own caps.
 */
export function historyNamespace(history: string, env: Readonly<Record<string, string | undefined>> = process.env): Namespace {
  const dir = dirname(history), base = basename(history);
  const names: string[] = [];
  let handle;
  try { handle = opendirSync(dir); } catch { return { ineligible: "DIRECTORY_UNREADABLE" }; }
  try {
    let scanned = 0, retired = 0, bundles = 0, ordinary = 0;
    for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) {
      if ((scanned += 1) > NAMESPACE_CAPS.entries) return { ineligible: "DIRECTORY_TOO_LARGE" };
      const name = entry.name;
      if (name !== base && !name.startsWith(`${base}.`)) continue;
      const suffix = name.slice(base.length);
      if (RETIRED.test(suffix)) { if ((retired += 1) > NAMESPACE_CAPS.retiredKeys) return { ineligible: "TOO_MANY_RETIRED_KEYS" }; }
      else if (KEY_EVENT_BUNDLE.test(suffix)) { if ((bundles += 1) > NAMESPACE_CAPS.keyEventBundles) return { ineligible: "TOO_MANY_KEY_EVENT_BUNDLES" }; }
      // The history itself is not a side file: up to 64 OTHER ordinary names are served (Astra-Sec, vm-final-01 review).
      else if (name !== base && (ordinary += 1) > NAMESPACE_CAPS.ordinarySideFiles) return { ineligible: "TOO_MANY_SIDE_FILES" };
      names.push(name);
    }
  } catch { return { ineligible: "DIRECTORY_UNREADABLE" }; } finally { try { handle.closeSync(); } catch { /* closed */ } }
  const suffixes = names.map((name) => name.slice(base.length));
  if (suffixes.some((suffix) => RECONCILED.test(suffix))) return { ineligible: "PENDING_KEY_OR_ROTATION_FILE" };
  if (suffixes.some((suffix) => !TRUSTED_SUFFIXES.includes(suffix) && !UNTRUSTED_SUFFIXES.includes(suffix) && !RETIRED.test(suffix) && !KEY_EVENT_BUNDLE.test(suffix))) return { ineligible: "UNKNOWN_SIDE_FILE" };
  const parts = names.sort().map((name) => { try { return `${name}:${identity(join(dir, name))}`; } catch { return `${name}:-`; } });
  const policy = env.IRONTRELLIS_WITNESS_POLICY;
  if (policy !== undefined && policy !== "") { try { parts.push(`policy:${identity(policy)}`); } catch { parts.push("policy:-"); } }
  return { print: parts.join("|") };
}

/** `historyNamespace` as one string (an ineligible history prints as such, so it never matches a cached entry). */
export function historyFingerprint(history: string, env: Readonly<Record<string, string | undefined>> = process.env): string {
  const found = historyNamespace(history, env);
  return "print" in found ? found.print : `ineligible:${found.ineligible}`;
}

/** The files a fresh verifying open trusts beside the history (the history itself is `""`): hashed when present, nothing else. */
export const TRUSTED_SUFFIXES: readonly string[] = Object.freeze([
  "", ".head", ".anchors", ".state", ".state.journal", ".witness.json", ".migrated", ".owner-key.json", ".owner-next-key.json",
  ".rekor-publisher.pem", ".dispositions.jsonl", ".dispositions-binding.json", ".refusals.spool", ".refusals.log", ".refusals.ratelimited",
  // CHECKPOINT-READER-PINS (Astra-Sec 20261110T205237Z item 4): the per-reader pin cache is a resume input: hashed like the
  // other trusted files, at its own 1 MiB cap (the cache's bound), so any change to it means a fresh open.
  ".reader-pins",
]);
/** Read caps: the history up to the format's 1 GiB limit, the reader-pin cache up to its 1 MiB bound, any other trusted file up to 64 MiB. Beyond them: no reuse. */
export const DIGEST_CAPS = Object.freeze({ history: 1024 * 1024 * 1024, readerPins: 1024 * 1024, other: 64 * 1024 * 1024 });
const capFor = (suffix: string): number => suffix === "" ? DIGEST_CAPS.history : suffix === ".reader-pins" ? DIGEST_CAPS.readerPins : DIGEST_CAPS.other;
class NotHashable extends Error {}
/**
 * SHA-256 of one trusted file, or "absent". Opened with O_NONBLOCK and O_NOFOLLOW (a FIFO or device can't block the
 * daemon; a link is never followed); the SAME descriptor must be a regular file; exactly the size found first is read,
 * and the descriptor must show the same identity and size afterwards. Anything else is NotHashable (no reuse).
 */
const boundedFileDigest = (path: string, cap: number): string => {
  let fd: number;
  try { fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0) | (fsConstants.O_NOFOLLOW ?? 0)); } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return "absent";
    throw new NotHashable(`cannot open ${path}`);
  }
  try {
    const before = fstatSync(fd, { bigint: true });
    if (!before.isFile()) throw new NotHashable(`${path} is not a regular file`);
    if (before.size > BigInt(cap)) throw new NotHashable(`${path} is over the ${cap}-byte cap`);
    const size = Number(before.size), hasher = createHash("sha256"), buffer = Buffer.allocUnsafe(Math.min(1024 * 1024, Math.max(1, size)));
    for (let position = 0; position < size;) {
      const count = readSync(fd, buffer, 0, Math.min(buffer.length, size - position), position);
      if (count === 0) throw new NotHashable(`${path} shrank while it was read`);
      hasher.update(buffer.subarray(0, count));
      position += count;
    }
    const after = fstatSync(fd, { bigint: true });
    if (after.size !== before.size || after.ino !== before.ino || after.dev !== before.dev || after.mtimeNs !== before.mtimeNs || after.ctimeNs !== before.ctimeNs) {
      throw new NotHashable(`${path} changed while it was read`);
    }
    return hasher.digest("hex");
  } finally { closeSync(fd); }
};

/** The retired-key suffixes beside `history`, sorted; one bounded directory pass. Over a cap: NotHashable (the hook decides). */
function retiredSuffixes(history: string): string[] {
  const dir = dirname(history), base = basename(history), found: string[] = [];
  let handle;
  try { handle = opendirSync(dir); } catch { throw new NotHashable(`cannot list ${dir}`); }
  try {
    let scanned = 0;
    for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) {
      if ((scanned += 1) > NAMESPACE_CAPS.entries) throw new NotHashable(`${dir} holds more than ${NAMESPACE_CAPS.entries} entries`);
      if (!entry.name.startsWith(`${base}.`)) continue;
      const suffix = entry.name.slice(base.length);
      if (!RETIRED.test(suffix)) continue;
      if (found.length >= NAMESPACE_CAPS.retiredKeys) throw new NotHashable(`more than ${NAMESPACE_CAPS.retiredKeys} retired key files beside ${history}`);
      found.push(suffix);
    }
  } finally { try { handle.closeSync(); } catch { /* closed */ } }
  return found.sort();
}

/**
 * The CONTENT of what a fresh verifying open trusts: a SHA-256 over the bytes of the history and of each trusted side file
 * (`TRUSTED_SUFFIXES`) and of the out-of-band witness policy file, read with bounded, non-blocking, no-follow reads. A warm
 * handle is reused only while this matches the value taken when the handle was verified; file identity
 * (`historyFingerprint`) is only an early "changed" signal: on Linux, file times come from a coarse clock, so a same-size edit
 * inside one tick can leave dev, inode, size, mtime and ctime all unchanged (measured on irontrellistest, 9 Nov 2026: 748 of
 * 2,000 such edits). `undefined` when a file can't be hashed safely (not regular, over its cap, changing while read): then
 * nothing is reused or cached. The cost is about 0.5 ms per MiB (docs/reference/hooks-resident-guard.md).
 */
export function historyContentDigest(history: string, env: Readonly<Record<string, string | undefined>> = process.env): string | undefined {
  const hasher = createHash("sha256");
  try {
    for (const suffix of TRUSTED_SUFFIXES) hasher.update(`${suffix}:${boundedFileDigest(`${history}${suffix}`, capFor(suffix))}\n`);
    // Every retired owner key file, by name, in name order (the set itself is trusted: one added or removed changes this).
    for (const suffix of retiredSuffixes(history)) hasher.update(`${suffix}:${boundedFileDigest(`${history}${suffix}`, RETIRED_KEY_CAP)}\n`);
    const policy = env.IRONTRELLIS_WITNESS_POLICY;
    if (policy !== undefined && policy !== "") hasher.update(`policy:${boundedFileDigest(policy, DIGEST_CAPS.other)}\n`);
  } catch (error) {
    if (error instanceof NotHashable) return undefined;
    throw error;
  }
  return hasher.digest("hex");
}

/**
 * Why the daemon may not serve this history from a cache, or undefined when it may. A symbolic link in any component of
 * the history path or of the witness policy path (the verifying open follows links to targets and their side files that
 * the digest, which never follows a link, would not cover: judged by comparing each path with its canonical form), or
 * anything `historyNamespace` refuses.
 */
export function cacheIneligibleReason(history: string, env: Readonly<Record<string, string | undefined>> = process.env): string | undefined {
  const canonical = (path: string): boolean => { try { return realpathSync(path) === resolve(path); } catch { return false; } };
  if (!canonical(history)) return "SYMLINKED_PATH";
  const policy = env.IRONTRELLIS_WITNESS_POLICY;
  if (policy !== undefined && policy !== "" && !canonical(policy)) return "SYMLINKED_PATH";
  const found = historyNamespace(history, env);
  if ("ineligible" in found) return found.ineligible;
  return ownerSignerIneligible(history);
}

/**
 * Only a plain local owner key file (key material, `OWNER_KEY_VERSION`) may be served from the cache. A key reference
 * (ssh-agent, a command, Vault Transit or any custody backend) signs through the daemon's own process environment (the
 * command's base variables and `passEnv` names; VAULT_TOKEN, VAULT_NAMESPACE, VAULT_CACERT, HOME's .vault-token;
 * SSH_AUTH_SOCK), which the client neither sends nor can be compared on: such a history always goes to the hook
 * (Astra-Sec's read of 6942b65, the Coordinator's ruling). Read with the same bounded, no-follow, regular-only rules as the
 * digest; a key file that can't be read or parsed that way also goes to the hook. No key file: the handle signs nothing.
 */
const OWNER_KEY_CAP = 64 * 1024;
function ownerSignerIneligible(history: string): string | undefined {
  const path = `${history}.owner-key.json`;
  let fd: number;
  try { fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0) | (fsConstants.O_NOFOLLOW ?? 0)); } catch (error) {
    return (error as NodeJS.ErrnoException)?.code === "ENOENT" ? undefined : "OWNER_KEY_UNREADABLE";
  }
  let text: string;
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > OWNER_KEY_CAP) return "OWNER_KEY_UNREADABLE";
    const buffer = Buffer.alloc(st.size);
    let read = 0;
    while (read < st.size) { const n = readSync(fd, buffer, read, st.size - read, read); if (n === 0) break; read += n; }
    text = buffer.subarray(0, read).toString("utf8");
  } catch { return "OWNER_KEY_UNREADABLE"; } finally { closeSync(fd); }
  let version: unknown;
  try { version = (JSON.parse(text) as { version?: unknown } | null)?.version; } catch { return "OWNER_KEY_UNREADABLE"; }
  return version === OWNER_KEY_VERSION ? undefined : "KEY_REFERENCE_SIGNER";
}
export const cacheEligible = (history: string, env: Readonly<Record<string, string | undefined>> = process.env): boolean => cacheIneligibleReason(history, env) === undefined;

type Entry = { owner: LocalOwner; print: string; digest: string };
const closeOwner = (owner: LocalOwner): void => { (owner as { close?: () => void }).close?.(); };

/** Warm owner handles, one per (history, owner, controller, domain, historyId). */
export class OwnerCache {
  readonly #entries = new Map<string, Entry>();
  /** Handles opened for one event without being cached (not eligible, or not stable while opened): closed on the next call. */
  #transient: LocalOwner[] = [];
  /** The cached entry the last ownerFor call served, for the identity re-check after the decision (`confirmServed`). */
  #served: { key: string; print: string } | undefined;
  readonly stats = { hits: 0, opens: 0 };
  /** The identity check (an early "changed" signal only). Replaceable in tests, to simulate a coarse file clock. */
  readonly #fingerprint: (history: string) => string;
  constructor(options: Readonly<{ fingerprint?: (history: string) => string }> = {}) {
    this.#fingerprint = options.fingerprint ?? ((history) => historyFingerprint(history));
  }

  /**
   * The content digest for the event about to be decided, taken before the hook runs: `undefined` when a trusted file can't
   * be hashed safely (answerRequest then sends the event to the hook). The next ownerFor for the same history uses it, so
   * an event is hashed once before its open or reuse.
   */
  prepare(history: string, env: Readonly<Record<string, string | undefined>> = process.env): string | undefined {
    const digest = historyContentDigest(history, env);
    this.#prepared = digest === undefined ? undefined : { history, digest };
    return digest;
  }
  #prepared: { history: string; digest: string } | undefined;
  #takePrepared(history: string): string | undefined {
    const prepared = this.#prepared;
    this.#prepared = undefined;
    return prepared !== undefined && prepared.history === history ? prepared.digest : undefined;
  }

  readonly ownerFor = (config: HookConfig, now: () => number, onWarning: (warning: string) => void): LocalOwner => {
    for (const owner of this.#transient.splice(0)) closeOwner(owner);
    const prepared = this.#takePrepared(config.history);
    this.#served = undefined;
    // A history or witness policy reached through a symbolic link is never served from the cache (answerRequest sends such
    // an event to the ordinary hook before it gets here; this keeps the cache safe for any other caller too).
    if (!cacheEligible(config.history)) return this.#fresh(config, now, onWarning);
    const key = JSON.stringify([config.history, config.owner, config.controller, config.domain ?? null, config.historyId ?? null]);
    const before = this.#fingerprint(config.history);
    const hit = this.#entries.get(key);
    // Identity is only an early "changed" signal; the content digest decides reuse (no reliance on file-time resolution).
    const digestBefore = hit !== undefined && hit.print === before ? prepared ?? historyContentDigest(config.history) : undefined;
    if (hit !== undefined && hit.print === before && digestBefore !== undefined && digestBefore === hit.digest) {
      // What openOwner does on every open besides the open itself: the A-41 opt-in warning, read from line 0.
      const warning = enforcementWarning(config.history, readGenesisLine(config.history)?.format, config.enforceFromReadOnlyHistory);
      if (warning !== undefined) onWarning(warning);
      this.stats.hits += 1;
      this.#served = { key, print: before };
      return hit.owner;
    }
    if (hit !== undefined) { this.#entries.delete(key); closeOwner(hit.owner); }
    const contentBefore = digestBefore ?? prepared ?? historyContentDigest(config.history);
    const owner = openOwner(config, now, "enforce", onWarning);
    this.stats.opens += 1;
    // Cached only if nothing changed while it was opened, by identity and by content (an open may rewrite the snapshot:
    // then the next event reopens once), and only when every trusted file could be hashed safely.
    const after = this.#fingerprint(config.history), contentAfter = historyContentDigest(config.history);
    if (after === before && contentAfter !== undefined && contentAfter === contentBefore) {
      this.#entries.set(key, { owner, print: after, digest: contentAfter });
      this.#served = { key, print: after };
    } else this.#transient.push(owner);
    return owner;
  };

  /** A verifying open for this event only, as the ordinary hook does; never cached. */
  #fresh(config: HookConfig, now: () => number, onWarning: (warning: string) => void): LocalOwner {
    const owner = openOwner(config, now, "enforce", onWarning);
    this.stats.opens += 1;
    this.#transient.push(owner);
    return owner;
  }

  /**
   * After a decision: whether the history the served cached handle stood for still has the identity it had when it was
   * served. When it doesn't, the entry is dropped (the next event opens afresh) and the caller must not emit an allow.
   * `true` when no cached entry served the event (a fresh open is the ordinary hook's own window).
   */
  confirmServed(history: string): boolean {
    const served = this.#served;
    this.#served = undefined;
    if (served === undefined) return true;
    if (this.#fingerprint(history) === served.print) return true;
    const entry = this.#entries.get(served.key);
    if (entry !== undefined) { this.#entries.delete(served.key); closeOwner(entry.owner); }
    return false;
  }

  close(): void {
    for (const { owner } of this.#entries.values()) closeOwner(owner);
    this.#entries.clear();
    for (const owner of this.#transient.splice(0)) closeOwner(owner);
  }
}

export type DaemonReply = Readonly<{ stdout: string; stderr: string; exitCode: number }> | Readonly<{ fallback: string }>;

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const isEnv = (v: unknown): v is Record<string, string> => isRecord(v) && Object.values(v).every((x) => typeof x === "string");

/** As cli.ts `emit` writes a reply: stdout as given; a non-empty stderr always ends with a newline (cli.ts `err`). */
const emitted = (reply: Reply): DaemonReply =>
  ({ stdout: reply.stdout, stderr: reply.stderr === "" || reply.stderr.endsWith("\n") ? reply.stderr : `${reply.stderr}\n`, exitCode: reply.exitCode });

/**
 * Answer one request as `irontrellis-hook <agent> <event>` would (cli.ts main → runHook), with a warm owner handle; or
 * tell the client to run the hook itself when this process could answer differently (an unknown agent or event, whose
 * wording is cli.ts's; engine settings that differ from the client's).
 */
export async function answerRequest(cache: OwnerCache, raw: unknown, daemonEnv: Readonly<Record<string, string | undefined>> = process.env): Promise<DaemonReply> {
  if (!isRecord(raw) || raw.v !== DAEMON_PROTOCOL || typeof raw.protocol !== "string" || typeof raw.event !== "string" || typeof raw.stdin !== "string" || !isEnv(raw.env) || typeof raw.cwd !== "string") {
    return { fallback: "MALFORMED_REQUEST" };
  }
  const { protocol: agent, event, stdin, cwd } = raw as { protocol: string; event: string; stdin: string; cwd: string };
  const protocol = protocolFor(agent);
  if (protocol === undefined || !protocol.events.includes(event)) return { fallback: "UNKNOWN_AGENT_OR_EVENT" };
  const sent = raw.env as Record<string, string>;
  const env: Record<string, string> = {};
  for (const name of CLIENT_ENV) if (Object.hasOwn(sent, name)) env[name] = sent[name]!;
  for (const name of ENGINE_ENV) if ((env[name] ?? "") !== (daemonEnv[name] ?? "")) return { fallback: `ENGINE_ENV ${name}` };
  Object.freeze(env);
  // cli.ts: a tool event the hook cannot read is refused (exit 2 / deny) unless the config says failOpen.
  const isToolEvent = protocol.toolEvents.includes(event);
  const unreadable = (message: string): DaemonReply => emitted(replyFailure(protocol, hookFailureText(new HookError(message, "HOOK_INPUT_INVALID")), isToolEvent, isToolEvent && failOpenForRoute(env, cwd)));
  let payload: unknown;
  try { payload = stdin.trim() === "" ? {} : JSON.parse(stdin); } catch { return unreadable(`stdin is not JSON (${event})`); }
  if (!isRecord(payload)) return unreadable(`stdin must be a JSON object (${event})`);
  // A history or witness policy reached through a symbolic link: the ordinary hook decides (the cache never serves it).
  // The config is found exactly as runHook finds it; when it can't be, runHook gives the same refusal either way.
  const history = historyFor(protocol, event, payload, env, cwd);
  const ineligible = history === undefined ? undefined : cacheIneligibleReason(history, daemonEnv);
  if (ineligible !== undefined) return { fallback: ineligible };
  // A trusted file that can't be hashed safely (over its cap, not a regular file, a link, changing while read): the hook decides.
  if (history !== undefined && cache.prepare(history, daemonEnv) === undefined) return { fallback: "NOT_HASHABLE" };
  // The verdict, seen as runHook replies, for the identity re-check after the decision.
  let verdict: string | undefined;
  const watched: Protocol = Object.create(protocol, {
    replyTool: { value: (...args: Parameters<Protocol["replyTool"]>) => { verdict = args[1].verdict; return protocol.replyTool(...args); } },
  });
  let reply: DaemonReply;
  try {
    reply = emitted(await runHook(watched, event, payload, { env, cwd, now: () => Date.now(), ownerFor: cache.ownerFor, protectEnv: env }));
  } catch (error) {
    // f22 step 6 (MR-193): the error's closed cause, never its message.
    reply = unreadable(`the hook could not answer this event (${causeToken(error)})`);
  }
  // After the decision, before the reply leaves: if the history a cached handle stood for changed identity meanwhile, the
  // entry is dropped, and anything but a refusal goes back to the ordinary hook (docs/reference/hooks-resident-guard.md).
  const unchanged = history === undefined || cache.confirmServed(history);
  if (!unchanged && verdict !== undefined && verdict !== "deny") return { fallback: "CHANGED_DURING_DECISION" };
  return reply;
}

/** The configured history for this event, found as runHook finds its config; undefined when runHook would not open one. */
function historyFor(protocol: Protocol, eventName: string, payload: Readonly<Record<string, unknown>>, env: Readonly<Record<string, string>>, cwd: string): string | undefined {
  try {
    const event = protocol.parse(eventName, payload);
    if (event.kind === "ignored" || event.kind === "malformed") return undefined;
    const routeDir = env.CLAUDE_PROJECT_DIR !== undefined && env.CLAUDE_PROJECT_DIR !== "" && isAbsolute(env.CLAUDE_PROJECT_DIR) ? env.CLAUDE_PROJECT_DIR : undefined;
    return (routeDir !== undefined ? loadConfig(env, routeDir) : loadConfig(env, cwd, event.cwd)).history;
  } catch { return undefined; }
}

/**
 * Why another user could move the socket's directory aside, or undefined: every directory above `dir` (symlinks
 * resolved) must belong to this user or root and be writable by nobody else, unless it is root's and sticky (/tmp).
 * The client applies the same rule before it connects (bin/irontrellis-hook-client.mjs).
 */
export function unsafeAncestor(dir: string, uid: number | undefined = process.getuid?.()): string | undefined {
  let at = realpathSync(dir);
  for (let parent = dirname(at); parent !== at; at = parent, parent = dirname(at)) {
    const s = statSync(parent);
    if (s.uid !== uid && s.uid !== 0) return `${parent} belongs to uid ${s.uid}`;
    if ((s.mode & 0o022) !== 0 && !((s.mode & 0o1000) !== 0 && s.uid === 0)) return `${parent} is writable by others (mode ${(s.mode & 0o7777).toString(8)})`;
  }
  return undefined;
}

/** The socket directory must be this user's alone (no group or other bits), under directories only this user or root can change; created 0700 when missing. */
function checkSocketDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const s = lstatSync(dir);
  const uid = process.getuid?.();
  if (!s.isDirectory()) throw new HookError(`irontrellis-hook daemon: ${dir} is not a directory`);
  if (uid !== undefined && s.uid !== uid) throw new HookError(`irontrellis-hook daemon: ${dir} belongs to uid ${s.uid}, not this user (${uid})`);
  if ((s.mode & 0o077) !== 0) throw new HookError(`irontrellis-hook daemon: ${dir} has mode ${(s.mode & 0o777).toString(8)}; it must be 700 (no group or other access)`);
  const unsafe = unsafeAncestor(dir, uid);
  if (unsafe !== undefined) throw new HookError(`irontrellis-hook daemon: ${unsafe}, so another user could replace ${dir}; put the socket under directories only you (or root) can write (XDG_RUNTIME_DIR, or IRONTRELLISD_SOCKET on both sides; or create them with umask 022)`);
}

/** A socket at `path` that a live daemon answers on: true; a stale one (connection refused): false. */
const answering = (path: string): Promise<boolean> => new Promise((resolve) => {
  const probe = createConnection(path);
  probe.once("connect", () => { probe.destroy(); resolve(true); });
  probe.once("error", () => resolve(false));
});

export type Daemon = Readonly<{ server: Server; cache: OwnerCache; socketPath: string; stats: { answered: number; fallbacks: number }; close: () => Promise<void> }>;

/** Start serving on the Unix socket `socketPath`. Refuses a directory others can reach and a socket a live daemon holds. */
export async function startDaemon(socketPath: string): Promise<Daemon> {
  if (process.platform === "win32") throw new HookError("irontrellis-hook daemon: Unix sockets only; not on Windows");
  checkSocketDir(dirname(socketPath));
  try {
    const s = lstatSync(socketPath);
    if (!s.isSocket() || s.uid !== process.getuid?.()) throw new HookError(`irontrellis-hook daemon: ${socketPath} exists and is not this user's socket`);
    if (await answering(socketPath)) throw new HookError(`irontrellis-hook daemon: a daemon already answers on ${socketPath}`);
    unlinkSync(socketPath); // a stale socket of an earlier daemon
  } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  const cache = new OwnerCache();
  const stats = { answered: 0, fallbacks: 0 };
  let queue: Promise<unknown> = Promise.resolve();
  const serve = (socket: Socket): void => {
    const chunks: Buffer[] = [];
    let size = 0, done = false;
    socket.setTimeout(30_000, () => socket.destroy());
    socket.on("error", () => { /* the client went away */ });
    socket.on("data", (chunk: Buffer) => {
      if (done) return;
      size += chunk.length;
      if (size > MAX_REQUEST_BYTES) { done = true; socket.end(`${JSON.stringify({ fallback: "REQUEST_TOO_LARGE" })}\n`); return; }
      chunks.push(chunk);
      if (chunk.indexOf(0x0a) === -1) return;
      done = true;
      const line = Buffer.concat(chunks).toString("utf8").split("\n", 1)[0]!;
      queue = queue.then(async () => {
        let reply: DaemonReply;
        try { reply = await answerRequest(cache, JSON.parse(line)); } catch { reply = { fallback: "DAEMON_ERROR" }; }
        if ("fallback" in reply) stats.fallbacks += 1; else stats.answered += 1;
        socket.end(`${JSON.stringify(reply)}\n`);
      });
    });
  };
  const server = createServer({ allowHalfOpen: false }, serve);
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(socketPath, () => resolve()); });
  chmodSync(socketPath, 0o600);
  const close = async (): Promise<void> => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await queue.catch(() => undefined);
    cache.close();
    try { unlinkSync(socketPath); } catch { /* gone */ }
  };
  return { server, cache, socketPath, stats, close };
}
