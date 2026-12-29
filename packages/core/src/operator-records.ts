/**
 * f25 (SPEC-F25-02 with ERRATUM-01): the operator-record store on Linux and macOS, the account and sign-in facts read from
 * the operating system, the session key, the per-account cache, and the one refusal writer every surface calls.
 *
 * It extends SPEC-F24-06 section 3B (windows-rotation.ts): the same line envelope ("irontrellis-operator-record/1"), new kinds,
 * and on Linux and macOS a place of its own: a per-account store under the account's IronTrellis home, and a shared
 * machine store only where an administrator made one (operator-store init --shared --group). On Windows every line goes to
 * the f24 store under %ProgramData%: f24's writer (appendOperatorRecord) when a helper read is at hand, otherwise f25's writer
 * appends to this account's own <SID>.jsonl there, found by the file id the full brief (or the digest's first-time set-up,
 * MR-275) recorded in the cache. There is no per-account fallback on Windows: until that set-up has run, a line is not written
 * and is counted as not recorded (MR-274).
 *
 * Names come from the operating system only (MR-213, MR-214): os.userInfo(), the logind record, /etc/passwd, ps. No
 * environment variable is ever a source of a name, an id, a host or (under sudo) a home folder. Nothing here throws into a
 * caller: every writer returns whether its line was written, and why not as a closed cause.
 *
 * Records here are advisory and unsigned (section 12): an account can change the records it wrote.
 */
import { createHash, randomBytes } from "node:crypto";
import { hookAccountSettings } from "./hook-account-settings.ts";
export { withHookAccountSettings, accountRefusalOperation, takeRenderedRefusal, type HookAccountSettings } from "./hook-account-settings.ts";
import * as childProcess from "node:child_process";
import * as fs from "node:fs";
import { constants } from "node:fs";
import * as os from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { TEST_ENV, TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";
import { closedWithLine, endsInsideLine, endsInsideLineAt, OPERATOR_RECORD_VERSION } from "./windows-rotation.ts";
import { openNewFileAtName, windowsInoExact, windowsUserSid, writeAllSync } from "./platform.ts";
import { printable, printableName } from "./printable.ts";
export { printable, printableName };
export { installOwner, newInstallOwner } from "./install-owner.ts";
export { isRefusedBeforeOperation } from "./before-operation.ts";
export { hookInitReceipt } from "./hook-init-receipt.ts";
export { claudeManagedHookReview, claudePluginReview, claudePluginSelection, pluginUnverified } from "./claude-plugin-settings.ts";
export { projectPolicyReview, decidingUserPolicies, overlappingHookEntries, type PolicyBaseline, type PolicySource } from "./hook-policy-review.ts";

export { OPERATOR_RECORD_VERSION };
export const OPERATOR_STATE_VERSION = "irontrellis-operator-state/1";
/** The longest line a writer writes and a reader reads (section 5). */
export const LINE_LIMIT = 2048;
/** The cache's size limit (S5). */
export const CACHE_LIMIT = 64 * 1024;
/** Earlier builds trimmed the state to CACHE_LIMIT characters, not bytes: with letters outside ASCII it could be up to three
 * times as large in bytes. Such a file is still read; the next write trims it to CACHE_LIMIT bytes. */
const CACHE_READ_LIMIT = 3 * CACHE_LIMIT;
/** S6 items 4 and 5, S3 item 4: a session or an account is briefed again after 8 hours. */
export const REBRIEF_MS = 8 * 60 * 60 * 1000;
/** S3 item 5: a parent-pid entry is reused for 15 minutes at most. */
export const PARENT_ENTRY_MS = 15 * 60 * 1000;
/** S6 item 4: the repeat rule. */
export const REPEAT_MS = 10 * 60 * 1000;
/** S3 items 2 and 3: the session child's time limit. */
export const SESSION_CHILD_MS = 2000;
/** P6. */
export const REFUSAL_DAILY_CAP = 1000;
export const SHOWN_CAP_PER_8H = 3;
export const ACK_DAILY_CAP = 100;
/** L1 item 2: the shared machine store's constant places. */
export const SHARED_STORE_LINUX = "/var/lib/irontrellis/operator-records";
export const SHARED_STORE_MACOS = "/Library/Application Support/IronTrellis/operator-records";
/** E4: the shared folder's mode, setgid plus sticky. */
export const SHARED_FOLDER_MODE = 0o3770;

export type Surface = "irontrellis" | "irontrellis-mcp-ops" | "irontrellis-mcp-gateway" | "mcp-client" | "irontrellis-hook" | "irontrellis-witness" | "irontrellis-evidence";
export type Effect = "none" | "possible" | "recorded";
/** Why a line could not be written (P9): closed, and said in plain words by notRecordedWords. */
export type NotRecordedCause = "STORE_NOT_YOURS" | "STORE_NOT_PRIVATE" | "STORE_NOT_WRITABLE" | "DISK_FULL" | "LINE_TOO_LARGE" | "OVER_DAILY_LIMIT" | "NOT_CONFIRMED";
export const NOT_RECORDED_WORDS: Readonly<Record<NotRecordedCause, string>> = Object.freeze({
  STORE_NOT_YOURS: "the record folder or file is owned by another account",
  STORE_NOT_PRIVATE: "the record folder or file can be read or changed by other accounts",
  STORE_NOT_WRITABLE: "the record folder could not be written",
  DISK_FULL: "the disk is full",
  LINE_TOO_LARGE: "the record was too large",
  OVER_DAILY_LIMIT: "the day's limit of records was reached; it was counted",
  NOT_CONFIRMED: "the line was written, but closing its file failed, so it is not certain that it was kept",
});
export type AccountRef = Readonly<{ id?: string; name?: string }>;
export type LogonKind = "console" | "remote-desktop" | "ssh" | "service" | "unknown";
export type Logon = Readonly<{ kind: LogonKind; source: string }>;

// ---------------------------------------------------------------- test seams (#test-seams; inert in a published build)
export type OperatorSeams = Readonly<{
  platform?: string;
  /** standard input and standard error are terminals. */
  tty?: boolean;
  /** the clock, in ms since 1970. */
  now?: number;
  /** a prefix for the files read from /proc, /run, /etc (Linux). */
  root?: string;
  /** what os.userInfo() gives; null: it throws (no account entry). */
  user?: Readonly<{ username?: string | null; uid?: number | null; homedir?: string }> | null;
  /** the macOS ps child's output ("hang": the child is replaced by one that never ends). */
  ps?: string;
  /** the Windows whoami /logonid child's output, or "hang". */
  whoami?: string;
  /** the shared store's folder instead of the constant one. */
  shared?: string;
  /** the event bound of section 13 X3, lowered. */
  maxEvents?: number;
  /** the store read cap per file (X3), lowered. */
  storeReadCap?: number;
  /** the build of a briefing is made to fail, or to take this long (S6 item 6, G5). */
  buildThrow?: boolean;
  buildDelayMs?: number;
  /** MR-275: the Windows record set-up the digest runs the first time: it throws, takes this long, or gives these facts. */
  windowsSetup?: Readonly<{ throw?: boolean; delayMs?: number; facts?: WindowsRecordFacts; blocked?: string }>;
  /** appends fail as on a full disk (test 27). */
  fullDisk?: boolean;
  /** getent's answers ("passwd:<uid>" or "group:<name>" to its output line) instead of the child. */
  getent?: Readonly<Record<string, string>>;
  /** the stores' total read bound (section 13), lowered. */
  storeTotalCap?: number;
  /** the uid doctor reads as the hook configuration's owner (D1's other-account finding without root). */
  hookConfigOwner?: number;
  /** the Windows SID (a stand-in for f21's whoami /user read). */
  windowsSid?: string;
  /** a file to which every file call of f25 is appended as one JSON line (tests 2, 11, 44, 45). */
  trace?: string;
}>;
let registered: OperatorSeams = Object.freeze(Object.create(null) as OperatorSeams);
ownSeam(TEST_HOOKS, "register")?.("setOperatorSeamsForTests", (values?: OperatorSeams) => {
  registered = Object.freeze(Object.assign(Object.create(null) as OperatorSeams, values ?? {}));
});
let envSeamText: string | undefined, envSeams: OperatorSeams = Object.freeze(Object.create(null) as OperatorSeams);
/** The seams in force: those a test registered in this process, over those a test gave a child (IRONTRELLIS_TEST_F25). */
export function operatorSeams(): OperatorSeams {
  const text = ownSeam(TEST_ENV, "envValue")?.("IRONTRELLIS_TEST_F25");
  if (text !== envSeamText) {
    envSeamText = text;
    try { envSeams = Object.freeze(Object.assign(Object.create(null) as OperatorSeams, text === undefined || text === "" ? {} : JSON.parse(text) as object)); }
    catch { envSeams = Object.freeze(Object.create(null) as OperatorSeams); }
  }
  return Object.keys(registered).length === 0 ? envSeams : Object.freeze({ ...envSeams, ...registered });
}
/** Tests count file calls (X1): one JSON line per call, to the seam's file. Nothing in a published build. */
export function trace(op: string, detail?: string): void {
  const file = operatorSeams().trace;
  if (file === undefined) return;
  try {
    const fd = fs.openSync(file, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NONBLOCK ?? 0), 0o600);
    try { fs.writeSync(fd, JSON.stringify({ op, ...(detail === undefined ? {} : { detail }), pid: process.pid }) + "\n"); } finally { fs.closeSync(fd); }
  } catch { /* a test's counter only */ }
}
export const nowMs = (): number => operatorSeams().now ?? Date.now();
export const operatorPlatform = (): string => operatorSeams().platform ?? process.platform;
const rootPath = (path: string): string => { const r = operatorSeams().root; return r === undefined ? path : join(r, path); };
/** S4: interactive when standard input and standard error are both terminals. No environment variable changes this. */
export const interactiveTerminal = (): boolean => operatorSeams().tty ?? (process.stdin.isTTY === true && process.stderr.isTTY === true);

// ---------------------------------------------------------------- the account (S1)
export type EffectiveAccount = Readonly<{ uid?: number; name?: string; id?: string; databaseHome?: string }>;
/** S1 items 1 and 2: os.userInfo() for the effective uid; a missing name is left out, never replaced. */
export function effectiveAccount(): EffectiveAccount {
  const seam = operatorSeams().user;
  let username: string | null | undefined, uid: number | null | undefined, homedir: string | undefined;
  if (seam === null) { username = null; uid = typeof process.getuid === "function" ? process.getuid() : null; }
  else if (seam !== undefined) { username = seam.username; uid = seam.uid; homedir = seam.homedir; }
  else {
    try { const info = os.userInfo(); username = info.username; uid = info.uid >= 0 ? info.uid : null; homedir = info.homedir; }
    catch { username = null; uid = typeof process.getuid === "function" ? process.getuid() : null; }
  }
  const out: { uid?: number; name?: string; id?: string; databaseHome?: string } = {};
  if (typeof uid === "number" && uid >= 0) { out.uid = uid; out.id = "uid:" + uid; }
  // Windows (section 5): the id is the SID, from the cache the full brief wrote, else f21's once-per-process whoami /user.
  if (operatorPlatform() === "win32" && seam === undefined) { const sid = windowsSid(); if (sid !== undefined) out.id = sid; }
  if (typeof username === "string" && username !== "") out.name = username;
  if (typeof homedir === "string" && homedir !== "") out.databaseHome = homedir;
  return Object.freeze(out);
}
let sidOnce: string | null | undefined;
function windowsSid(): string | undefined {
  if (sidOnce !== undefined) return sidOnce ?? undefined;
  const seam = operatorSeams().windowsSid;
  if (seam !== undefined) { sidOnce = seam; return seam; }
  const home = operatorHome(false);
  const cached = readCache(home).windows?.sid;
  if (cached !== undefined) { sidOnce = cached; return cached; }
  try { sidOnce = windowsUserSid(fs.existsSync(home) ? home : os.tmpdir()); } catch { sidOnce = null; }
  return sidOnce ?? undefined;
}
/** "an account this computer did not name (uid <n>)", "an account this computer did not identify", or the name (S1 item 2). */
/** H2, MR-244 N4: the shared printable (printable.ts), under the name the f25 callers use. */
export const safeText = (value: unknown, cap = 80): string => printable(value, cap);
export function accountWords(a: Readonly<{ id?: string; name?: string }> | undefined): string {
  const name = printableName(a?.name, 64);
  if (name !== undefined) return name;
  const uid = a?.id !== undefined && /^uid:\d+$/.test(a.id) ? a.id.slice(4) : undefined;
  if (uid !== undefined) return "an account this computer did not name (uid " + uid + ")";
  if (a?.id !== undefined && /^S-1-[0-9-]+$/.test(a.id)) return "an account this computer did not name (" + a.id + ")";
  return "an account this computer did not identify";
}
export const accountRef = (a: EffectiveAccount): AccountRef => Object.freeze({ ...(a.id === undefined ? {} : { id: a.id }), ...(a.name === undefined ? {} : { name: a.name }) });
const readSmall = (path: string, limit = 64 * 1024): string | undefined => {
  try {
    const fd = fs.openSync(rootPath(path), constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    try { const s = fs.fstatSync(fd); if (!s.isFile() || s.size > limit) return undefined; return fs.readFileSync(fd, "utf8"); } finally { fs.closeSync(fd); }
  } catch { return undefined; }
};
/** The name /etc/passwd gives a uid (Linux), or os.userInfo() for this process's own uid; undefined when none. */
export function nameOfUid(uid: number): string | undefined {
  const me = effectiveAccount();
  if (me.uid === uid) return me.name;
  if (operatorPlatform() !== "linux") return undefined;
  const passwd = readSmall("/etc/passwd", 4 * 1024 * 1024);
  if (passwd === undefined) return undefined;
  for (const line of passwd.split("\n")) {
    const f = line.split(":");
    if (f.length >= 3 && f[2] === String(uid) && f[0] !== undefined && f[0] !== "") return f[0];
  }
  // Low 5: a directory account (LDAP, SSSD) is not in /etc/passwd: the system's own lookup, once per uid per process.
  const found = getent("passwd", String(uid));
  return found !== undefined && found[0] !== "" ? found[0] : undefined;
}
const getentMemo = new Map<string, readonly string[] | undefined>();
/** /usr/bin/getent by absolute path (Linux; no shell, an emptied environment, 2 s), memoized; undefined when it has no entry. */
function getent(db: "passwd" | "group", key: string): readonly string[] | undefined {
  const memo = db + ":" + key;
  if (getentMemo.has(memo)) return getentMemo.get(memo);
  let out: string | undefined;
  const seam = operatorSeams().getent;
  if (seam !== undefined) out = seam[memo];
  else if (operatorPlatform() === "linux" && operatorSeams().root === undefined) {
    trace("child", "getent");
    const r = childProcess.spawnSync("/usr/bin/getent", [db, key], { shell: false, env: {}, timeout: SESSION_CHILD_MS, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    out = r.status === 0 ? r.stdout : undefined;
  }
  const fields = out === undefined || out.trim() === "" ? undefined : Object.freeze(out.trim().split("\n")[0]!.split(":"));
  getentMemo.set(memo, fields);
  return fields;
}

// ---------------------------------------------------------------- the session key and the logon (S3, S7, E1, E3, E5)
export type SessionFacts = Readonly<{
  /** the key, or "time-rule" (S3 item 4). */
  key: string;
  /** which branch gave it, for doctor (D1). */
  source: "linux-logind" | "macos-ps" | "windows-logonid" | "time-rule" | "parent-entry";
  logon: Logon;
  /** the logon account when it can be read (S1 item 4). */
  loginAccount?: Readonly<{ uid?: number; id?: string; name?: string }>;
  /** a child was started for it. */
  childRan: boolean;
  /** an entry the cache should keep (macOS, Windows). */
  parentEntry?: ParentEntry;
}>;
export type ParentEntry = Readonly<{ ppid: number; boot: string; key: string; readAt: number; parentStart?: string; logon: Logon; loginUid?: number; loginName?: string }>;
const UNKNOWN_LOGON: Logon = Object.freeze({ kind: "unknown", source: "not-known" });
const linuxBoot = (): string => (readSmall("/proc/sys/kernel/random/boot_id") ?? "").trim() || "unknown-boot";
/** E1: /proc/self/sessionid, and only when /run/systemd/sessions/<id> is a regular file. */
function linuxSession(): SessionFacts {
  const raw = (readSmall("/proc/self/sessionid") ?? "").trim();
  const loginuidRaw = (readSmall("/proc/self/loginuid") ?? "").trim();
  const loginuid = /^\d+$/.test(loginuidRaw) && loginuidRaw !== "4294967295" ? Number(loginuidRaw) : undefined;
  const fallbackLogin = loginuid === undefined ? undefined : Object.freeze({ uid: loginuid, id: "uid:" + loginuid, ...(nameOfUid(loginuid) === undefined ? {} : { name: nameOfUid(loginuid)! }) });
  const none = (): SessionFacts => Object.freeze({ key: "time-rule", source: "time-rule" as const, logon: UNKNOWN_LOGON, childRan: false, ...(fallbackLogin === undefined ? {} : { loginAccount: fallbackLogin }) });
  if (!/^\d+$/.test(raw) || raw === "4294967295") return none();
  let st: fs.Stats | undefined;
  try { st = fs.lstatSync(rootPath("/run/systemd/sessions/" + raw)); } catch { st = undefined; }
  if (st === undefined || !st.isFile()) return none();
  const record = readSmall("/run/systemd/sessions/" + raw) ?? "";
  const field = (name: string): string | undefined => { const m = new RegExp("^" + name + "=(.*)$", "m").exec(record); return m?.[1]; };
  const uidText = field("UID");
  const uid = uidText !== undefined && /^\d+$/.test(uidText) ? Number(uidText) : loginuid;
  const remote = field("REMOTE"), type = field("TYPE"), service = field("SERVICE"), klass = field("CLASS");
  const kind: LogonKind = remote === "1" && service === "sshd" ? "ssh" : remote === "1" && /^(xrdp|xrdp-sesman|gnome-remote-desktop)$/.test(service ?? "") ? "remote-desktop"
    : remote === "0" && (type === "tty" || type === "x11" || type === "wayland" || type === "mir") ? "console"
      : klass === "background" || type === "unspecified" && remote === "0" ? "service" : "unknown";
  const name = uid === undefined ? undefined : nameOfUid(uid);
  return Object.freeze({
    key: "linux-logind:" + linuxBoot() + ":" + raw, source: "linux-logind" as const, logon: Object.freeze({ kind, source: "logind" }), childRan: false,
    ...(uid === undefined ? {} : { loginAccount: Object.freeze({ uid, id: "uid:" + uid, ...(name === undefined ? {} : { name }) }) }),
  });
}
/** S3 item 5: a parent-pid entry read less than 15 minutes ago for this parent and boot. */
const freshEntry = (entries: readonly ParentEntry[], ppid: number, boot: string, now: number): ParentEntry | undefined => entries.find((e) => e.ppid === ppid && e.boot === boot && now - e.readAt < PARENT_ENTRY_MS && now >= e.readAt);
const bootBucket = (): string => String(Math.round((Date.now() - os.uptime() * 1000) / 120_000));
/** E5: one /bin/ps child; the first ancestor (this process included) whose pgid is its pid and that has a terminal. */
export function parsePs(text: string): Map<number, { ppid: number; pgid: number; tty: string; user: string; lstart: string; comm: string }> {
  const rows = new Map<number, { ppid: number; pgid: number; tty: string; user: string; lstart: string; comm: string }>();
  for (const line of text.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+\s+\S+\s+\d+\s+\d+:\d+:\d+\s+\d+)\s*(.*)$/.exec(line);
    if (m === null) continue;
    rows.set(Number(m[1]), { ppid: Number(m[2]), pgid: Number(m[3]), tty: m[4]!, user: m[5]!, lstart: m[6]!.replace(/\s+/g, " "), comm: (m[7] ?? "").trim() });
  }
  return rows;
}
function runPs(): string | undefined {
  const seam = operatorSeams().ps;
  trace("child", "/bin/ps");
  if (seam === "hang") { const r = childProcess.spawnSync(process.execPath, ["-e", "setTimeout(()=>{},60000)"], { timeout: SESSION_CHILD_MS, stdio: "ignore", env: {} }); return r.status === 0 ? "" : undefined; }
  if (seam !== undefined) return seam;
  const r = childProcess.spawnSync("/bin/ps", ["-A", "-o", "pid=,ppid=,pgid=,tty=,user=,lstart=,comm="], { shell: false, env: {}, timeout: SESSION_CHILD_MS, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 8 * 1024 * 1024 });
  return r.error === undefined && r.status === 0 ? r.stdout : undefined;
}
function macosSession(entries: readonly ParentEntry[]): SessionFacts {
  const ppid = process.ppid, boot = bootBucket(), now = nowMs();
  const entry = freshEntry(entries, ppid, boot, now);
  if (entry !== undefined) {
    return Object.freeze({ key: entry.key, source: "parent-entry" as const, logon: entry.logon, childRan: false,
      ...(entry.loginUid === undefined ? {} : { loginAccount: Object.freeze({ uid: entry.loginUid, id: "uid:" + entry.loginUid, ...(entry.loginName === undefined ? {} : { name: entry.loginName }) }) }) });
  }
  const text = runPs();
  // M7: a failed or hung child is not tried again by every command: its time-rule entry is kept for 15 minutes too.
  const time = (): SessionFacts => Object.freeze({ key: "time-rule", source: "time-rule" as const, logon: UNKNOWN_LOGON, childRan: true,
    parentEntry: Object.freeze({ ppid, boot, key: "time-rule", readAt: now, logon: UNKNOWN_LOGON }) });
  if (text === undefined) return time();
  const rows = parsePs(text);
  const parentStart = rows.get(ppid)?.lstart;
  const stale = entries.find((e) => e.ppid === ppid && e.boot === boot && e.parentStart !== undefined && e.parentStart !== parentStart);
  void stale; // a stale entry is replaced below by the new key (S3 item 5)
  let pid: number | undefined = rows.has(process.pid) ? process.pid : process.ppid, leader: { pid: number; row: NonNullable<ReturnType<typeof rows.get>> } | undefined;
  for (let i = 0; i < 64 && pid !== undefined && pid > 0; i += 1) {
    const row = rows.get(pid);
    if (row === undefined) break;
    if (row.pgid === pid && row.tty !== "??" && row.tty !== "?" && row.tty !== "-" && row.tty !== "") { leader = { pid, row }; break; }
    pid = row.ppid;
  }
  if (leader === undefined) {
    const logon: Logon = Object.freeze({ kind: "service", source: "ps" });
    return Object.freeze({ key: "time-rule", source: "time-rule" as const, logon, childRan: true,
      parentEntry: Object.freeze({ ppid, boot, key: "time-rule", readAt: now, ...(parentStart === undefined ? {} : { parentStart }), logon }) });
  }
  const parentOfLeader = rows.get(leader.row.ppid);
  const logon: Logon = Object.freeze({ kind: parentOfLeader !== undefined && /(^|\/)sshd/.test(parentOfLeader.comm) ? "ssh" : "unknown", source: "ps" });
  const key = "macos-sid:" + boot + ":" + leader.pid + ":" + leader.row.lstart;
  const loginName = /^\d+$/.test(leader.row.user) ? undefined : leader.row.user;
  const me = effectiveAccount();
  const loginUid = loginName !== undefined && loginName === me.name ? me.uid : /^\d+$/.test(leader.row.user) ? Number(leader.row.user) : undefined;
  return Object.freeze({
    key, source: "macos-ps" as const, logon, childRan: true,
    ...(loginName === undefined && loginUid === undefined ? {} : { loginAccount: Object.freeze({ ...(loginUid === undefined ? {} : { uid: loginUid, id: "uid:" + loginUid }), ...(loginName === undefined ? {} : { name: loginName }) }) }),
    parentEntry: Object.freeze({ ppid, boot, key, readAt: now, ...(parentStart === undefined ? {} : { parentStart }), logon, ...(loginUid === undefined ? {} : { loginUid }), ...(loginName === undefined ? {} : { loginName }) }),
  });
}
/** S3 item 3: whoami.exe /logonid through the System32 path, no shell, a 2 s limit. */
function windowsSession(entries: readonly ParentEntry[]): SessionFacts {
  const ppid = process.ppid, boot = bootBucket(), now = nowMs();
  const logon: Logon = Object.freeze({ kind: "unknown", source: "not-read-for-a-digest" });
  const entry = freshEntry(entries, ppid, boot, now);
  if (entry !== undefined) return Object.freeze({ key: entry.key, source: "parent-entry" as const, logon, childRan: false });
  trace("child", "whoami.exe");
  let text: string | undefined;
  const seam = operatorSeams().whoami;
  if (seam === "hang") { const r = childProcess.spawnSync(process.execPath, ["-e", "setTimeout(()=>{},60000)"], { timeout: SESSION_CHILD_MS, stdio: "ignore", env: {} }); text = r.status === 0 ? "" : undefined; }
  else if (seam !== undefined) text = seam;
  else {
    const root = process.platform === "win32" ? (process.env.SystemRoot ?? process.env.SYSTEMROOT) : undefined;
    if (typeof root === "string" && /^[A-Za-z]:\\/.test(root)) {
      const r = childProcess.spawnSync(root + "\\System32\\whoami.exe", ["/logonid"], { shell: false, windowsHide: true, timeout: SESSION_CHILD_MS, env: { SystemRoot: root }, encoding: "latin1", stdio: ["ignore", "pipe", "ignore"] });
      text = r.error === undefined && r.status === 0 ? r.stdout : undefined;
    }
  }
  const sid = text === undefined ? undefined : /S-1-5-5-\d+-\d+/.exec(text)?.[0];
  if (sid === undefined) return Object.freeze({ key: "time-rule", source: "time-rule" as const, logon, childRan: true, parentEntry: Object.freeze({ ppid, boot, key: "time-rule", readAt: now, logon }) });
  const key = "windows:" + boot + ":" + sid;
  return Object.freeze({ key, source: "windows-logonid" as const, logon, childRan: true, parentEntry: Object.freeze({ ppid, boot, key, readAt: now, logon }) });
}
/** S3: the session key and S7's logon, with no prompt. Linux reads files; macOS and Windows start at most one child, which a
 * parent-pid entry younger than 15 minutes replaces. */
export function sessionFacts(entries: readonly ParentEntry[] = []): SessionFacts {
  const p = operatorPlatform();
  try {
    if (p === "linux") return linuxSession();
    if (p === "darwin") return macosSession(entries);
    if (p === "win32") return windowsSession(entries);
  } catch { /* the time rule */ }
  return Object.freeze({ key: "time-rule", source: "time-rule" as const, logon: UNKNOWN_LOGON, childRan: false });
}
/** S1 item 4: the effective account is not the logon account (sudo and the like). Unknown logon: never treated as sudo. */
export function underSudo(session: SessionFacts, me: EffectiveAccount = effectiveAccount()): boolean {
  const login = session.loginAccount;
  if (login === undefined || me.uid === undefined) return false;
  if (login.uid !== undefined) return login.uid !== me.uid;
  return login.name !== undefined && me.name !== undefined && login.name !== me.name;
}

// ---------------------------------------------------------------- the home folder and the ownership rule (S5, L1 item 3)
/** S5: IRONTRELLIS_HOME, else ~/.irontrellis; under sudo (S1 item 4) the effective account's own home from the account
 * database, never HOME or IRONTRELLIS_HOME. */
export function operatorHome(sudo: boolean, env: Readonly<Record<string, string | undefined>> = process.env): string {
  if (sudo) { const db = effectiveAccount().databaseHome; return join(db ?? os.homedir(), ".irontrellis"); }
  const home = hookAccountSettings()?.stateHome ?? env.IRONTRELLIS_HOME;
  return home !== undefined && home !== "" ? home : join(os.homedir(), ".irontrellis");
}
const myUid = (): number | undefined => typeof process.getuid === "function" ? process.getuid() : undefined;
/** L1 item 3: a folder f25 may write in: it is this account's own (and, when 'private', has no group or other bit). */
export function folderProblem(folder: string, privateFolder = true): NotRecordedCause | undefined {
  const st = fs.lstatSync(folder, { throwIfNoEntry: false });
  if (st === undefined) return undefined;
  if (st.isSymbolicLink() || !st.isDirectory()) return "STORE_NOT_PRIVATE";
  const uid = myUid();
  if (uid !== undefined && st.uid !== uid) return "STORE_NOT_YOURS";
  if (privateFolder && uid !== undefined && (st.mode & 0o077) !== 0) return "STORE_NOT_PRIVATE";
  return undefined;
}
/** Makes 'folder' (and its missing parents) owner-only, after checking the existing ones are this account's own (L1 item 3:
 * f25 never creates or writes a file in a folder owned by another account; a shared sticky folder such as /tmp may hold one). */
function ensureFolder(folder: string, privateFolder = true): NotRecordedCause | undefined {
  const uid = myUid();
  if (uid !== undefined && fs.lstatSync(folder, { throwIfNoEntry: false }) === undefined) {
    let ancestor = dirname(folder);
    while (fs.lstatSync(ancestor, { throwIfNoEntry: false }) === undefined && dirname(ancestor) !== ancestor) ancestor = dirname(ancestor);
    const a = fs.lstatSync(ancestor, { throwIfNoEntry: false });
    if (a !== undefined && a.uid !== uid && (a.mode & 0o1000) === 0) return "STORE_NOT_YOURS";
  }
  const problem = folderProblem(folder, privateFolder);
  if (problem !== undefined) return problem;
  if (fs.lstatSync(folder, { throwIfNoEntry: false }) === undefined) {
    try { fs.mkdirSync(folder, { recursive: true, mode: 0o700 }); } catch (error) { return (error as { code?: unknown }).code === "ENOSPC" ? "DISK_FULL" : "STORE_NOT_WRITABLE"; }
    trace("mkdir", folder);
  }
  return folderProblem(folder, privateFolder);
}

// ---------------------------------------------------------------- the cache (S5)
export type HistoryCache = {
  sessions?: Record<string, number>;
  lastDigest?: { hash: string; at: number };
  lastReport?: { hash: string; at: number; path: string; shownToTerminalAt?: number };
  lastBuild?: number;
  shown?: number[];
  lastTimeRule?: number;
};
export type OperatorCache = {
  version: string;
  histories: Record<string, HistoryCache>;
  parents: ParentEntry[];
  refusals: Record<string, Record<string, { count: number; overflow: number; codes: Record<string, number> }>>;
  acks: Record<string, Record<string, number>>;
  notRecorded?: { count: number; first: number; cause: NotRecordedCause };
  /** Windows (section 4): this account's SID and name, the record folder, and this account's own record file with its file id, as
   * the full irontrellis brief's helper read found them (so later writers start no PowerShell). */
  windows?: WindowsRecordFacts;
};
export type WindowsRecordFacts = { sid: string; name?: string; folder: string; file?: string; ino?: string; dev?: string };
export const emptyCache = (): OperatorCache => ({ version: OPERATOR_STATE_VERSION, histories: {}, parents: [], refusals: {}, acks: {} });
export const cachePath = (home: string): string => join(home, "operator-state.json");
/**
 * MR-479: a cache read from a file that is there but could not be loaded carries why (not enumerable, so never written);
 * writeCache never replaces such a file (the reader still sees an empty cache: S5).
 */
const UNLOADED = Symbol("operator state not loaded");
const unloadedCache = (path: string, why: string): OperatorCache => Object.defineProperty(emptyCache(), UNLOADED, { value: { path, why }, enumerable: false });
/** MR-479: why writeCache refuses this cache (it came from a file that could not be loaded), else undefined. */
export function cacheWriteRefusal(cache: OperatorCache): string | undefined {
  const u = (cache as { [UNLOADED]?: { path: string; why: string } })[UNLOADED];
  return u === undefined ? undefined : `the operator state ${u.path} could not be loaded (${u.why}); it was left as it is and not updated: check it, or move it aside, then run the command again`;
}
/**
 * MR-481: the daily marks as stored (day -> history -> count): a plain object of plain objects of non-negative integers. A missing
 * `acks` is empty; anything else that is not that shape is undefined: the state is not loaded (the cap could not hold).
 */
const plainRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
function acksOf(v: unknown): OperatorCache["acks"] | undefined {
  if (v === undefined) return {};
  if (!plainRecord(v)) return undefined;
  for (const day of Object.values(v)) {
    if (!plainRecord(day)) return undefined;
    for (const n of Object.values(day)) if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) return undefined;
  }
  return v as OperatorCache["acks"];
}
/** S5: missing, unreadable, too large, not private or not this account's: empty. MR-479: only a missing file starts empty for a write. */
export function readCache(home: string): OperatorCache {
  const path = cachePath(home);
  trace("cache-read", path);
  try {
    const fd = fs.openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      const s = fs.fstatSync(fd), uid = myUid();
      if (!s.isFile() || s.nlink !== 1 || s.size > CACHE_READ_LIMIT || (uid !== undefined && (s.uid !== uid || (s.mode & 0o077) !== 0))) {
        return unloadedCache(path, !s.isFile() ? "it is not a regular file" : s.nlink !== 1 ? "it has more than one name" : s.size > CACHE_READ_LIMIT ? `it is larger than ${CACHE_READ_LIMIT} bytes` : "it is not private to this account");
      }
      let value: Partial<OperatorCache>;
      try { value = JSON.parse(fs.readFileSync(fd, "utf8")) as Partial<OperatorCache>; } catch (error) {
        return unloadedCache(path, error instanceof SyntaxError ? "it is not valid JSON" : `it cannot be read (${String((error as { code?: unknown } | null)?.code ?? "unknown")})`);
      }
      if (value === null || typeof value !== "object" || value.version !== OPERATOR_STATE_VERSION) return unloadedCache(path, "it is not an operator state record of this version");
      const acks = acksOf(value.acks);
      if (acks === undefined) return unloadedCache(path, "its count of marked briefings is not valid");
      return {
        version: OPERATOR_STATE_VERSION, histories: value.histories !== null && typeof value.histories === "object" ? value.histories : {},
        parents: Array.isArray(value.parents) ? value.parents.filter((p) => p !== null && typeof p === "object" && typeof p.key === "string") : [],
        refusals: value.refusals !== null && typeof value.refusals === "object" ? value.refusals : {}, acks,
        ...(value.notRecorded !== undefined && value.notRecorded !== null && typeof value.notRecorded.count === "number" ? { notRecorded: value.notRecorded } : {}),
        ...(value.windows !== undefined && value.windows !== null && typeof value.windows.sid === "string" && typeof value.windows.folder === "string" ? { windows: value.windows } : {}),
      };
    } finally { fs.closeSync(fd); }
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    return code === "ENOENT" ? emptyCache() : unloadedCache(path, `it cannot be opened (${String(code ?? "unknown")})`);
  }
}
/** Trims the cache to its bounds: 256 histories, 64 sessions each, 16 parent entries, 3 days of refusal counts. */
function trimCache(c: OperatorCache): OperatorCache {
  const ids = Object.keys(c.histories);
  if (ids.length > 256) {
    const used = (h: HistoryCache): number => Math.max(h.lastBuild ?? 0, ...Object.values(h.sessions ?? {}), h.lastDigest?.at ?? 0);
    ids.sort((a, b) => used(c.histories[b]!) - used(c.histories[a]!));
    for (const id of ids.slice(256)) delete c.histories[id];
  }
  for (const h of Object.values(c.histories)) {
    const s = Object.entries(h.sessions ?? {});
    if (s.length > 64) h.sessions = Object.fromEntries(s.sort((a, b) => b[1] - a[1]).slice(0, 64));
    if (h.shown !== undefined) h.shown = h.shown.filter((t) => nowMs() - t < REBRIEF_MS).slice(-16);
  }
  c.parents = c.parents.filter((p) => nowMs() - p.readAt < PARENT_ENTRY_MS * 4).slice(-16);
  const days = Object.keys(c.refusals).sort();
  for (const d of days.slice(0, Math.max(0, days.length - 2))) delete c.refusals[d];
  const ackDays = Object.keys(c.acks).sort();
  for (const d of ackDays.slice(0, Math.max(0, ackDays.length - 2))) delete c.acks[d];
  return c;
}
/** S5: replaced by a temporary file and a rename; owner-only; last writer wins. False when it cannot be written. */
export function writeCache(home: string, cache: OperatorCache): boolean {
  // MR-479: a cache read from a file that could not be loaded never replaces it (cacheWriteRefusal names why).
  if (cacheWriteRefusal(cache) !== undefined) { trace("cache-write-refused", cachePath(home)); return false; }
  if (ensureFolder(home) !== undefined) return false;
  const path = cachePath(home), temp = path + ".tmp-" + process.pid + "-" + randomBytes(4).toString("hex");
  trace("cache-write", path);
  try {
    // M2 (FABLE-REVIEW-BUILD-01): the cache is written within its 64 KiB, or it would be read back as empty: the least
    // recently used histories go first; the Windows file facts, the counts and the not-recorded count stay.
    let text = JSON.stringify(trimCache(cache));
    if (Buffer.byteLength(text) > CACHE_LIMIT) {
      const used = (h: HistoryCache): number => Math.max(h.lastBuild ?? 0, ...Object.values(h.sessions ?? {}), h.lastDigest?.at ?? 0);
      const ids = Object.keys(cache.histories).sort((a, b) => used(cache.histories[a]!) - used(cache.histories[b]!));
      for (const id of ids) { if (Buffer.byteLength(text) <= CACHE_LIMIT) break; delete cache.histories[id]; text = JSON.stringify(cache); }
      for (const day of Object.keys(cache.refusals).sort()) { if (Buffer.byteLength(text) <= CACHE_LIMIT) break; delete cache.refusals[day]; text = JSON.stringify(cache); }
    }
    { const fd = openNewFileAtName(temp, 0o600); try { fs.writeFileSync(fd, text); try { fs.fsyncSync(fd); } catch { /* a file system without it: as before */ } } finally { fs.closeSync(fd); } } // MR-483: never through a link at the name; flushed, so a power loss leaves the old state or the new one
    fs.renameSync(temp, path);
    return true;
  } catch { try { fs.unlinkSync(temp); } catch { /* not made */ } return false; }
}

// ---------------------------------------------------------------- the store (L1, L3 to L6)
export const sharedStoreFolder = (): string | undefined => {
  const seam = operatorSeams().shared;
  if (seam !== undefined) return seam;
  const p = operatorPlatform();
  return p === "linux" ? SHARED_STORE_LINUX : p === "darwin" ? SHARED_STORE_MACOS : undefined;
};
export const perAccountFolder = (home: string): string => join(home, "operator-records");
export const ownFileName = (me: EffectiveAccount): string => me.uid !== undefined ? "uid-" + me.uid + ".jsonl" : "account-unknown.jsonl";
/** L5 for the shared store: every folder from / is root's and not writable by group or others, except operator-records
 * itself, which is root's with a group and mode 3770 exactly (E4). Returns the reason it fails, or undefined. */
export function sharedStoreProblem(folder: string): string | undefined {
  let st: fs.Stats | undefined;
  try { st = fs.lstatSync(folder, { throwIfNoEntry: false }); } catch { return "cannot be looked at by this account"; }
  if (st === undefined) return "absent";
  if (st.isSymbolicLink() || !st.isDirectory()) return "not a real folder";
  if (operatorSeams().shared === undefined || process.getuid?.() === 0) {
    if (st.uid !== 0) return "operator-records is not owned by root";
    for (let dir = dirname(folder); ; dir = dirname(dir)) {
      const d = fs.lstatSync(dir, { throwIfNoEntry: false });
      if (d === undefined || d.isSymbolicLink() || !d.isDirectory()) return dir + " is a link or not a folder";
      if (d.uid !== 0 || (d.mode & 0o022) !== 0) return dir + " is not root's alone";
      if (dir === dirname(dir)) break;
    }
  }
  if ((st.mode & 0o7777) !== SHARED_FOLDER_MODE) return "operator-records has mode " + (st.mode & 0o7777).toString(8) + ", not 3770";
  return undefined;
}
const memberOf = (gid: number): boolean => { try { return (process.getgid?.() === gid) || (process.getgroups?.() ?? []).includes(gid); } catch { return false; } };
/** L3: the store a writer uses. The shared one when it exists, passes L5 and this account is a member of its group. */
function writerTarget(home: string, me: EffectiveAccount): Readonly<{ folder: string; shared: boolean }> {
  try { return sharedTarget(home, me); } catch { return { folder: perAccountFolder(home), shared: false }; }
}
/** M4: a shared folder this account cannot even look at (a parent made under umask 027 or 077) falls back to the per-account store. */
function sharedTarget(home: string, me: EffectiveAccount): Readonly<{ folder: string; shared: boolean }> {
  const shared = sharedStoreFolder();
  if (shared !== undefined && operatorPlatform() !== "win32" && sharedStoreProblem(shared) === undefined) {
    const st = fs.statSync(shared);
    if (memberOf(st.gid)) {
      const own = fs.lstatSync(join(shared, ownFileName(me)), { throwIfNoEntry: false });
      // L5: a file of this account's name owned by another account: the per-account store is used.
      if (own === undefined || (own.isFile() && !own.isSymbolicLink() && own.uid === me.uid && own.gid === st.gid && (own.mode & 0o022) === 0)) return { folder: shared, shared: true };
    }
  }
  return { folder: perAccountFolder(home), shared: false };
}
/** path: on Windows the history again, under f24's key, so f24's reader sees which history a line is for. */
export type LineScope = Readonly<{ history?: string; historyId?: string; service?: string; dataDir?: string; path?: string }>;
export type LineExtra = Readonly<{ surface?: Surface; loginAccount?: AccountRef; home?: string }>;
export type OperatorLine = Readonly<{
  version: string; id: string; kind: string; at: string; zone: Readonly<{ offset: string; name: string }>;
  machine: Readonly<{ id?: string; name?: string }>; account: AccountRef; loginAccount?: AccountRef; scope: LineScope; surface?: Surface; body: Readonly<Record<string, unknown>>;
}>;
const pad2 = (n: number): string => String(n).padStart(2, "0");
export function zoneOf(date: Date): Readonly<{ offset: string; name: string }> {
  const minutes = -date.getTimezoneOffset(), sign = minutes < 0 ? "-" : "+", abs = Math.abs(minutes);
  let name = "local time";
  try { name = new Intl.DateTimeFormat("en-US", { timeZoneName: "long" }).formatToParts(date).find((p) => p.type === "timeZoneName")?.value ?? name; } catch { /* the plain words */ }
  return Object.freeze({ offset: sign + pad2(Math.floor(abs / 60)) + ":" + pad2(abs % 60), name });
}
/** B3: "2026-11-29 18:50:11 -08:00 (Pacific Standard Time)". */
export function localTime(ms: number): string {
  const date = new Date(ms);
  if (!Number.isFinite(date.getTime())) return "an unknown time";
  const zone = zoneOf(date);
  const shifted = new Date(ms - date.getTimezoneOffset() * 60000);
  return shifted.toISOString().replace("T", " ").slice(0, 19) + " " + zone.offset + " (" + zone.name + ")";
}
let machineCache: Readonly<{ id?: string; name?: string }> | undefined;
export function machineOf(): Readonly<{ id?: string; name?: string }> {
  if (machineCache !== undefined) return machineCache;
  const id = (readSmall("/etc/machine-id") ?? "").trim();
  let name: string | undefined;
  try { name = os.hostname(); } catch { name = undefined; }
  machineCache = Object.freeze({ ...(/^[0-9a-f]{32}$/.test(id) ? { id } : {}), ...(name === undefined || name === "" ? {} : { name }) });
  return machineCache;
}
// An acknowledgement can choose its optional evidence after the writer has all the real header fields.
// The same header is used for fitting and writing, including the Windows copy of the path.
type LineBody = OperatorLine["body"];
type BodySource = LineBody | ((fits: (body: LineBody) => boolean, target: string) => LineBody);
const fitsLine = (text: string): boolean => Buffer.byteLength(text) + 1 <= LINE_LIMIT;
function makeLine(header: Omit<OperatorLine, "body">, source: BodySource, target: string): OperatorLine {
  const body = typeof source === "function" ? source(candidate => fitsLine(JSON.stringify({ ...header, body: candidate })), target) : source;
  return Object.freeze({ ...header, body });
}
/** P6, section 5: optional body fields dropped in this order until the line fits 2 KiB. */
const DROP_ORDER = ["pathGiven", "hostSession", "agentId", "stage", "errorReason", "items", "ladder", "files", "openItems"] as const;
function encodeLine(line: OperatorLine): string | undefined {
  let text = JSON.stringify(line);
  if (fitsLine(text)) return text;
  const body: Record<string, unknown> = { ...line.body };
  for (const key of DROP_ORDER) {
    if (!(key in body)) continue;
    delete body[key];
    text = JSON.stringify({ ...line, body });
    if (fitsLine(text)) return text;
  }
  return undefined;
}
export type AppendResult = Readonly<{ written: boolean; cause?: NotRecordedCause; file?: string; line?: OperatorLine }>;
/** The whole line, or an error: a part that was written is closed with a newline (best effort, as MR-308), so the next record is read whole. */
function writeLine(fd: number, text: string): void {
  try { writeAllSync(fd, text); } catch (error) { try { fs.writeSync(fd, "\n"); } catch { /* the reader counts the part as malformed */ } throw error; }
}
/** The one synchronous writer (f24 3B item 5, extended): one line, opened without following a link and without blocking,
 * checked on the open descriptor (a regular file with one link, this account's, private), appended, closed. Never throws. */
export function appendOperatorLine(kind: string, scope: LineScope, body: BodySource, extra: LineExtra = {}): AppendResult {
  try {
    const me = effectiveAccount();
    const home = extra.home ?? operatorHome(false);
    if (operatorPlatform() === "win32") return appendWindows(kind, scope, body, extra, me, home);
    const target = writerTarget(home, me);
    if (!target.shared) {
      const homeProblem = folderProblem(dirname(target.folder), false);
      if (homeProblem === "STORE_NOT_YOURS") return { written: false, cause: homeProblem };
      const problem = ensureFolder(target.folder); if (problem !== undefined) return { written: false, cause: problem };
    }
    const at = new Date(nowMs());
    const file = join(target.folder, ownFileName(me));
    const line = makeLine({
      version: OPERATOR_RECORD_VERSION, id: randomBytes(16).toString("hex"), kind, at: at.toISOString(), zone: zoneOf(at), machine: machineOf(), account: accountRef(me),
      ...(extra.loginAccount === undefined ? {} : { loginAccount: extra.loginAccount }), scope, ...(extra.surface === undefined ? {} : { surface: extra.surface }),
    }, body, file);
    const text = encodeLine(line);
    if (text === undefined) return { written: false, cause: "LINE_TOO_LARGE" };
    if (operatorSeams().fullDisk === true) return { written: false, cause: "DISK_FULL" };
    trace("store-write", file);
    let fd: number, from: number | undefined;
    try { fd = fs.openSync(file, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0), target.shared ? 0o640 : 0o600); }
    catch (error) { const code = (error as { code?: unknown }).code; return { written: false, cause: code === "ENOSPC" ? "DISK_FULL" : code === "ELOOP" ? "STORE_NOT_PRIVATE" : code === "EACCES" || code === "EPERM" ? "STORE_NOT_YOURS" : "STORE_NOT_WRITABLE" }; }
    try {
      const s = fs.fstatSync(fd), uid = myUid();
      if (!s.isFile() || s.nlink !== 1) return { written: false, cause: "STORE_NOT_PRIVATE" };
      if (uid !== undefined && s.uid !== uid) return { written: false, cause: "STORE_NOT_YOURS" };
      if (uid !== undefined && !target.shared && (s.mode & 0o077) !== 0) return { written: false, cause: "STORE_NOT_PRIVATE" };
      if (uid !== undefined && target.shared && (s.mode & 0o022) !== 0) return { written: false, cause: "STORE_NOT_PRIVATE" };
      // M4 (E4): a member's file is readable by the group whatever the umask made it (0640); the folder gives it the group.
      if (target.shared && s.size === 0 && (s.mode & 0o777) !== 0o640) fs.fchmodSync(fd, 0o640);
      writeLine(fd, (endsInsideLine(fd, s.size) ? "\n" : "") + text + "\n");
      from = s.size;
    } catch (error) { return { written: false, cause: (error as { code?: unknown }).code === "ENOSPC" ? "DISK_FULL" : "STORE_NOT_WRITABLE" }; }
    finally { if (from === undefined) fs.closeSync(fd); }
    return closedWithLine(fd, file, from, text + "\n") ? { written: true, file, line } : { written: false, cause: "NOT_CONFIRMED" };
  } catch { return { written: false, cause: "STORE_NOT_WRITABLE" }; }
}

/**
 * L8 (SPEC-F24-06 3B): on Windows f25's lines go to this account's own <SID>.jsonl in %ProgramData%\IronTrellis\
 * operator-records, f24's store. A standard writer never creates a folder or a file there (MR-230 N5): the full
 * irontrellis brief makes the file through f24's helper and records its file id; every writer then appends only to that
 * same file (opened without creating, the same file id, one link), so the digest, the report and the refusal writers start
 * no PowerShell. Until a full brief has run, nothing is written there, the refusal is counted (P9), and doctor and brief say
 * so.
 */
function appendWindows(kind: string, scope: LineScope, body: BodySource, extra: LineExtra, me: EffectiveAccount, home: string): AppendResult {
  const facts = readCache(home).windows;
  if (facts === undefined || facts.file === undefined || facts.ino === undefined) return { written: false, cause: "STORE_NOT_WRITABLE" };
  const at = new Date(nowMs());
  const line = makeLine({
    version: OPERATOR_RECORD_VERSION, id: randomBytes(16).toString("hex"), kind, at: at.toISOString(), zone: zoneOf(at), machine: machineOf(),
    account: Object.freeze({ id: facts.sid, ...(facts.name === undefined || facts.name === "" ? (me.name === undefined ? {} : { name: me.name }) : { name: facts.name }) }),
    ...(extra.loginAccount === undefined ? {} : { loginAccount: extra.loginAccount }), scope: { ...scope, ...(scope.history === undefined ? {} : { path: scope.history }) },
    ...(extra.surface === undefined ? {} : { surface: extra.surface }),
  }, body, facts.file);
  const text = encodeLine(line);
  if (text === undefined) return { written: false, cause: "LINE_TOO_LARGE" };
  if (operatorSeams().fullDisk === true) return { written: false, cause: "DISK_FULL" };
  trace("store-write", facts.file);
  let fd: number, from: number | undefined;
  try { fd = fs.openSync(facts.file, constants.O_WRONLY | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)); }
  catch (error) { return { written: false, cause: (error as { code?: unknown }).code === "ENOSPC" ? "DISK_FULL" : "STORE_NOT_WRITABLE" }; }
  try {
    const s = fs.fstatSync(fd, { bigint: true });
    if (!s.isFile() || s.nlink !== 1n || s.ino.toString() !== facts.ino || (facts.dev !== undefined && s.dev.toString() !== facts.dev) || !windowsInoExact(s.dev, s.ino, "win32")) return { written: false, cause: "STORE_NOT_YOURS" };
    const size = Number(s.size);
    writeLine(fd, (endsInsideLineAt(facts.file, size) ? "\n" : "") + text + "\n");
    from = size;
  } catch (error) { return { written: false, cause: (error as { code?: unknown }).code === "ENOSPC" ? "DISK_FULL" : "STORE_NOT_WRITABLE" }; }
  finally { if (from === undefined) fs.closeSync(fd); }
  return closedWithLine(fd, facts.file, from, text + "\n") ? { written: true, file: facts.file, line } : { written: false, cause: "NOT_CONFIRMED" };
}

// ---------------------------------------------------------------- reading the store (L3, L6, X3)
export type StoreFileRead = Readonly<{ path: string; name: string; shared: boolean; ownerUid: number; size: number; readFrom: number; lastLineHash?: string; skipped?: string }>;
export type ReadLine = Readonly<{ line: OperatorLine; file: string; ownerUid: number; ownerName?: string; ownerId: string;
  /** L6: the account a line named when it is not the file's owner (or the file's name is not its owner's). */
  claims?: AccountRef; endOffset: number; sha256: string }>;
export type StoreRead = Readonly<{ lines: readonly ReadLine[]; files: readonly StoreFileRead[]; malformed: number; tooLarge: number; unreadable: readonly string[]; bounds: readonly string[] }>;
const UNPARSED = Symbol("unparsed");
/** H1: a line's time is a UTC ISO time as the writer makes it, or the line is skipped (nothing else is ever printed as one). */
const ISO_AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
/** One store line, parsed; a line that does not parse is counted and skipped by the caller, never an error (f24 MR-227 M2). */
const parseLine = (raw: string): unknown => { try { return JSON.parse(raw); } catch { return UNPARSED; } };
const lineHash = (raw: string): string => createHash("sha256").update(raw).digest("hex");
/** Reads every readable file of both stores; each line attributed to its file's owner. 'from' gives, per file
 * path, the byte count already read (the cursor's); a file shorter than that is read from its start (C8). */
const OWNER_FILE = /^(?:uid-\d+|S-1-[0-9-]+|administrators)\.jsonl$/i;
/** Windows: the owners f24's helper read reported for the record files (by file name), when a full brief has one. */
export type WindowsOwners = ReadonlyMap<string, Readonly<{ id: string; name?: string }>>;
export function readOperatorStore(home: string, from: Readonly<Record<string, number>> = {}, windowsOwners?: WindowsOwners, deadline?: number): StoreRead {
  // M5: a total bound over all files (32 MiB, the newest files' bytes first by the order below) and the caller's time limit,
  // checked between files: past either the rest is left unread and the bound is said.
  const totalCap = operatorSeams().storeTotalCap ?? 32 * 1024 * 1024;
  let totalRead = 0;
  const lines: ReadLine[] = [], files: StoreFileRead[] = [], unreadable: string[] = [], bounds: string[] = [];
  let malformed = 0, tooLarge = 0;
  const cap = operatorSeams().storeReadCap ?? 4 * 1024 * 1024;
  const win = operatorPlatform() === "win32";
  const meForOrder = effectiveAccount();
  const ownName = (win ? (meForOrder.id ?? "") + ".jsonl" : ownFileName(meForOrder)).toLowerCase();
  const winFolder = win ? readCache(home).windows?.folder : undefined;
  const folders: { folder: string; shared: boolean }[] = win ? (winFolder === undefined ? [] : [{ folder: winFolder, shared: true }]) : [{ folder: perAccountFolder(home), shared: false }];
  const shared = win ? undefined : sharedStoreFolder();
  if (shared !== undefined && resolve(shared) !== resolve(perAccountFolder(home)) && fs.existsSync(shared)) folders.push({ folder: shared, shared: true });
  let count = 0;
  for (const { folder, shared: isShared } of folders) {
    let names: string[];
    trace("store-read", folder);
    try { names = fs.readdirSync(folder).filter((n) => n.endsWith(".jsonl")); } catch (error) { if ((error as { code?: unknown }).code !== "ENOENT") unreadable.push(folder); continue; }
    // H3: this account's own file first, then the files named for an owner (uid-<n>, a SID, administrators), then the rest;
    // past the 256-file bound the count of files left unread is a bound the briefing says.
    // MR-244 N3: a file counts as owner-named only when its real owner is the account its name says (uid-<n> owned by n,
    // administrators.jsonl owned by root); a name alone ranks with the rest. (Windows has no owner here: by name.)
    const ownerOk = (n: string): boolean => {
      if (win) return OWNER_FILE.test(n);
      const m = /^uid-(\d+)\.jsonl$/.exec(n);
      if (m === null && n !== "administrators.jsonl") return false;
      try { const uid = fs.lstatSync(join(folder, n)).uid; return m === null ? uid === 0 : uid === Number(m[1]); } catch { return false; }
    };
    const rank = (n: string): number => n.toLowerCase() === ownName ? 0 : ownerOk(n) ? 1 : 2;
    const ranks = new Map(names.map((n) => [n, rank(n)] as const));
    names.sort((a, b) => ranks.get(a)! - ranks.get(b)! || (a < b ? -1 : a > b ? 1 : 0));
    if (count + names.length > 256) bounds.push("files:" + (count + names.length - 256));
    for (const name of names) {
      if (count >= 256) break;
      if (totalRead >= totalCap) { if (!bounds.includes("total")) bounds.push("total"); break; }
      if (deadline !== undefined && Date.now() > deadline) { if (!bounds.includes("time")) bounds.push("time"); break; }
      count += 1;
      const path = join(folder, name);
      let fd: number;
      try { fd = fs.openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)); } catch { unreadable.push(path); continue; }
      try {
        const s = fs.fstatSync(fd);
        if (!s.isFile() || s.nlink !== 1) { files.push({ path, name, shared: isShared, ownerUid: s.uid, size: s.size, readFrom: 0, skipped: "not a single regular file" }); continue; }
        let start = from[path] ?? 0;
        if (start > s.size) start = 0;
        if (s.size - start > cap) { start = s.size - cap; bounds.push("store-file:" + name); }
        if (s.size - start > totalCap - totalRead) { start = Math.max(start, s.size - (totalCap - totalRead)); if (!bounds.includes("total")) bounds.push("total"); }
        const length = s.size - start;
        totalRead += length;
        const buffer = Buffer.alloc(length);
        let got = 0;
        while (got < length) { const n = fs.readSync(fd, buffer, got, length - got, start + got); if (n <= 0) break; got += n; }
        // L6: the owner of the file. On Windows the owner comes from f24's helper read (a full brief); without one (a digest
        // or a report) the file's own name stands for it, and those lines are read as recorded on this computer.
        // M10: without the helper's owners (a digest, a report), only this account's own file, the one the full brief made and
        // whose file id the cache holds, counts as this account's; any other file is named by its file name, unverified.
        const facts = win && windowsOwners === undefined ? readCache(home).windows : undefined;
        const ownVerified = facts?.file !== undefined && facts.ino !== undefined && path.toLowerCase() === facts.file.toLowerCase() && String((fs.fstatSync(fd, { bigint: true })).ino) === facts.ino;
        const winOwner = win ? (windowsOwners?.get(name.toLowerCase()) ?? (ownVerified ? { id: facts!.sid, ...(facts!.name === undefined ? {} : { name: facts!.name }) } : { id: "unverified-file:" + name })) : undefined;
        const ownerUid = win ? -1 : s.uid, ownerName = win ? winOwner?.name : nameOfUid(ownerUid);
        let offset = start, lastHash: string | undefined;
        const text = buffer.subarray(0, got).toString("utf8");
        const parts = text.split("\n");
        // A read that starts inside a line (the newest bytes of a capped file) drops its first part.
        if (start > 0 && from[path] !== start && parts.length > 0) { offset += Buffer.byteLength(parts.shift()!) + 1; }
        for (let i = 0; i < parts.length; i += 1) {
          const raw = parts[i]!;
          if (i === parts.length - 1) { if (raw !== "") malformed += 0; break; }
          offset += Buffer.byteLength(raw) + 1;
          if (raw.trim() === "") continue;
          lastHash = lineHash(raw);
          if (Buffer.byteLength(raw) > LINE_LIMIT) { tooLarge += 1; continue; }
          const parsed = parseLine(raw);
          if (parsed === UNPARSED) { malformed += 1; continue; }
          const l = parsed as Partial<OperatorLine> | null;
          if (l === null || typeof l !== "object" || l.version !== OPERATOR_RECORD_VERSION || typeof l.kind !== "string" || typeof l.at !== "string" || !ISO_AT.test(l.at) || !Number.isFinite(Date.parse(l.at)) ||
            l.scope === null || typeof l.scope !== "object" || l.body === null || typeof l.body !== "object" ||
            (l.account !== undefined && (l.account === null || typeof l.account !== "object"))) { malformed += 1; continue; }
          const named = l.account as { id?: unknown; sid?: unknown; name?: unknown } | undefined;
          const namedId = typeof named?.id === "string" ? named.id : typeof named?.sid === "string" ? named.sid : undefined;
          const ownerId = win ? (winOwner?.id ?? name.replace(/\.jsonl$/i, "")) : "uid:" + ownerUid;
          const fileIsOwners = win ? name.toLowerCase() === ownerId.toLowerCase() + ".jsonl" : name === "uid-" + ownerUid + ".jsonl" || (name === "administrators.jsonl" && ownerUid === 0);
          const claims = namedId !== ownerId || !fileIsOwners
            ? Object.freeze({ ...(namedId === undefined ? {} : { id: safeText(namedId, 200) }), ...(printableName(named?.name) === undefined ? {} : { name: printableName(named?.name)! }) }) : undefined;
          lines.push(Object.freeze({ line: l as OperatorLine, file: path, ownerUid, ...(ownerName === undefined ? {} : { ownerName }), ownerId, ...(claims === undefined ? {} : { claims }), endOffset: offset, sha256: lastHash }));
        }
        files.push({ path, name, shared: isShared, ownerUid, size: s.size, readFrom: start, ...(lastHash === undefined ? {} : { lastLineHash: lastHash }) });
      } catch { unreadable.push(path); } finally { fs.closeSync(fd); }
    }
  }
  return Object.freeze({ lines, files, malformed, tooLarge, unreadable, bounds });
}
/**
 * S5: when the cache could not be read, whether this account's own record file already shows a briefing for this
 * history in the last 8 hours, for this session key (interactive) or as a report (non-interactive). Reads the file's last
 * 256 KiB only; any doubt is "no".
 */
export function briefedInStoreTail(home: string, historyId: string, key: string | undefined, interactive: boolean): boolean {
  try {
    const me = effectiveAccount();
    const facts = operatorPlatform() === "win32" ? readCache(home).windows : undefined;
    const file = facts !== undefined ? facts.file : join(writerTarget(home, me).folder, ownFileName(me));
    if (file === undefined) return false;
    const fd = fs.openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    let text: string;
    try {
      const s = fs.fstatSync(fd);
      if (!s.isFile()) return false;
      const start = Math.max(0, s.size - 256 * 1024), buffer = Buffer.alloc(s.size - start);
      fs.readSync(fd, buffer, 0, buffer.length, start);
      text = buffer.toString("utf8");
    } finally { fs.closeSync(fd); }
    const now = nowMs();
    for (const raw of text.split("\n")) {
      if (raw.length > LINE_LIMIT || !raw.includes("briefing-shown")) continue;
      const l = parseLine(raw) as Partial<OperatorLine> | typeof UNPARSED;
      if (l === UNPARSED || l === null || typeof l !== "object" || l.kind !== "briefing-shown" || typeof l.at !== "string" || !ISO_AT.test(l.at)) continue;
      const at = Date.parse(l.at), body = (l.body ?? {}) as { sessionKey?: unknown; trigger?: unknown; subject?: unknown; terminal?: unknown };
      if (l.scope?.historyId !== historyId || !(now - at <= REBRIEF_MS && at <= now + 60_000)) continue;
      // H4: only a briefing shown at a terminal counts for a terminal session (a brief run without one marks nothing).
      if (interactive ? body.sessionKey === key && body.terminal === true && body.subject === undefined : body.trigger === "report") return true;
    }
  } catch { /* no: the step decides as if nothing was found */ }
  return false;
}
/** The sha256 of the line that ends at byte 'end' of 'path', or undefined (C8). */
export function lineEndingAt(path: string, end: number): string | undefined {
  try {
    const fd = fs.openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      const s = fs.fstatSync(fd);
      if (end > s.size || end < 1) return undefined;
      // M11: back to the line's start, however long the line (up to 64 KiB), so a long last line is hashed as it was.
      const start = Math.max(0, end - 64 * 1024), buffer = Buffer.alloc(end - start);
      fs.readSync(fd, buffer, 0, buffer.length, start);
      const text = buffer.toString("utf8").replace(/\n$/, "");
      const raw = text.slice(text.lastIndexOf("\n") + 1);
      return lineHash(raw);
    } finally { fs.closeSync(fd); }
  } catch { return undefined; }
}

// ---------------------------------------------------------------- refusals (section 6)
export type RefusalFields = Readonly<{
  surface: Surface; operation: string; code: string; errorReason?: string; effect: Effect; stage?: string; class?: string;
  agentId?: string; hostSession?: string; refusalId?: string; historyRecord?: "none" | "spooled" | "lost-to-conflict"; interactive?: boolean;
  /** the history the refused command named, as given; recorded only if a file exists there (P10). */
  historyPath?: string; historyId?: string; service?: string; dataDir?: string;
}>;
/** S1 item 4 for a writer, with no child: Linux reads the logind record or loginuid; elsewhere, root whose HOME is another
 * account's folder is treated as sudo (so its home comes from the account database, never from HOME). */
export function writerSudo(): Readonly<{ sudo: boolean; loginAccount?: AccountRef }> {
  const me = effectiveAccount();
  if (operatorPlatform() === "linux") {
    const s = linuxSession();
    if (!underSudo(s, me)) return { sudo: false };
    const l = s.loginAccount;
    return { sudo: true, ...(l === undefined ? {} : { loginAccount: Object.freeze({ ...(l.id === undefined ? {} : { id: l.id }), ...(l.name === undefined ? {} : { name: l.name }) }) }) };
  }
  // MR-481 (the sweep): a home folder root cannot even stat leaves "sudo" unknown; the safe answer is sudo (the account database's
  // home, root's own), never HOME (another account's folder, where a root-owned record would be written).
  if (me.uid === 0) { try { return { sudo: fs.statSync(os.homedir()).uid !== 0 }; } catch { return { sudo: true }; } }
  return { sudo: false };
}
/** P4: never persisted. */
export const NOT_PERSISTED: ReadonlySet<string> = new Set(["USAGE", "UNKNOWN_COMMAND", "COSIGN_DECLINED", "HELP"]);
const dayOf = (ms: number): string => new Date(ms).toISOString().slice(0, 10);
const realIfExists = (path: string | undefined): string | undefined => {
  if (path === undefined || path === "") return undefined;
  try { return fs.realpathSync(path); } catch { return undefined; }
};
/** P10: the scope of a line. A path that does not exist is never recorded. */
export function scopeFor(fields: Readonly<{ historyPath?: string; historyId?: string; service?: string; dataDir?: string }>): Readonly<{ scope: LineScope; pathGiven?: "not found" }> {
  const history = realIfExists(fields.historyPath);
  const dataDir = realIfExists(fields.dataDir);
  const scope: { history?: string; historyId?: string; service?: string; dataDir?: string } = {};
  if (history !== undefined) { scope.history = history; if (fields.historyId !== undefined) scope.historyId = fields.historyId; }
  if (fields.service !== undefined && dataDir !== undefined) { scope.service = fields.service; scope.dataDir = dataDir; }
  const notFound = (fields.historyPath !== undefined && fields.historyPath !== "" && history === undefined) || (fields.dataDir !== undefined && dataDir === undefined);
  return { scope, ...(notFound ? { pathGiven: "not found" as const } : {}) };
}
const scopeKey = (scope: LineScope): string => scope.history ?? (scope.dataDir === undefined ? "-" : scope.service + ":" + scope.dataDir);
export type RecordOutcome = Readonly<{ recorded: boolean; counted: boolean; cause?: NotRecordedCause }>;
/** P1, P2: the one refusal writer every surface calls where its refusal is sent. One line per refusal, or a count past the
 * day's cap (P6); never a sentence, a detail, an input or a path other than the scope. Never throws. */
export function recordRefusal(fields: RefusalFields, kind: "refusal" | "fail-open" = "refusal"): RecordOutcome {
  try {
    if (NOT_PERSISTED.has(fields.code)) return { recorded: false, counted: false };
    const sudo = writerSudo();
    const home = operatorHome(sudo.sudo);
    const { scope, pathGiven } = scopeFor(fields);
    const cache = readCache(home);
    // MR-483: a state that is there but could not be loaded cannot keep the day's count (writeCache refuses it, so every
    // refusal would count from 0 and P6's cap would never hold): no line is written, and the cause is named. A missing state
    // starts empty as before.
    if (cacheWriteRefusal(cache) !== undefined) return { recorded: false, counted: false, cause: "STORE_NOT_WRITABLE" };
    const day = dayOf(nowMs());
    const dayCounts = cache.refusals[day] ?? (cache.refusals[day] = {});
    // M2: at most 128 scopes a day are counted one by one; refusals for further scopes share one count and one cap, so many
    // paths cannot reset P6's caps or grow the cache past its limit.
    const key = Object.hasOwn(dayCounts, scopeKey(scope)) || Object.keys(dayCounts).length < 128 ? scopeKey(scope) : "*other*";
    const entry = dayCounts[key] ?? (dayCounts[key] = { count: 0, overflow: 0, codes: {} });
    // P6: a refusal-count for an earlier day whose cap was passed is written by the first writer of a later day.
    flushEarlierCounts(cache, day, fields.surface);
    if (entry.count >= REFUSAL_DAILY_CAP) {
      entry.overflow += 1; entry.codes[fields.code] = (entry.codes[fields.code] ?? 0) + 1;
      writeCache(home, cache);
      return { recorded: false, counted: true, cause: "OVER_DAILY_LIMIT" };
    }
    const body: Record<string, unknown> = { operation: fields.operation, code: fields.code, effect: fields.effect };
    if (fields.errorReason !== undefined) body.errorReason = fields.errorReason;
    if (fields.stage !== undefined) body.stage = fields.stage;
    if (fields.class !== undefined) body.class = fields.class;
    if (fields.agentId !== undefined) body.agentId = fields.agentId;
    if (fields.hostSession !== undefined) body.hostSession = fields.hostSession;
    if (fields.refusalId !== undefined) body.refusalId = fields.refusalId;
    if (fields.historyRecord !== undefined) body.historyRecord = fields.historyRecord;
    if (fields.interactive !== undefined) body.interactive = fields.interactive;
    if (pathGiven !== undefined) body.pathGiven = pathGiven;
    const result = appendOperatorLine(kind, scope, body, { surface: fields.surface, home, ...(sudo.loginAccount === undefined ? {} : { loginAccount: sudo.loginAccount }) });
    if (result.written) { entry.count += 1; writeCache(home, cache); return { recorded: true, counted: false }; }
    noteNotRecorded(cache, result.cause ?? "STORE_NOT_WRITABLE");
    writeCache(home, cache);
    return { recorded: false, counted: false, cause: result.cause ?? "STORE_NOT_WRITABLE" };
  } catch { return { recorded: false, counted: false, cause: "STORE_NOT_WRITABLE" }; }
}
/** P9, MR-274: a line (a refusal, or a briefing-shown line) that could not be written is counted; doctor and brief say so. */
export function noteNotRecorded(cache: OperatorCache, cause: NotRecordedCause): void {
  const n = cache.notRecorded;
  cache.notRecorded = { count: (n?.count ?? 0) + 1, first: n?.first ?? nowMs(), cause };
}
/** MR-274: the same count for a writer that holds no cache (the hook's briefing-shown line). Never throws. */
export function countNotRecorded(home: string, cause: NotRecordedCause): void {
  try { const cache = readCache(home); noteNotRecorded(cache, cause); writeCache(home, cache); } catch { /* P9: never throws */ }
}
/** P6: writes one refusal-count line per (day, scope) whose cap was passed, for days before 'today'; clears them. */
export function flushEarlierCounts(cache: OperatorCache, today: string, surface: Surface, force = false): number {
  let written = 0;
  for (const [day, scopes] of Object.entries(cache.refusals)) {
    if (day >= today && !force) continue;
    for (const [key, entry] of Object.entries(scopes)) {
      if (entry.overflow <= 0) continue;
      const scope: LineScope = key === "-" ? {} : key.startsWith("/") ? { history: key } : {};
      const r = appendOperatorLine("refusal-count", scope, { day, count: entry.overflow, codes: topCodes(entry.codes), ...(cache.notRecorded === undefined ? {} : { notRecorded: cache.notRecorded.count }) }, { surface });
      if (r.written) { entry.overflow = 0; entry.codes = {}; written += 1; }
    }
  }
  return written;
}
const topCodes = (codes: Readonly<Record<string, number>>): Record<string, number> => {
  const sorted = Object.entries(codes).sort((a, b) => b[1] - a[1]);
  const out: Record<string, number> = Object.fromEntries(sorted.slice(0, 32));
  const rest = sorted.slice(32).reduce((n, [, c]) => n + c, 0);
  if (rest > 0) out.OTHER = rest;
  return out;
};
/** P7: refusals a stranger can cause are counted in memory and written as one refusal-count line per hour with any. */
export class HourlyRefusalCounter {
  private hour = "";
  private counts: Record<string, number> = {};
  private readonly surface: Surface;
  private readonly service: string;
  private readonly dataDir: string | undefined;
  constructor(surface: Surface, service: string, dataDir: string | undefined) { this.surface = surface; this.service = service; this.dataDir = dataDir; }
  add(code: string): void {
    const hour = new Date(nowMs()).toISOString().slice(0, 13);
    if (hour !== this.hour) { this.flush(); this.hour = hour; }
    this.counts[code] = (this.counts[code] ?? 0) + 1;
  }
  /** Writes the hour's line (at the hour's end, or at exit); never throws. */
  flush(): boolean {
    const total = Object.values(this.counts).reduce((a, b) => a + b, 0);
    if (total === 0) return false;
    const { scope } = scopeFor({ service: this.service, ...(this.dataDir === undefined ? {} : { dataDir: this.dataDir }) });
    const r = appendOperatorLine("refusal-count", scope, { hour: this.hour, count: total, codes: topCodes(this.counts) }, { surface: this.surface });
    this.counts = {};
    return r.written;
  }
}
/** P9: the sentence an interactive irontrellis run adds after a refusal that could not be recorded. */
export const notRecordedSentence = (cause: NotRecordedCause): string => "note: this refusal " + (cause === "NOT_CONFIRMED" ? "may be missing from" : "could not be recorded for") + " the next operator's briefing (" + NOT_RECORDED_WORDS[cause] + ").";

// ---------------------------------------------------------------- the shared store's set-up
export type InitFailure = "NOT_ROOT" | "GROUP_REQUIRED" | "GROUP_NOT_FOUND" | "PATH_NOT_SAFE" | "ALREADY_PRESENT";
export type InitResult = Readonly<{ ok: true; folder: string; group: string; gid: number; made: readonly string[] }> | Readonly<{ ok: false; reason: InitFailure; folder: string; made: readonly string[]; passes?: boolean; problem?: string }>;
/** The gid of a group by name, from /etc/group (Linux) or the seam's root; undefined when there is none. */
export function groupId(name: string): number | undefined {
  const text = readSmall("/etc/group", 4 * 1024 * 1024) ?? "";
  for (const line of text.split("\n")) { const f = line.split(":"); if (f[0] === name && f[2] !== undefined && /^\d+$/.test(f[2])) return Number(f[2]); }
  const directory = getent("group", name);
  if (directory !== undefined && directory[2] !== undefined && /^\d+$/.test(directory[2])) return Number(directory[2]);
  if (operatorPlatform() === "darwin" && operatorSeams().root === undefined) {
    const r = childProcess.spawnSync("/usr/bin/dscl", [".", "-read", "/Groups/" + name, "PrimaryGroupID"], { shell: false, env: {}, timeout: SESSION_CHILD_MS, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
    const m = /PrimaryGroupID:\s*(\d+)/.exec(r.stdout ?? "");
    if (m !== null) return Number(m[1]);
  }
  return undefined;
}
/** L4: creates and never adopts. Root only; IronTrellis never starts sudo. */
export function initSharedStore(group: string | undefined): InitResult {
  const folder = sharedStoreFolder() ?? SHARED_STORE_LINUX;
  const made: string[] = [];
  if (group === undefined || group === "") return { ok: false, reason: "GROUP_REQUIRED", folder, made };
  if (process.getuid?.() !== 0) return { ok: false, reason: "NOT_ROOT", folder, made };
  const gid = groupId(group);
  if (gid === undefined) return { ok: false, reason: "GROUP_NOT_FOUND", folder, made };
  if (fs.lstatSync(folder, { throwIfNoEntry: false }) !== undefined || fs.lstatSync(join(folder, "administrators.jsonl"), { throwIfNoEntry: false }) !== undefined) {
    const problem = sharedStoreProblem(folder);
    return { ok: false, reason: "ALREADY_PRESENT", folder, made, passes: problem === undefined, ...(problem === undefined ? {} : { problem }) };
  }
  const parts = folder.split(sep).filter((p) => p !== "");
  let dir: string = sep;
  for (const part of parts.slice(0, -1)) {
    dir = join(dir, part);
    const st = fs.lstatSync(dir, { throwIfNoEntry: false });
    if (st === undefined) { try { fs.mkdirSync(dir, { mode: 0o755 }); fs.chmodSync(dir, 0o755); made.push(dir); } catch { return { ok: false, reason: "PATH_NOT_SAFE", folder, made, problem: dir + " could not be made" }; } continue; }
    if (st.isSymbolicLink() || !st.isDirectory() || st.uid !== 0 || (st.mode & 0o022) !== 0) return { ok: false, reason: "PATH_NOT_SAFE", folder, made, problem: dir + " is a link or not root's alone" };
  }
  try {
    fs.mkdirSync(folder, { mode: 0o700 }); made.push(folder);
    fs.chownSync(folder, 0, gid);
    fs.chmodSync(folder, SHARED_FOLDER_MODE);
    const admin = join(folder, "administrators.jsonl");
    const fd = openNewFileAtName(admin, 0o640, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0)); // MR-483: the name is the new file
    try {
      fs.fchownSync(fd, 0, gid); fs.fchmodSync(fd, 0o640);
      const at = new Date(nowMs());
      const me = effectiveAccount();
      const line: OperatorLine = { version: OPERATOR_RECORD_VERSION, id: randomBytes(16).toString("hex"), kind: "store-initialized", at: at.toISOString(), zone: zoneOf(at), machine: machineOf(), account: accountRef(me), scope: {}, surface: "irontrellis", body: { group, gid } };
      fs.writeSync(fd, JSON.stringify(line) + "\n");
    } finally { fs.closeSync(fd); }
    made.push(admin);
  } catch { return { ok: false, reason: "PATH_NOT_SAFE", folder, made, problem: "the folder could not be made as L4 lays out" }; }
  return { ok: true, folder, group, gid, made };
}
/** irontrellis operator-store status and doctor (D1): which stores exist, whether each passes L5, sizes. */
export type StoreStatus = Readonly<{ perAccount: Readonly<{ folder: string; exists: boolean; problem?: NotRecordedCause; bytes: number }>;
  shared: Readonly<{ folder?: string; exists: boolean; problem?: string; gid?: number; member?: boolean; bytes: number }>; cache: Readonly<{ path: string; private: boolean; exists: boolean }> }>;
export function storeStatus(home: string): StoreStatus {
  const sizeOf = (folder: string): number => { try { return fs.readdirSync(folder).reduce((n, f) => { try { return n + fs.lstatSync(join(folder, f)).size; } catch { return n; } }, 0); } catch { return 0; } };
  const per = perAccountFolder(home), sharedFolder = sharedStoreFolder();
  const perProblem = folderProblem(per);
  const sharedExists = sharedFolder !== undefined && fs.existsSync(sharedFolder);
  const sharedProblem = sharedExists ? sharedStoreProblem(sharedFolder!) : undefined;
  let gid: number | undefined;
  try { gid = sharedExists ? fs.statSync(sharedFolder!).gid : undefined; } catch { gid = undefined; }
  const cp = cachePath(home);
  const cs = fs.lstatSync(cp, { throwIfNoEntry: false });
  return {
    perAccount: { folder: per, exists: fs.existsSync(per), ...(perProblem === undefined ? {} : { problem: perProblem }), bytes: sizeOf(per) },
    shared: { ...(sharedFolder === undefined ? {} : { folder: sharedFolder }), exists: sharedExists, ...(sharedProblem === undefined ? {} : { problem: sharedProblem }), ...(gid === undefined ? {} : { gid, member: memberOf(gid) }), bytes: sharedExists ? sizeOf(sharedFolder!) : 0 },
    cache: { path: cp, exists: cs !== undefined, private: cs !== undefined && cs.isFile() && (myUid() === undefined || (cs.uid === myUid() && (cs.mode & 0o077) === 0)) },
  };
}

/** Windows (section 8): the full brief's one helper read, re-exported for the CLI on this internal subpath. */
export { windowsBriefingRead, windowsRecordsFolder, recordsFolderNotRecorded } from "./windows-rotation.ts";
/** Windows: what the full brief's helper read found is kept in the cache, so later writers start no PowerShell. */
export function rememberWindowsRecordFacts(home: string, facts: WindowsRecordFacts): boolean {
  const cache = readCache(home);
  cache.windows = facts;
  sidOnce = facts.sid;
  return writeCache(home, cache);
}

/** Section 10 (MR-235 (c)): the open state's hashes of an owner handle, for the hook's agent briefing (internal). */
export { ownerHistoryView } from "./owner-state.ts";
/** Limits that the coding-agent hook never uses up, for the doctor and the hook's session start (internal). */
export { ownerUncountedLimits, uncountedLimits, UNCOUNTED_FIX } from "./owner-state.ts";
/** What an owner command of the CLI hands to the witness check that opens its history (cli/src/history.ts openWriter). */
export { EarlierKeyChangeRecorded, leaveKeyChange, onlyUnlessRecorded, resultRecordedAlone, rotationCompletingCheck, settleKeyChange } from "./owner-state.ts";

/** MR-243: the one internal subpath. The briefing module is loaded from here on demand (a sign-in, brief, doctor, a
 * SessionStart), never on a command's ordinary path; its types are re-exported for the callers. */
export type BriefingModule = typeof import("./briefing.ts");
export type { Briefing, BriefingItem, Built, HistoryView, KnownIssues } from "./briefing.ts";
export const loadBriefingModule = async (): Promise<BriefingModule> => await import("./briefing.ts");
/** MR-318: Core's allow-list of fixed INVALID_HISTORY reader texts, for the CLI's upgrade refusal (the gateway takes it from the
 * private Gateway bridge); one list, so every surface prints the same texts. */
export { historyReaderText, LINE_REFUSALS } from "./history-reader-text.ts";
/** MR-346: the closed INVALID_HISTORY subreasons (the CLI shows a subreason only when it is one of them) and the line
 * refusals' finding and next step, for the CLI's sentence, next step and upgrade refusal. */
export { HISTORY_REJECTED_STEP, INTERNAL_INVARIANT_STEP, INVALID_HISTORY_REASONS, LINE_REFUSAL_TEMPLATES } from "./history-reader-text.ts";
// The checked recovery of the witness side file's lock, for `irontrellis witness recover-lock` (WITNESS-STATE-FIX-DESIGN-02 section 4.3).
export { pendingRotationText } from "./witness-session.ts";
export { recoverWitnessLock, type WitnessRecoveryItem, type WitnessRecoveryReport } from "./witness-lock-recovery.ts";

// Internal diagnostic shared with the CLI. No names leave this function.
export { legacyHookIdCount } from "./hook-record-ids.ts";
