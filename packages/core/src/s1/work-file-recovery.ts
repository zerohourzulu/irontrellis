import * as fs from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { checkWorkPathFollowed, makeWindowsFolderPrivate, readRegularFileSync, setWindowsFolderPrivate, verifyWindowsRun, type WindowsScratch, WINDOWS_ACL_NOTE_MAX_BYTES, WINDOWS_O_EXLOCK, windowsFileRules, windowsFinalPathIs } from '../platform.ts';

const compact = {run:'R', work:'W', entity:'E', inspect:'I', facts:'F'};
const previous = {
  run:'mem01-spill-run-', work:'mem01-spill-parent-', entity:'irontrellis-entity-v2-',
  inspect:'mem01-inspect-parent-v2-', facts:'irontrellis-facts-v2-'
};
type Kind = keyof typeof compact;
type ParentKind = Exclude<Kind, 'run'>;
const statOptions = { bigint: true } as const;

// A PID lookup and the recorded PID must refer to the same namespace. The
// boot ID distinguishes Linux kernels that have assigned the same namespace ino.
function namespace(): string | undefined {
  // f21: one scope for Windows; its names never match a Linux or macOS scope, nor the pre-f21 'unknown' shape.
  if (windowsFileRules()) return 'win';
  if (process.platform === 'darwin') return 'mac';
  if (process.platform !== 'linux') return undefined;
  try {
    const boot = readRegularFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
    const ns = fs.statSync('/proc/self/ns/pid', statOptions);
    if (/^[a-f0-9-]{36}$/.test(boot)) return `linux-${boot}-${ns.dev}-${ns.ino}`;
  } catch { /* A named spill still works without readable procfs. */ }
  return undefined;
}

// H10's shortest mkdtemp prefix is 18 bytes. The kind and base-36 PID
// delimit a scope fingerprint sized to the remaining budget. Both formats
// leave the final six random characters to mkdtemp.
function scopeTag(scope: string | undefined): string {
  if (scope === undefined) return 'unknown';
  if (scope === 'mac') return 'mac';
  if (scope === 'win') return 'win';
  return createHash('sha256').update(scope).digest('base64url');
}

function tagged(kind: Kind, pid: string, tag: string): string {
  return compact[kind] + pid + '-' + tag.slice(0, 16 - pid.length);
}

function newDirectory(parent: string, kind: Kind, scratch?: WindowsScratch, deferCheck = false): string {
  const made = fs.mkdtempSync(join(parent, tagged(kind, process.pid.toString(36), scopeTag(namespace()))));
  // f21 section 3A: on Windows every folder the work-file code makes is private, and read back, before anything is put in
  // it. A run, and the W parent of a single work file, is only set here: the work file reads it back with its parent in
  // one icacls run before the body is created (verifyWorkRun). The read-back bytes are charged to the caller's ledger.
  if (windowsFileRules()) { if (deferCheck) setWindowsFolderPrivate(made, scratch); else makeWindowsFolderPrivate(made, scratch); }
  return made;
}

/** f21 section 3A (Windows): the read-back of a run folder and its parent before the run is used (`parentMade`: this open made
 * the parent). No verdict is kept between opens (MR-191 item 2). */
export function verifyWorkRun(parent: string, run: string, parentMade: boolean, scratch?: WindowsScratch): void {
  verifyWindowsRun(parent, run, parentMade, scratch);
}

/** A run folder in `parent`; on Windows set private, to be read back with `verifyWorkRun` before use. */
export function newRun(parent: string, scratch?: WindowsScratch): string {
  return newDirectory(parent, 'run', scratch, true);
}

const ownedPasses = new Map<string, object>();
/** A new work parent under TEMP. `'work'` (a single work file's own parent) is only set on Windows and read back with its run. */
export function newWorkParent(kind: ParentKind, scratch?: WindowsScratch): string {
  // f21 section 3 step 4: on Windows TEMP's final path (a junction, another letter case or a short name is resolved here).
  // MR-453: a TEMP Windows will not resolve because of a link on its path is ENOFOLLOW, before that.
  if (windowsFileRules()) checkWorkPathFollowed(tmpdir());
  const root = windowsFileRules() ? fs.realpathSync.native(tmpdir()) : fs.realpathSync(tmpdir());
  const parent = newDirectory(root, kind, scratch, kind === 'work');
  if (kind !== 'work') ownedPasses.set(parent, {});
  return parent;
}
export function releaseWorkParent(parent: string): void { ownedPasses.delete(parent); }

function owner(name: string, kind: Kind, scope: string, tag: string): number | undefined {
  if (name.startsWith(compact[kind])) {
    const match = /^.([1-9a-z][0-9a-z]{0,5})-/.exec(name);
    const encoded = match?.[1];
    if (!encoded || !/^[A-Za-z0-9]{6}$/.test(name.slice(-6))) return undefined;
    const pid = parseInt(encoded, 36);
    if (pid <= 0x7fffffff && name.slice(0, -6) === tagged(kind, encoded, tag)) return pid;
    return undefined;
  }
  const start = previous[kind] + scope + '-';
  if (!name.startsWith(start)) return undefined;
  const match = /^([1-9]\d{0,9})-[A-Za-z0-9]{6}$/.exec(name.slice(start.length));
  if (match && Number(match[1]) <= 0x7fffffff) return Number(match[1]);
  return undefined;
}
function gone(pid: number): boolean {
  try { process.kill(pid, 0); } catch (e) { return (e as NodeJS.ErrnoException).code === 'ESRCH'; }
  return false;
}

function same(a: fs.BigIntStats, b: fs.BigIntStats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.mode === b.mode && a.uid === b.uid && a.gid === b.gid;
}

type Held = { fd: number; stat: fs.BigIntStats; anchor: string };
function pin(name: string, expected: fs.BigIntStats, fds: number[]): Held | undefined {
  const flags = fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK | fs.constants.O_NOCTTY;
  const fd = fs.openSync(name, flags | (expected.isDirectory() ? fs.constants.O_DIRECTORY : 0));
  fds.push(fd);
  const stat = fs.fstatSync(fd, statOptions);
  if (!same(expected, stat) || expected.size !== stat.size || expected.nlink !== stat.nlink || expected.mtimeNs !== stat.mtimeNs) return undefined;
  // The fd keeps the inode allocated while these directory-relative paths are
  // used, including if an ancestor is renamed. Unsupported volumes fail closed.
  const anchor = process.platform === 'darwin' ? `/.vol/${stat.dev}/${stat.ino}` : `/proc/self/fd/${fd}`;
  if (stat.isDirectory() && !same(stat, fs.statSync(anchor, statOptions))) return undefined;
  return { fd, stat, anchor };
}

type PinnedPath = { path: string; held: Held };
const optionalStat = { bigint: true, throwIfNoEntry: false } as const;

function named(entry: PinnedPath): boolean {
  const stat = fs.lstatSync(entry.path, optionalStat);
  return stat !== undefined && same(entry.held.stat, stat);
}

function bodyMatches(entry: PinnedPath, links: bigint): boolean {
  const stat = fs.lstatSync(entry.path, optionalStat);
  const held = fs.fstatSync(entry.held.fd, statOptions);
  return stat !== undefined && same(entry.held.stat, stat) && same(stat, held) &&
    stat.nlink === links && held.nlink === links && stat.size === 0n && held.size === 0n &&
    stat.mtimeNs === entry.held.stat.mtimeNs && held.mtimeNs === stat.mtimeNs;
}

function openPath(path: string, directory: Held, isDirectory: boolean, fds: number[]): PinnedPath | undefined {
  const stat = fs.lstatSync(path, optionalStat);
  if (!stat || stat.dev !== directory.stat.dev || stat.uid !== BigInt(process.getuid!()) ||
      (isDirectory ? !stat.isDirectory() || (stat.mode & 0o7777n) !== 0o700n :
        !stat.isFile() || (stat.mode & 0o7777n) !== 0o600n)) return undefined;
  const held = pin(path, stat, fds);
  return held && {path, held};
}

// Restore a changed Round 3–5 claim. mkdir reserves the original basename
// exclusively. Only the empty reservation we just acquired can be replaced.
// A kill after mkdir leaves an ordinary empty dead run for the next pass.
function restoreLegacy(source: PinnedPath, original: string, fds: number[]): void {
  fs.mkdirSync(original, {mode: 0o700});
  const reserved = fs.lstatSync(original, statOptions);
  try {
    const held = pin(original, reserved, fds);
    if (held && named(source) && named({path: original, held})) {
      fs.renameSync(source.path, original);
    }
  } finally {
    const current = fs.lstatSync(original, optionalStat);
    if (current && same(reserved, current)) fs.rmdirSync(original);
  }
}

const scanned = new WeakSet<object>();
// Symbols survive object spread into replacement WorkFiles.
export const workPass = Symbol('work-file pass');

export function recoverWorkFiles(parent: string | undefined, pass: object): void {
  const shared = parent === undefined ? undefined : ownedPasses.get(parent);
  const alreadyScanned = scanned.has(pass) || (shared !== undefined && scanned.has(shared));
  scanned.add(pass);
  if (shared) scanned.add(shared);
  if (alreadyScanned) return;
  const rootFds: number[] = [];
  try {
    const scope = namespace();
    if (!scope) return;
    const tag = scopeTag(scope);
    // f21 section 4: Windows has its own route; the POSIX route below (process.getuid, descriptor anchors) is not taken.
    if (windowsFileRules()) { recoverWindows(shared ? dirname(parent!) : parent ?? fs.realpathSync.native(tmpdir()), parent !== undefined && !shared, tag); return; }
    const root = shared ? dirname(parent!) : parent ?? fs.realpathSync(tmpdir());
    const stat = fs.lstatSync(root, statOptions);
    const uid = BigInt(process.getuid!());
    const privateRoot = stat.uid === uid && (stat.mode & 0o7777n) === 0o700n;
    if (!stat.isDirectory() || (!privateRoot && (
      (parent !== undefined && !shared) || (stat.uid !== uid && stat.uid !== 0n) ||
      ((stat.mode & 0o022n) !== 0n && (stat.mode & 0o1000n) === 0n)))) return;
    const rootDir = pin(root, stat, rootFds);
    if (!rootDir) return;
    let remaining = 64;
    const exhausted = Symbol();
    function read(stream: fs.Dir): string | undefined {
      if (!remaining) throw exhausted;
      const result = stream.readSync();
      if (result) remaining--;
      return result?.name;
    }
    // Read only until the expected layout has been disproved. Every returned
    // name uses the same allowance, including names in interrupted claims.
    function children(dir: Held, limit: number): string[] {
      const stream = fs.opendirSync(dir.anchor, {bufferSize: 1});
      const names: string[] = [];
      try {
        while (names.length <= limit) {
          const name = read(stream);
          if (name === undefined) break;
          names.push(name);
        }
        return names;
      } finally { stream.closeSync(); }
    }

    // The exclusive link is the claim. body and c/b denote the same inode
    // until body is removed. Then only c/b remains. rmdir is itself an
    // atomic emptiness check. /c/b is shorter than /body on every volume.
    // Our threat model treats another process running as the same UID as trusted
    // (it can already delete or alter any of the user's files), so exclusivity
    // against a hostile same-UID actor through the final syscall is not required.
    function collectRun(run: PinnedPath, current: () => boolean, fds: number[]): void {
      const names = children(run.held, 2);
      if (names.some(n => n !== 'body' && n !== 'c') || !current()) return;
      if (names.length === 0) { fs.rmdirSync(run.path); return; }
      const original = join(run.held.anchor, 'body');
      const directory = join(run.held.anchor, 'c');
      const body = names.includes('body') ? openPath(original, run.held, false, fds) : undefined;
      if (names.includes('body') && !body) return;
      let created: fs.BigIntStats | undefined;
      if (!names.includes('c')) {
        if (!body || !bodyMatches(body, 1n) || !current()) return;
        fs.mkdirSync(directory, {mode: 0o700});
        created = fs.lstatSync(directory, statOptions);
      }
      try {
        const claim = openPath(directory, run.held, true, fds);
        if (!claim) return;
        const heldPath = join(claim.held.anchor, 'b');
        const entries = created ? [] : children(claim.held, 1);
        if (entries.length && (entries.length !== 1 || entries[0] !== 'b')) return;
        const stillCurrent = () => current() && named(claim);
        if (!stillCurrent()) return;
        let heldBody: PinnedPath | undefined;
        if (entries.length) {
          heldBody = openPath(heldPath, claim.held, false, fds);
          if (!heldBody || (body && !same(body.held.stat, heldBody.held.stat))) return;
        } else if (body) {
          if (!bodyMatches(body, 1n)) { fs.rmdirSync(directory); return; }
          fs.linkSync(original, heldPath); // EEXIST leaves the winner's name untouched.
          heldBody = {path: heldPath, held: body.held};
        }
        if (heldBody) {
          if (!stillCurrent() || !named(heldBody)) return;
          if (body && named(body)) {
            if (!bodyMatches(body, 2n) || !bodyMatches(heldBody, 2n)) {
              // Undo only our duplicate name. The original retains the changed inode.
              if (named(body) && named(heldBody)) {
                fs.unlinkSync(heldPath);
                if (stillCurrent()) fs.rmdirSync(directory);
              }
              return;
            }
            fs.unlinkSync(original);
          }
          if (!stillCurrent() || !named(heldBody)) return;
          if (fs.lstatSync(original, optionalStat)) return;
          if (!bodyMatches(heldBody, 1n)) {
            // The bytes/link count changed after the public name was removed.
            // link never replaces a new occupant, including during retry.
            fs.linkSync(heldPath, original);
            fs.unlinkSync(heldPath);
            if (stillCurrent()) fs.rmdirSync(directory);
            return;
          }
          fs.unlinkSync(heldPath);
        }
        if (stillCurrent()) fs.rmdirSync(directory);
        if (current()) fs.rmdirSync(run.path);
      } finally {
        // Includes failure to pin a new, empty claim under descriptor pressure.
        // Nonempty claims retain the inode for the next pass.
        const residue = created && fs.lstatSync(directory, optionalStat);
        if (created && residue && same(created, residue) && current()) {
          try { fs.rmdirSync(directory); } catch (e) {
            if (!['ENOENT','ENOTEMPTY','EEXIST'].includes((e as NodeJS.ErrnoException).code ?? '')) throw e;
          }
        }
      }
    }
    const kinds: Kind[] = ['work', 'entity', 'inspect', 'facts'];
    if (privateRoot) kinds.push('run');
    const stream = fs.opendirSync(rootDir.anchor, {bufferSize: 1});
    // Retry a collision once after scanning the remaining names. A killed
    // legacy rollback may have left an ordinary empty run at its target.
    const oldClaims: string[] = [];
    let enumerated = false;
    try {
      while (remaining > 0) {
        let name: string | undefined;
        if (!enumerated) {
          name = read(stream);
          if (name === undefined) enumerated = true;
        }
        if (enumerated) name = oldClaims.pop();
        if (name === undefined) break;
        const legacy = /^\.mem01-claim-([1-9]\d{0,9})-(\d+)-(.+)$/.exec(name);
        const original = legacy?.[3] ?? name;
        const kind = kinds.find(k => original.startsWith(compact[k]) || original.startsWith(previous[k]));
        const pid = kind && owner(original, kind, scope, tag);
        if (!pid || !gone(pid)) continue;
        const fds: number[] = [];
        try {
          const top = openPath(join(rootDir.anchor, name), rootDir, true, fds);
          if (!top) continue;
          const current = () => gone(pid) && same(stat, fs.lstatSync(root, statOptions)) && named(top);
          if (!current()) continue;
          if (legacy) {
            const oldPid = Number(legacy[1]);
            if (oldPid > 0x7fffffff || !gone(oldPid) || String(top.held.stat.ino) !== legacy[2]) continue;
            const target = join(rootDir.anchor, original);
            if (fs.lstatSync(target, optionalStat)) {
              if (!enumerated) oldClaims.push(name);
              continue;
            }
            restoreLegacy(top, target, fds);
            top.path = target;
            if (!current()) continue;
          }
          if (kind === 'run') { collectRun(top, current, fds); continue; }
          const names = children(top.held, 1);
          if (names.length === 1 && owner(names[0]!, 'run', scope, tag) === pid) {
            const run = openPath(join(top.held.anchor, names[0]!), top.held, true, fds);
            if (run) collectRun(run, () => current() && named(run), fds);
          }
          if (current()) fs.rmdirSync(top.path);
        } catch (error) {
          if (error === exhausted) break;
          const code = (error as NodeJS.ErrnoException).code;
          if (code === 'EMFILE' || code === 'ENFILE') break;
          if (code === 'ERR_ACCESS_DENIED') continue;
          if (!code || code.startsWith('ERR_')) throw error;
        } finally { for (const fd of fds.reverse()) fs.closeSync(fd); }
      }
    } finally { stream.closeSync(); }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ERR_ACCESS_DENIED') return;
    if (!code || code.startsWith('ERR_')) throw error;
  } finally { for (const fd of rootFds) fs.closeSync(fd); }
}

// ---------------------------------------------------------------- f21 section 4: the recovery pass on Windows
// No child process, no ACL read: what the ACL forbids, the pass cannot do, and leaves. Only compact names with the 'win' tag
// match. Every removal is by identity (device, file id, not a visible link, final path where it was found), asked again
// right before it. Trust model as on POSIX: another process of this account is trusted (see collectRun above).
function windowsOwner(name: string, kind: Kind, tag: string): number | undefined {
  if (!name.startsWith(compact[kind])) return undefined;
  const encoded = /^.([1-9a-z][0-9a-z]{0,5})-/.exec(name)?.[1];
  if (!encoded || !/^[A-Za-z0-9]{6}$/.test(name.slice(-6))) return undefined;
  const pid = parseInt(encoded, 36);
  return pid <= 0x7fffffff && name.slice(0, -6) === tagged(kind, encoded, tag) ? pid : undefined;
}
type WinEntry = Readonly<{ path: string; stat: fs.BigIntStats }>;
/** MR-212 M4: the most names one Windows pass reads, of any kind and at any depth (64 of them may be work-shaped). */
export const WINDOWS_PASS_NAMES_READ = 4096;
/** MR-218 item 1: the folders in which a Windows pass of this process stopped at WINDOWS_PASS_NAMES_READ, never silently: the
 * command takes them (takeWorkCleanupStops) and reports each in its output and on stderr, with a next step. */
const stoppedAtCap = new Set<string>();
/** The folders where a Windows cleanup pass stopped at its cap since the last call (then forgotten). Empty elsewhere. */
export function takeWorkCleanupStops(): string[] {
  const folders = [...stoppedAtCap];
  stoppedAtCap.clear();
  return folders;
}
function recoverWindows(root: string, callerRoot: boolean, tag: string): void {
  const rootStat = fs.lstatSync(root, statOptions);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || !windowsFinalPathIs(root)) return;
  const sameAs = (entry: WinEntry): boolean => {
    const now = fs.lstatSync(entry.path, optionalStat);
    return now !== undefined && now.isDirectory() === entry.stat.isDirectory() && !now.isSymbolicLink() && now.dev === entry.stat.dev && now.ino === entry.stat.ino;
  };
  const rootEntry: WinEntry = { path: root, stat: rootStat };
  // MR-212 M4: NTFS lists a folder in name order, so a budget that every name of TEMP draws on would often run out in front
  // of the work folders (W, R, E, I, F). The 64 is charged only for names of the work shapes in the root and for every name
  // read inside one of them; every name read, of any kind, draws on a separate, larger cap, so the pass still ends however
  // busy TEMP is.
  let remaining = 64, readable = WINDOWS_PASS_NAMES_READ;
  const exhausted = Symbol();
  const read = (stream: fs.Dir, work: boolean): string | undefined => {
    // At the cap, one more read tells whether any name is left unchecked; only then is the stop reported (MR-218 item 1).
    if (!readable) { if (stream.readSync() !== null) stoppedAtCap.add(root); throw exhausted; }
    if (work && !remaining) throw exhausted;
    const result = stream.readSync();
    if (result) { readable--; if (work) remaining--; }
    return result?.name;
  };
  // At most limit + 1 names are read; they draw on the same 64.
  const children = (dir: string, limit: number): string[] => {
    const stream = fs.opendirSync(dir, { bufferSize: 1 });
    const names: string[] = [];
    try {
      while (names.length <= limit) { const name = read(stream, true); if (name === undefined) break; names.push(name); }
      return names;
    } finally { stream.closeSync(); }
  };
  /** MR-212 L1: an entry still has its identity and Windows still reports it where it was found (asked before each removal). */
  const still = (entry: WinEntry): boolean => sameAs(entry) && windowsFinalPathIs(entry.path);
  /** A folder entry of `parent`: a folder, not a visible link, on the root's device, its final path where it was found. */
  const folder = (parent: string, name: string): WinEntry | undefined => {
    const path = join(parent, name), stat = fs.lstatSync(path, optionalStat);
    if (!stat || !stat.isDirectory() || stat.isSymbolicLink() || stat.dev !== rootStat.dev || !windowsFinalPathIs(path)) return undefined;
    return { path, stat };
  };
  /** Look, claim (no sharing, no delete-on-close), check what was claimed, close, look again, remove. */
  const removeFile = (run: WinEntry, name: 'body' | 'acl', current: () => boolean): boolean => {
    const path = join(run.path, name);
    const fits = (s: fs.BigIntStats): boolean => s.isFile() && !s.isSymbolicLink() && s.nlink === 1n && s.dev === run.stat.dev &&
      (name === 'body' ? s.size === 0n : s.size <= BigInt(WINDOWS_ACL_NOTE_MAX_BYTES));
    const look = fs.lstatSync(path, optionalStat);
    if (!look || !fits(look) || !current()) return false;
    const fd = fs.openSync(path, fs.constants.O_RDWR | (fs.constants.O_NONBLOCK ?? 0) | WINDOWS_O_EXLOCK);
    let claimed: fs.BigIntStats;
    try { claimed = fs.fstatSync(fd, statOptions); } finally { fs.closeSync(fd); }
    if (!fits(claimed) || claimed.ino !== look.ino) return false;
    const again = fs.lstatSync(path, optionalStat);
    if (!again || !fits(again) || again.ino !== look.ino || !current()) return false;
    fs.unlinkSync(path);
    return true;
  };
  const collectRun = (run: WinEntry, current: () => boolean): void => {
    const names = children(run.path, 1);
    if (names.length === 0) { if (current()) fs.rmdirSync(run.path); return; }
    if (names.length !== 1 || (names[0] !== 'body' && names[0] !== 'acl')) return;
    if (removeFile(run, names[0], current) && current()) fs.rmdirSync(run.path);
  };
  const kinds: Kind[] = ['work', 'entity', 'inspect', 'facts'];
  if (callerRoot) kinds.push('run');
  const stream = fs.opendirSync(root, { bufferSize: 1 });
  try {
    for (;;) {
      if (!remaining) break;
      let name: string | undefined;
      try { name = read(stream, false); } catch (error) { if (error === exhausted) break; throw error; }
      if (name === undefined) break;
      const kind = kinds.find(k => name!.startsWith(compact[k]));
      const pid = kind && windowsOwner(name, kind, tag);
      if (!pid) continue;
      remaining--;
      if (!gone(pid)) continue;
      try {
        const top = folder(root, name);
        if (!top) continue;
        const current = (): boolean => gone(pid) && still(rootEntry) && still(top);
        if (!current()) continue;
        if (kind === 'run') { collectRun(top, current); continue; }
        const names = children(top.path, 1);
        if (names.length === 1 && windowsOwner(names[0]!, 'run', tag) === pid) {
          const run = folder(top.path, names[0]!);
          if (run) collectRun(run, () => current() && still(run));
        } else if (names.length === 1 && names[0] === 'acl') removeFile(top, 'acl', current);
        if (current()) fs.rmdirSync(top.path);
      } catch (error) {
        if (error === exhausted) break;
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'EMFILE' || code === 'ENFILE') break;
        if (code === 'ERR_ACCESS_DENIED') continue;
        if (!code || code.startsWith('ERR_')) throw error;
      }
    }
  } finally { stream.closeSync(); }
}
