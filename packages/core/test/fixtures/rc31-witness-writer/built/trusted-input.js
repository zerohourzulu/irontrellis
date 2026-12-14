/**
 * MR-466: the rule for a file the operator names as TRUSTED (a co-signer's own copy of the base history, its evidence): the
 * bytes the decision is made on must be the bytes of that file, reached by no path someone else could redirect.
 *
 * - Windows: the custody rule (MR-457/MR-460/MR-463, custody/profile.ts, reused): inside the account's own profile folder, a
 *   CLEAR ancestry walk (no link or junction on the file or any folder above it; a component that cannot be examined is not
 *   CLEAR), the final path the path itself, and the last component not a link.
 * - POSIX: every component is examined (lstat, from the file up to the root). A link on the way is accepted only when the link
 *   AND the folder holding it are owned by root and that folder is not writable by group or other: the system's own links,
 *   such as macOS /var -> private/var and /tmp -> private/tmp. A link's own mode bits are not considered: Linux reports 0777 for
 *   every link, and no system uses them when following one. Any other link is LINK; a component that cannot be examined, or a
 *   walk deeper than ANCESTRY_LIMIT, is UNKNOWN. The file itself is opened with O_NOFOLLOW (a link there is LINK).
 * - The decision is bound to the read (MR-460): the file is opened once, decided on the opened object (its identity must be what
 *   the name resolves to now), read only from that handle by the caller, and decided again after the read.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readlinkSync, readSync, statSync } from "node:fs";
import { dirname, posix, resolve as resolvePath } from "node:path";
import { TEST_ENV, TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.js";
import { ANCESTRY_LIMIT, custodyAncestry, profileHandleRefusal, profilePathRefusal, profileRefusal, profileRuleApplies } from "./custody/profile.js";
export const TRUSTED_INPUT_REASONS = Object.freeze(["LINK", "NOT_REGULAR_FILE", "SIZE", "UNREADABLE", "OUTSIDE_PROFILE", "WRITABLE_BY_OTHERS", "OWNED_BY_OTHER", "READABLE_BY_OTHERS", "UNKNOWN"]);
/** Tests (live seams): stands in for the walk's lstat. */
let lstatForTests;
ownSeam(TEST_HOOKS, "register")?.("setTrustedInputLstatForTests", (fn) => { lstatForTests = fn; });
/** Tests (live seams): runs after the open ("opened") and after the decision, before the read ("checked"). */
let readHook;
ownSeam(TEST_HOOKS, "register")?.("setTrustedInputReadHookForTests", (fn) => { readHook = fn; });
export const trustedInputHook = (stage, path) => { readHook?.(stage, path); };
const lstatOf = (path) => lstatForTests !== undefined ? lstatForTests(path) : lstatSync(path, { bigint: true });
/** Tests (live seams): stands in for the stat of the folder holding the file. */
let folderStatForTests;
ownSeam(TEST_HOOKS, "register")?.("setTrustedInputFolderStatForTests", (fn) => { folderStatForTests = fn; });
const folderStatOf = (path) => folderStatForTests !== undefined ? folderStatForTests(path) : statSync(path, { bigint: true });
const WRITABLE_BY_OTHERS = 18n;
/**
 * POSIX: CLEAR when every folder above `absolute` (the file itself is the opener's: O_NOFOLLOW) was examined and none is a link,
 * or each link is a system one (the link and the folder holding it owned by root, that folder not writable by group or other).
 */
export function posixTrustedAncestry(absolute) {
    // POSIX paths whatever the host (Windows pass 1: the host's path module turned "/sys1" into "C:\sys1" there).
    let current = posix.dirname(posix.resolve(absolute));
    for (let level = 0; level < ANCESTRY_LIMIT; level++) {
        const up = posix.dirname(current);
        if (up === current)
            return "CLEAR"; // the root
        let info;
        try {
            info = lstatOf(current);
        }
        catch {
            return "UNKNOWN";
        }
        if (info.isSymbolicLink()) {
            let holder;
            try {
                holder = lstatOf(up);
            }
            catch {
                return "UNKNOWN";
            }
            const system = info.uid === 0n && holder.uid === 0n && holder.isDirectory() && (holder.mode & WRITABLE_BY_OTHERS) === 0n;
            if (!system)
                return "LINK";
        }
        else if (!info.isDirectory())
            return "UNKNOWN";
        current = up;
    }
    return "UNKNOWN";
}
const STICKY = 512n;
/** The steps of a POSIX path in the order the kernel takes them: "." and empty names dropped, ".." KEPT (MR-475 (1)). */
const stepsOf = (path) => path.split("/").filter((n) => n !== "" && n !== ".");
/**
 * MR-472 (Astra's HIGH at 8f82ed66, POSIX): authority over EVERY folder from the root down to the one holding the file, and along
 * each permitted link's target. Each folder must be owned as `owner` allows (root or the reader for a file the reader trusts; root
 * or the policy's owner, never the reader, for the witness policy in the agent's context) and not writable by group or other, else
 * whoever controls that folder could swap what is below it before the open. A STICKY folder (+t, such as /tmp 1777) is the one
 * writable folder allowed: the sticky bit stops other accounts renaming or deleting an entry they do not own, and the next component
 * is held to the owner rule (a folder here; the file by the caller's own owner check). A link is followed only when it is the
 * system's own (the link and the folder holding it owned by root, that folder not writable by group or other, as macOS /var ->
 * private/var and /tmp -> private/tmp). A folder that cannot be examined, or a walk longer than ANCESTRY_LIMIT steps, is UNKNOWN.
 * Each refusal names the folder.
 * MR-475 (1) (Astra's HIGH at 91948a57): the walk is in FILESYSTEM order, never lexical. `path` is taken as given (a relative one
 * from this process's working folder), and a link's target from its base (the root for an absolute target, the link's own folder for
 * a relative one), component by component: every folder the kernel visits is judged, including one a ".." step then leaves, and a
 * ".." step goes to the parent of the folder the kernel is in (the walk holds the real folder, links already followed).
 */
export function posixFolderAuthority(path, owner) {
    const judge = (at, s) => {
        if (!s.isDirectory())
            return { reason: "UNKNOWN", at };
        const who = owner(s.uid);
        if (who !== "OK")
            return { reason: who, at };
        if ((s.mode & WRITABLE_BY_OTHERS) !== 0n && (s.mode & STICKY) === 0n)
            return { reason: "WRITABLE_BY_OTHERS", at };
        return undefined;
    };
    let root;
    try {
        root = lstatOf("/");
    }
    catch {
        return { reason: "UNKNOWN", at: "/" };
    }
    const atRoot = judge("/", root);
    if (atRoot !== undefined)
        return atRoot;
    const given = path.startsWith("/") ? path : process.cwd() + "/" + path;
    const pending = stepsOf(given);
    pending.pop(); // the file itself: the caller judges it (its handle, owner and mode)
    let dir = "/", holder = root;
    for (let steps = 0; pending.length > 0; steps++) {
        if (steps >= ANCESTRY_LIMIT)
            return { reason: "UNKNOWN", at: dir };
        const name = pending.shift();
        if (name === "..") {
            // The kernel leaves the folder it is in for that folder's parent (already judged on the way down; judged again).
            const up = posix.dirname(dir);
            let info;
            try {
                info = lstatOf(up);
            }
            catch {
                return { reason: "UNKNOWN", at: up };
            }
            const why = judge(up, info);
            if (why !== undefined)
                return why;
            dir = up;
            holder = info;
            continue;
        }
        const next = (dir === "/" ? "" : dir) + "/" + name;
        let info;
        try {
            info = lstatOf(next);
        }
        catch {
            return { reason: "UNKNOWN", at: next };
        }
        if (info.isSymbolicLink()) {
            const system = info.uid === 0n && holder.uid === 0n && (holder.mode & WRITABLE_BY_OTHERS) === 0n;
            if (!system)
                return { reason: "LINK", at: next };
            let target;
            try {
                target = readlinkSync(next);
            }
            catch {
                return { reason: "UNKNOWN", at: next };
            }
            pending.unshift(...stepsOf(target));
            if (target.startsWith("/")) {
                dir = "/";
                holder = root;
            } // a relative target starts from the link's own folder (dir, holder)
            continue;
        }
        const why = judge(next, info);
        if (why !== undefined)
            return why;
        dir = next;
        holder = info;
    }
    return undefined;
}
/** MR-472 (a): a file the reader trusts: folders owned by root or the reader. */
const readerFolders = (me) => (uid) => uid === 0n || (me !== undefined && uid === me) ? "OK" : "OWNED_BY_OTHER";
/**
 * Windows, by name before the open: the custody walk (custodyAncestry, MR-463) on each folder from the root down, so a junction
 * on the way is named as a link even where Windows will not go through it for this account (Redirection Guard: a junction a
 * standard user made is not followed for that user, so a walk from the file upward could not get past it).
 */
function windowsAncestryFromRoot(absolute) {
    const prefixes = [];
    for (let current = absolute, level = 0;; level++) {
        if (level >= ANCESTRY_LIMIT)
            return "UNKNOWN";
        prefixes.unshift(current);
        const up = dirname(current);
        if (up === current)
            break;
        current = up;
    }
    for (const prefix of prefixes) {
        const found = custodyAncestry(prefix);
        if (found !== "CLEAR")
            return found;
    }
    return "CLEAR";
}
const errnoOf = (error) => { const c = error?.code; return typeof c === "string" ? c : undefined; };
/** MR-476: whether a link or junction lies on `absolute` (the name itself or a folder above it), each examined by its own lstat. */
const linkOnPath = (absolute) => {
    if (profileRuleApplies())
        return windowsAncestryFromRoot(absolute) === "LINK"; // from the root down: a junction is named before the walk needs to go through it
    if (posixTrustedAncestry(absolute) === "LINK")
        return true;
    try {
        return lstatOf(absolute).isSymbolicLink();
    }
    catch {
        return false;
    }
};
/**
 * MR-476: a raw errno met on a trusted input's name (its lstat, or its open) as the rule's named reason, never an internal error:
 * UNKNOWN is LINK when a link or junction lies on the path (Windows Redirection Guard: a junction a standard user made is not
 * followed for that user, so what is below it fails with UNKNOWN, while the junction itself can still be examined), else UNKNOWN
 * (it cannot be examined); under the Windows rule, EPERM or EACCES is LINK when a link or junction lies on the path. Undefined: anything else (UNREADABLE
 * with its errno, as before).
 */
function errnoReason(path, errno) {
    // Builder review (MR-476): EPERM or EACCES is blamed on a link only under the Windows rule (Redirection Guard). Under the POSIX
    // rule a link the rule allowed does not make a permission error a link: it stays UNREADABLE with its errno, as before.
    if (errno !== "UNKNOWN" && !(profileRuleApplies() && (errno === "EPERM" || errno === "EACCES")))
        return undefined;
    if (linkOnPath(resolvePath(path)))
        return "LINK";
    return errno === "UNKNOWN" ? "UNKNOWN" : undefined;
}
/**
 * Opens the trusted input at `path` once for reading. Returns the descriptor, or the refusal (nothing was opened then). On
 * Windows a network or device path is never opened, and a link as the last component is refused by name first (Windows has
 * no O_NOFOLLOW); on POSIX the open itself refuses a link there.
 */
export function openTrustedInput(path) {
    const r = openTrustedInputWithErrno(path);
    return "refused" in r ? { refused: r.refused } : r;
}
/** `openTrustedInput`, and for UNREADABLE the open's (or the name check's) errno. */
function openTrustedInputWithErrno(path) {
    if (profileRuleApplies()) {
        if (profilePathRefusal(path) !== undefined)
            return { refused: { reason: "OUTSIDE_PROFILE" } };
        const ancestry = windowsAncestryFromRoot(resolvePath(path));
        if (ancestry !== "CLEAR")
            return { refused: { reason: ancestry } };
        let named;
        try {
            named = lstatSync(path, { bigint: true });
        }
        catch (error) {
            const errno = errnoOf(error), mapped = errnoReason(path, errno); // MR-476
            if (mapped !== undefined)
                return { refused: { reason: mapped } };
            return { refused: { reason: "UNREADABLE" }, ...(errno === undefined ? {} : { errno }) };
        }
        if (named.isSymbolicLink())
            return { refused: { reason: "LINK" } };
        if (!named.isFile())
            return { refused: { reason: "NOT_REGULAR_FILE" } };
    }
    const nofollow = constants.O_NOFOLLOW ?? 0;
    try {
        return { fd: openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | nofollow) };
    }
    catch (error) {
        const code = errnoOf(error);
        if (code === "ELOOP" || code === "EMLINK")
            return { refused: { reason: "LINK" } }; // O_NOFOLLOW on a link (EMLINK: FreeBSD)
        const mapped = errnoReason(path, code); // MR-476
        if (mapped !== undefined)
            return { refused: { reason: mapped } };
        return { refused: { reason: "UNREADABLE" }, ...(code === undefined ? {} : { errno: code }) };
    }
}
/**
 * MR-460/MR-466: the decision on the object open on `fd`, which `path` named (reads no bytes). Undefined: it passes. Call it
 * after the open and again after the read.
 */
export function trustedInputRefusal(path, fd, options = {}) {
    let held;
    try {
        held = fstatSync(fd, { bigint: true });
    }
    catch {
        return { reason: "UNKNOWN" };
    }
    if (!held.isFile())
        return { reason: "NOT_REGULAR_FILE" };
    const absolute = resolvePath(path);
    if (profileRuleApplies()) {
        // The walk by name first, from the root down (a junction this account cannot go through is still named a link).
        const ancestry = windowsAncestryFromRoot(absolute);
        if (ancestry !== "CLEAR")
            return { reason: ancestry };
        const why = profileHandleRefusal(path, fd);
        if (why === undefined)
            return undefined;
        if (/network \(UNC\)|outside your profile folder/.test(why))
            return { reason: "OUTSIDE_PROFILE" };
        if (/is not the file that was opened/.test(why))
            return { reason: "UNKNOWN", changed: true };
        if (/link or junction/.test(why))
            return { reason: "LINK" };
        return { reason: "UNKNOWN" };
    }
    const me = process.getuid === undefined ? undefined : BigInt(process.getuid());
    // MR-472: every folder on the path (and along a system link's target) owned by root or this user, not writable by others.
    const folders = posixFolderAuthority(path, readerFolders(me));
    if (folders !== undefined)
        return { reason: folders.reason === "READER_OWNED" ? "OWNED_BY_OTHER" : folders.reason, at: folders.at };
    let named;
    try {
        named = lstatOf(absolute);
    }
    catch {
        return { reason: "UNKNOWN", changed: true };
    }
    if (named.isSymbolicLink())
        return { reason: "LINK" };
    if (named.dev !== held.dev || named.ino !== held.ino)
        return { reason: "UNKNOWN", changed: true };
    // MR-467: a path free of links is not enough: an account that can write the file, or the folder holding it, can replace its
    // bytes without one. So the file (as opened) and the folder holding it (as it stands, links followed: a file directly in
    // /tmp is in a 1777 folder) must be owned by this user or root and not writable by group or other. A secret (a token) must
    // not be readable by group or other either.
    const ownedWell = (s) => s.uid === 0n || (me !== undefined && s.uid === me);
    if (!ownedWell(held) || (held.mode & WRITABLE_BY_OTHERS) !== 0n)
        return { reason: "WRITABLE_BY_OTHERS" };
    let folder;
    try {
        folder = folderStatOf(dirname(absolute));
    }
    catch {
        return { reason: "UNKNOWN", at: dirname(absolute) };
    }
    if (!folder.isDirectory() || !ownedWell(folder) || (folder.mode & WRITABLE_BY_OTHERS) !== 0n)
        return { reason: "WRITABLE_BY_OTHERS", at: dirname(absolute) };
    if (options.secret === true && (held.mode & 63n) !== 0n)
        return { reason: "READABLE_BY_OTHERS" };
    return undefined;
}
/**
 * MR-467: reads a trusted input whole under the rule: opened once, decided on the opened object, read only from that handle
 * (at most `limit` bytes: SIZE beyond), decided again after the read. Returns the bytes, or the refusal (UNREADABLE carries
 * the open's errno). `/dev/stdin` is not a file and is not read here: a caller that accepts it reads it itself.
 */
export function readTrustedInputSync(path, limit, options = {}) {
    const opened = openTrustedInputWithErrno(path);
    if ("refused" in opened)
        return opened;
    const fd = opened.fd;
    try {
        trustedInputHook("opened", path);
        const before = trustedInputRefusal(path, fd, options);
        if (before !== undefined)
            return { refused: before };
        const st = fstatSync(fd, { bigint: true });
        if (st.size > BigInt(limit))
            return { refused: { reason: "SIZE" } };
        trustedInputHook("checked", path);
        const bytes = Buffer.alloc(Number(st.size));
        let off = 0;
        while (off < bytes.length) {
            const n = readSync(fd, bytes, off, bytes.length - off, off);
            if (n === 0)
                break;
            off += n;
        }
        const after = fstatSync(fd, { bigint: true });
        if (off !== bytes.length || after.size !== st.size || after.mtimeNs !== st.mtimeNs)
            return { refused: { reason: "UNKNOWN", changed: true } };
        const again = trustedInputRefusal(path, fd, options);
        if (again !== undefined)
            return { refused: again.changed === true ? again : { reason: again.reason, changed: true } };
        return { bytes };
    }
    finally {
        closeTrustedInput(fd);
    }
}
/**
 * MR-467: the same rule for a reader that holds its own descriptor (the inspect readers of the witness policy, which bind the name
 * to their handle themselves): decided on the name and on `held`, the opened file's own mode and owner (uid: absent, the name's).
 */
export function trustedPathRefusal(path, held) {
    const absolute = resolvePath(path);
    if (profileRuleApplies()) {
        const ancestry = windowsAncestryFromRoot(absolute);
        if (ancestry !== "CLEAR")
            return { reason: ancestry };
        const why = profileRefusal(absolute);
        if (why === undefined)
            return undefined;
        if (/network \(UNC\)|outside your profile folder/.test(why))
            return { reason: "OUTSIDE_PROFILE" };
        if (/link or junction/.test(why))
            return { reason: "LINK" };
        return { reason: "UNKNOWN" };
    }
    const me = process.getuid === undefined ? undefined : BigInt(process.getuid());
    const folders = posixFolderAuthority(path, readerFolders(me)); // MR-472
    if (folders !== undefined)
        return { reason: folders.reason === "READER_OWNED" ? "OWNED_BY_OTHER" : folders.reason, at: folders.at };
    let named;
    try {
        named = lstatOf(absolute);
    }
    catch {
        return { reason: "UNKNOWN" };
    }
    if (named.isSymbolicLink())
        return { reason: "LINK" };
    const uid = held.uid === undefined ? named.uid : BigInt(held.uid);
    const ownedWell = (u) => u === 0n || (me !== undefined && u === me);
    if (!ownedWell(uid) || (BigInt(held.mode) & WRITABLE_BY_OTHERS) !== 0n)
        return { reason: "WRITABLE_BY_OTHERS" };
    let folder;
    try {
        folder = folderStatOf(dirname(absolute));
    }
    catch {
        return { reason: "UNKNOWN", at: dirname(absolute) };
    }
    if (!folder.isDirectory() || !ownedWell(folder.uid) || (folder.mode & WRITABLE_BY_OTHERS) !== 0n)
        return { reason: "WRITABLE_BY_OTHERS", at: dirname(absolute) };
    return undefined;
}
let policyReader;
/**
 * MR-470: declares, ONCE at a program's entry and before any policy read, whose process this is. One-shot: the first declaration
 * wins; the same value again is a no-op, a different value throws (so code loaded later in an agent's process cannot re-declare
 * itself the operator's). Undeclared means "agent" (fail-closed), and the first policy read fixes it so: a declaration after it
 * must say the same. Only the test-seams build can reset it (resetWitnessPolicyReaderForTests below; the shipped seams-inert
 * TEST_HOOKS has no register, so a product build has no reset path).
 */
export function setWitnessPolicyReader(reader) {
    if (reader !== "agent" && reader !== "operator")
        throw new TypeError(`setWitnessPolicyReader: "agent" or "operator", not ${String(reader)}`);
    if (policyReader === undefined) {
        policyReader = reader;
        return;
    }
    if (policyReader !== reader)
        throw new TypeError(`setWitnessPolicyReader: this process is already declared the ${policyReader}'s (a program declares whose process it is once, at its entry); "${reader}" was refused`);
}
/** The declared reader; undeclared at the first read means "agent", and that read fixes it. */
export const witnessPolicyReader = () => (policyReader ??= "agent");
ownSeam(TEST_HOOKS, "register")?.("resetWitnessPolicyReaderForTests", () => { policyReader = undefined; });
/** Tests (live seams): stands in for the reader's own uid (POSIX), so a test can read a policy "owned by another account". */
let readerUidForTests;
ownSeam(TEST_HOOKS, "register")?.("setWitnessPolicyReaderUidForTests", (uid) => { readerUidForTests = uid; });
/**
 * Tests (live seams only): the reader-uid variable read below stands in for the reader's uid in a SPAWNED child (the
 * witness e2e's hook). Read through TEST_ENV, which the shipped seams-inert does not provide: a product build ignores it.
 */
const envReaderUid = () => {
    const value = ownSeam(TEST_ENV, "envValue")?.("IRONTRELLIS_TEST_WITNESS_POLICY_READER_UID");
    return value !== undefined && /^\d{1,10}$/.test(value) ? Number(value) : undefined;
};
/**
 * MR-469: why the policy at `path`, whose opened file has `held` (mode, owner), fails the rule, or undefined. Decided on the
 * name (the walk, the folder) and on the opened file's own mode and owner.
 */
export function witnessPolicyRefusal(path, held) {
    return witnessPolicyRefusalAt(path, held)?.reason;
}
/**
 * MR-472: `witnessPolicyRefusal` with the folder that failed. POSIX folders: owned by root or by the policy file's owner (the
 * policy's owner is its trust anchor in both contexts); in the operator's own commands by the reader too; in the agent's context
 * NEVER by the reader (it could swap the policy below a folder it owns). Not writable by group or other (sticky aside), every one.
 */
export function witnessPolicyRefusalAt(path, held) {
    const absolute = resolvePath(path);
    if (profileRuleApplies()) {
        const ancestry = windowsAncestryFromRoot(absolute);
        return ancestry === "CLEAR" ? undefined : { reason: ancestry };
    }
    const reader = readerUidForTests ?? envReaderUid() ?? process.getuid?.();
    const me = reader === undefined ? undefined : BigInt(reader);
    let named;
    try {
        named = lstatOf(absolute);
    }
    catch {
        named = undefined;
    }
    const owner = held.uid !== undefined ? BigInt(held.uid) : named?.uid;
    const agent = witnessPolicyReader() === "agent";
    // The reader's own policy first: whatever its folders, an owner can always rewrite its own file.
    if (agent && me !== undefined && owner === me)
        return { reason: "READER_OWNED" };
    const rule = agent
        ? (uid) => uid === 0n ? "OK" : me !== undefined && uid === me ? "READER_OWNED" : owner !== undefined && uid === owner ? "OK" : "OWNED_BY_OTHER"
        : (uid) => uid === 0n || (me !== undefined && uid === me) || (owner !== undefined && uid === owner) ? "OK" : "OWNED_BY_OTHER";
    const folders = posixFolderAuthority(path, rule);
    if (folders !== undefined)
        return folders;
    if (named === undefined)
        return { reason: "UNKNOWN" };
    if (named.isSymbolicLink())
        return { reason: "LINK" };
    if ((BigInt(held.mode) & WRITABLE_BY_OTHERS) !== 0n)
        return { reason: "WRITABLE_BY_OTHERS" };
    let folder;
    try {
        folder = folderStatOf(dirname(absolute));
    }
    catch {
        return { reason: "UNKNOWN", at: dirname(absolute) };
    }
    if (!folder.isDirectory() || (folder.mode & WRITABLE_BY_OTHERS) !== 0n)
        return { reason: "WRITABLE_BY_OTHERS", at: dirname(absolute) };
    return undefined;
}
/**
 * MR-469: opens the witness policy once for reading (POSIX: O_NOFOLLOW, a link there is LINK; Windows, which has no O_NOFOLLOW:
 * the walk from the root and the last component by name first). Returns the descriptor, or the reason (UNREADABLE with the
 * open's errno; NOT_REGULAR_FILE for anything but a regular file at the name).
 */
export function openWitnessPolicy(path) {
    if (profileRuleApplies()) {
        const ancestry = windowsAncestryFromRoot(resolvePath(path));
        if (ancestry === "LINK")
            return { refused: "LINK" };
        let named;
        try {
            named = lstatSync(path, { bigint: true });
        }
        catch (error) {
            const errno = errnoOf(error), mapped = errnoReason(path, errno); // MR-476
            if (mapped !== undefined)
                return { refused: mapped };
            return { refused: "UNREADABLE", ...(errno === undefined ? {} : { errno }) };
        }
        if (named.isSymbolicLink())
            return { refused: "LINK" };
        if (!named.isFile())
            return { refused: "NOT_REGULAR_FILE" };
        if (ancestry !== "CLEAR")
            return { refused: ancestry };
    }
    try {
        return { fd: openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0)) };
    }
    catch (error) {
        const code = errnoOf(error);
        if (code === "ELOOP" || code === "EMLINK")
            return { refused: "LINK" };
        const mapped = errnoReason(path, code); // MR-476
        if (mapped !== undefined)
            return { refused: mapped };
        return { refused: "UNREADABLE", ...(code === undefined ? {} : { errno: code }) };
    }
}
/** MR-467: whether the Windows profile rule decides here (Windows; on any host through the custody test seams). */
export const trustedInputProfileRule = () => profileRuleApplies();
/** Closes a descriptor from `openTrustedInput` (errors ignored: the decision is already made). */
export function closeTrustedInput(fd) { try {
    closeSync(fd);
}
catch { /* closed */ } }
//# sourceMappingURL=trusted-input.js.map