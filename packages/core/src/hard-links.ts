/**
 * MR-411 (gate69, f24 test 30): a hard link refused by a disk that cannot hold hard links (FAT32, exFAT).
 *
 * Core places some files with a no-replace hard link from a fresh temporary file (key files, the disposition log's lock and
 * its no-replace files). On a disk without hard links that link fails, and the raw answer reads as nonsense to an operator
 * (Windows on FAT32: "EISDIR: illegal operation on a directory, link ..."). This module is used ON THE FAILURE PATH ONLY:
 * after a link failed with anything but EEXIST, confirmedNoHardLinks() probes the target's folder, and only when the probe
 * confirms that this disk refuses every hard link does the caller give the plain refusal (its own code, reason
 * NO_HARD_LINKS, the raw errno kept in its detail). Only the codes such a disk gives are probed (NO_LINK_CODES), so an ACL that
 * denies the link, a file another process holds, or an unmapped Windows error ("UNKNOWN") never gets that answer; and a transient
 * failure with one of those codes does not either, since the probe's own links on fresh files then succeed or fail differently.
 * The success path is unchanged: hardLink() is the same single link call.
 */
import { closeSync, constants, linkSync, openSync, statfsSync, unlinkSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { TEST_HOOKS } from "#test-seams";
import { ownSeam } from "./seam-read.ts";

/** The plain cause and next step when the answer itself shows that the file system has no hard links (noHardLinksText). */
const NO_LINKS_DISK_TEXT = "this disk cannot hold hard links (for example FAT32 or exFAT); keep the history and its key files on NTFS, APFS, ext4 or another file system with hard links";
/** The disk text (a disk without hard links, named as such); noHardLinksReason() gives the text for one failure. */
export const NO_HARD_LINKS_TEXT = NO_LINKS_DISK_TEXT;

/**
 * Linux statfs(2) f_type of the file systems without hard links that answer EPERM: vfat/msdos (MSDOS_SUPER_MAGIC) and the
 * kernel's exfat (EXFAT_SUPER_MAGIC).
 */
const LINUX_NO_LINK_TYPES: ReadonlySet<number> = new Set([0x4d44, 0x2011bab0]);

/**
 * The text for a failure the probe confirmed (every fresh link in the folder failed with `code`). The disk is named as one that
 * cannot hold hard links only when the answer shows it: a "not supported" answer (Windows EISDIR, which is
 * ERROR_INVALID_FUNCTION, ENOTSUP, EOPNOTSUPP), or EPERM on Linux from a folder whose statfs type is vfat or exfat.
 * EPERM is otherwise also a security policy (a sandbox, seccomp, an LSM) that denies link(2) while files can be made, and ENOSYS
 * is what a seccomp filter commonly answers for a call it blocks (no FAT32 or exFAT driver gives it), so both get a neutral text
 * with the code, never the FAT32/exFAT remedy. `fsType`: the folder's statfs f_type, undefined if unknown.
 */
export function noHardLinksText(code: string, platform: string, fsType: number | undefined): string {
  const unsupported = code === "EPERM" ? platform === "linux" && fsType !== undefined && LINUX_NO_LINK_TYPES.has(fsType) : code !== "ENOSYS";
  return unsupported ? NO_LINKS_DISK_TEXT
    : `this file system refused every hard link tried in this folder (${code}); keep the history and its key files where hard links are allowed (a security policy or sandbox may deny them here)`;
}
const folderType = (folder: string): number | undefined => { try { return statfsSync(folder).type; } catch { return undefined; } };

/**
 * The only answers a file system without hard links gives, by platform; any other code is never probed. Windows on FAT32 and
 * exFAT: ERROR_INVALID_FUNCTION, which Node reports as EISDIR (FAT32 and exFAT both measured at gate69's MR-411 probes, 6 Dec 2026), or ERROR_NOT_SUPPORTED (ENOTSUP).
 * Windows' EPERM is left out: it is also an ACL that denies the link on NTFS, or a file another process holds. Linux vfat and
 * exfat: EPERM; macOS msdos and exfat: ENOTSUP. ENOSYS (the call not implemented) is probed too, but its text stays neutral
 * (noHardLinksText). "UNKNOWN" (every unmapped Windows error) is never one of them.
 */
const NO_LINK_CODES: Readonly<Record<string, ReadonlySet<string>>> = {
  win32: new Set(["EISDIR", "ENOTSUP", "ENOSYS"]),
  posix: new Set(["EPERM", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"]),
};
/** The probe makes this many fresh pairs; every one must fail with the original code. */
const PROBE_PAIRS = 2;

type LinkFn = (from: string, to: string) => void;
let linkForTests: LinkFn | undefined;
/** Tests: stand in for link(2) at every covered site and in the probe (undefined: the real link). */
function setHardLinkForTests(fn: LinkFn | undefined): void { linkForTests = fn; }
ownSeam(TEST_HOOKS, "register")?.("setHardLinkForTests", setHardLinkForTests);

/** link(from, to), no replace: the call every covered site makes. */
export function hardLink(from: string, to: string): void {
  if (linkForTests !== undefined) linkForTests(from, to); else linkSync(from, to);
}

/**
 * Removes a probe file; a missing one is fine. A second attempt covers a passing hold (a scanner on Windows). False when both
 * attempts failed: the file is left, and the caller names it.
 */
const removeProbe = (path: string): boolean => {
  for (let attempt = 0; attempt < 2; attempt++) {
    try { unlinkSync(path); return true; } catch (error) { if (codeOf(error) === "ENOENT") return true; }
  }
  return false;
};

const codeOf = (error: unknown): string | undefined => {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
};

/**
 * After hardLink(..., target) failed with `error`: whether this file system refuses hard links in the target's folder. The probe makes
 * a fresh scratch file beside the target (O_EXCL, a random name), links it to a second fresh name, and removes both, whatever the
 * link answered (a link may leave its name behind although it reports a failure); it does this PROBE_PAIRS times. `text` is the
 * refusal text (noHardLinksText) only if every probe link fails with the very code the original link got; undefined if any probe
 * link succeeds, a different code comes back, or a scratch file cannot be made (the caller keeps its raw refusal). `probeLeft` names
 * every probe file that both removal attempts failed to remove, on either outcome; the refusal text names them too.
 */
export type NoHardLinksProbe = Readonly<{ text: string | undefined; probeLeft: readonly string[] }>;
export function noHardLinksProbe(error: unknown, target: string, platform: string = process.platform): NoHardLinksProbe {
  const code = codeOf(error);
  if (code === undefined || !NO_LINK_CODES[platform === "win32" ? "win32" : "posix"]!.has(code)) return Object.freeze({ text: undefined, probeLeft: Object.freeze([]) });
  const folder = dirname(target);
  const left: string[] = [];
  let confirmed = true;
  for (let pair = 0; pair < PROBE_PAIRS && confirmed; pair++) {
    const a = join(folder, `.irontrellis-link-probe-${process.pid}-${randomBytes(8).toString("hex")}`), b = `${a}.b`;
    let made = false, linked = false;
    try {
      const fd = openSync(a, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
      made = true;
      closeSync(fd);
      try { hardLink(a, b); linked = true; } catch (probeError) { if (codeOf(probeError) !== code) confirmed = false; }
      if (linked) confirmed = false; // a link works here: the original failure was not the disk
    } catch {
      confirmed = false; // the scratch file could not be made or closed: nothing is known about the disk
    } finally {
      // b is removed even when the link reported a failure: its name may exist anyway (ENOENT: it does not).
      if (made) { for (const probe of [b, a]) if (!removeProbe(probe)) left.push(probe); }
    }
  }
  const leftWords = left.length === 0 ? "" : `; the hard-link check could not remove its scratch ${left.length === 1 ? "file" : "files"} ${left.join(", ")}: delete ${left.length === 1 ? "it" : "them"} by hand`;
  return Object.freeze({ text: confirmed ? noHardLinksText(code, platform, platform === "linux" ? folderType(folder) : undefined) + leftWords : undefined, probeLeft: Object.freeze(left) });
}
/** The refusal text of noHardLinksProbe(), or undefined when the probe does not confirm a file system without hard links. */
export function noHardLinksReason(error: unknown, target: string, platform: string = process.platform): string | undefined {
  return noHardLinksProbe(error, target, platform).text;
}
/** True only when noHardLinksReason() confirms that this file system refuses hard links in the target's folder. */
export function confirmedNoHardLinks(error: unknown, target: string, platform: string = process.platform): boolean {
  return noHardLinksReason(error, target, platform) !== undefined;
}
