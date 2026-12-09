// MR-464: links in tests, on every account the Windows runs use. Creating a file symbolic link on Windows needs
// SeCreateSymbolicLinkPrivilege: an elevated administrator (itagent) has it; a standard user (itrunner, no Developer Mode)
// does not, and symlinkSync throws EPERM. A junction (a directory link) needs no privilege.
// The rule (MR-464): a link that is only setup is made with what the account can make; a test whose SUBJECT is a file
// symbolic link asserts the standard-user premise (EPERM: the agent, running as this user, cannot make one either) and runs
// the same property with what the account can make. Never a silent substitute.
import assert from "node:assert/strict";
import { linkSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export const WINDOWS = process.platform === "win32";
/** Set on a POSIX host to run the standard-user branches (the alternatives below) there too; never set on Windows runs. */
const SIMULATED = !WINDOWS && process.env.IRONTRELLIS_TEST_STANDARD_USER === "1";

/**
 * A directory link: a symbolic link on POSIX (a relative target kept as written); on Windows a junction (absolute target).
 * Returns whether the account can go through it. On Windows a standard user may not traverse a junction it made itself
 * (Redirection Guard; MR-464 probe-itrunner: stat, realpath and lstat through it fail "UNKNOWN"): then the premise is asserted
 * (only such an error stops it) and false is returned, so the caller checks that the guard refuses such a path (it cannot be
 * resolved: fail closed) instead of what lies behind it. Neither can the agent, running as that user, use such a link.
 */
export function dirLink(target, path) {
  if (!WINDOWS) { symlinkSync(target, path); return true; }
  symlinkSync(resolve(dirname(path), target), path, "junction");
  try { statSync(path); return true; } catch (error) {
    assert.ok(["UNKNOWN", "EPERM", "EACCES"].includes(error?.code), "premise: only the account's own junction rule stops the traversal (" + error?.code + " " + error?.message + ")");
    return false;
  }
}

/**
 * The irontrellis-hook a POSIX sh finds on PATH (launch.sh looks it up; on Windows only Git Bash's sh would): a symbolic link
 * to the launcher where the account can make one, else (a standard Windows user) a sh script that runs this node on it.
 */
export function posixOnlyEntry(target, path) {
  const script = () => writeFileSync(path, "#!/bin/sh\nexec \"" + process.execPath.replace(/\\/g, "/") + "\" \"" + target.replace(/\\/g, "/") + "\" \"$@\"\n", { mode: 0o755 });
  if (SIMULATED) { script(); return; }
  try { symlinkSync(target, path); } catch (error) {
    if (!WINDOWS || error?.code !== "EPERM") throw error;
    script();
  }
}

/** Another name for the same file: a symbolic link where the account can make one, else a hard link (the same file). */
export function sameFileLink(target, path) {
  if (SIMULATED) { linkSync(target, path); return; }
  try { symlinkSync(target, path); } catch (error) {
    if (!WINDOWS || error?.code !== "EPERM") throw error;
    linkSync(target, path);
  }
}

/**
 * A file symbolic link that is the test's subject. Made: true. On Windows, an account without the privilege: the premise is
 * asserted (EPERM, nothing created) and false is returned, so the caller runs the property with what the account can make
 * (dirLink). Anything else throws.
 */
export function fileLinkOrPremise(target, path) {
  if (SIMULATED) return false;
  try { symlinkSync(target, path, "file"); return true; } catch (error) {
    if (!WINDOWS) throw error;
    assert.equal(error?.code, "EPERM", "premise: only a missing symbolic-link privilege may stop the link (" + error?.message + ")");
    return false;
  }
}
