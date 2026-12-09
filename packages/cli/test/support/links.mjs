// MR-464: whether this account may make symbolic links. A standard Windows account may not (EPERM: no
// SeCreateSymbolicLinkPrivilege, and Developer Mode is off); Linux, macOS and an elevated administrator may. A test whose control
// needs a link asserts that premise where it cannot make one, and runs the parts that need none. (A junction is no stand-in on
// Windows: one this account made itself is not followed for it, Redirection Guard, so the move is not open to it either.)
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let probed;
/** True when this account can make a symbolic link to a file and to a folder; otherwise false, with the premise asserted. */
export function canSymlink() {
  if (probed !== undefined) return probed;
  const dir = mkdtempSync(join(tmpdir(), "it-link-probe-"));
  try {
    writeFileSync(join(dir, "f"), "");
    symlinkSync(join(dir, "f"), join(dir, "file-link"));
    symlinkSync(dir, join(dir, "dir-link"), "dir");
    probed = true;
  } catch (error) {
    assert.deepEqual([process.platform, error.code], ["win32", "EPERM"], "only a Windows account without the link privilege cannot link: " + error.message);
    probed = false;
  } finally { rmSync(dir, { recursive: true, force: true }); }
  return probed;
}
