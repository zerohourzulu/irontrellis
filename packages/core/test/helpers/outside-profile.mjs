// MR-460 (itrunner, real Windows): a scratch folder OUTSIDE this account's profile folder that this account can write, for the real
// profile-rule arms. C:\Users\Public is the realistic spot (every account can write it), but a standard user on some machines is
// refused (EPERM); then %ProgramData%\it-test-<user>, then a folder the harness made (IRONTRELLIS_TEST_OUTSIDE_PROFILE_DIR). The
// premise is asserted (outside the profile, no link on the way); a folder no candidate gives fails the test (never a skip).
import assert from "node:assert/strict";
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { userInfo } from "node:os";
import { join, resolve } from "node:path";

export function outsideProfileScratch(t, prefix) {
  const candidates = [
    process.env.PUBLIC ?? "C:\\Users\\Public",
    join(process.env.ProgramData ?? process.env.PROGRAMDATA ?? "C:\\ProgramData", `it-test-${userInfo().username}`),
    process.env.IRONTRELLIS_TEST_OUTSIDE_PROFILE_DIR,
  ].filter((value) => typeof value === "string" && value !== "");
  const tried = [];
  for (const parent of candidates) {
    try {
      mkdirSync(parent, { recursive: true });
      const dir = mkdtempSync(join(parent, prefix));
      t.after(() => rmSync(dir, { recursive: true, force: true }));
      const home = realpathSync.native(userInfo().homedir).toLowerCase(), final = realpathSync.native(dir);
      assert.equal(final.toLowerCase().startsWith(home + "\\"), false, `premise: ${final} is outside the profile folder ${home}`);
      assert.equal(resolve(final).toLowerCase(), resolve(dir).toLowerCase(), `premise: no link on the way to ${dir}`);
      assert.equal(lstatSync(dir).isSymbolicLink(), false);
      t.diagnostic?.(`outside-the-profile scratch folder: ${dir}`);
      return dir;
    } catch (error) {
      if (error instanceof assert.AssertionError) throw error;
      tried.push(`${parent}: ${error?.code ?? error?.message}`);
    }
  }
  assert.fail(`no writable folder outside the profile for this account (tried ${tried.join("; ")}); set IRONTRELLIS_TEST_OUTSIDE_PROFILE_DIR to one the harness made`);
}
