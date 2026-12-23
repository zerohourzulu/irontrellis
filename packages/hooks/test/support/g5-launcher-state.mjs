#!/usr/bin/env node
// TEST ONLY (MR-577 L2; integration addendum 74 item 1). Prepares, OUTSIDE any test run, the two launcher states of the G5
// rows in test/g5-launcher-owner.test.mjs on a DISPOSABLE Linux account, and puts the account back. A test run never writes
// the account folder (scripts/with-tmp-guard.mjs fails a run that changes <real home>/.irontrellis, MR-464), and one of the
// states needs root, so both are made before the run and removed after it.
//
//   wrong-owner       the installed entry <home>/.irontrellis/guard/claude-entry is replaced by a file with the same bytes,
//                     mode 0700 and one link, made and owned by root. The account's own file is kept beside the home's
//                     state folder (<home>/.g5-launcher-saved) and comes back, the same inode, on restore.
//                     RUN AS ROOT:   node g5-launcher-state.mjs make wrong-owner <home>
//                                    node g5-launcher-state.mjs restore wrong-owner <home>
//   writable-parent   the guard folder (the parent of the installed entry) is given mode 0777; the entry is untouched.
//                     RUN AS THE ACCOUNT:  node g5-launcher-state.mjs make writable-parent
//                                          node g5-launcher-state.mjs restore writable-parent
//   show [<home>]     what is there: {state: "none" | "installed" | "wrong-owner" | "writable-parent" | "other"}; reads only.
//
// The rule for "disposable": as the account, the rule of support/step1-real-install.mjs (STEP1_REAL_INSTALL_HOME names this
// account's own passwd home; never under /Users, never root, never inside a host session). As root, Linux only, and the home
// is named twice (the argument and G5_DISPOSABLE_HOME), is a physical folder that is not /, /root or under /Users, and is
// owned by a user that is not root. Refused: exit 2, nothing written.
import { chmodSync, chownSync, closeSync, existsSync, fsyncSync, lstatSync, openSync, readFileSync, realpathSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { realInstallRefusals } from "./step1-real-install.mjs";

export const STATES = Object.freeze(["wrong-owner", "writable-parent"]);
export const guardOf = (home) => join(home, ".irontrellis", "guard");
export const entryOf = (home) => join(guardOf(home), "claude-entry");
const savedOf = (home) => join(home, ".g5-launcher-saved");
const bits = (st) => st.mode & 0o7777;

/** The launcher state of home, by metadata alone. Reads only. */
export function launcherState(home) {
  const dir = lstatSync(guardOf(home), { throwIfNoEntry: false });
  if (dir === undefined) return "none";
  const entry = lstatSync(entryOf(home), { throwIfNoEntry: false });
  if (entry === undefined) return "none";
  if (!dir.isDirectory() || !entry.isFile() || entry.nlink !== 1 || bits(entry) !== 0o700) return "other";
  const owner = lstatSync(home).uid;
  if (dir.uid !== owner) return "other";
  if (entry.uid === owner && bits(dir) === 0o700) return "installed";
  if (entry.uid !== owner && bits(dir) === 0o700) return "wrong-owner";
  if (entry.uid === owner && (bits(dir) & 0o022) !== 0) return "writable-parent";
  return "other";
}

/** Why this process may not change this home as the account itself: an empty list means it may. */
export function accountRefusals(env = process.env) {
  const info = userInfo();
  let realHome;
  try { realHome = realpathSync(info.homedir); } catch { realHome = undefined; }
  const want = env.STEP1_REAL_INSTALL_HOME;
  if (want === undefined || want === "") return ["STEP1_REAL_INSTALL_HOME is not set: it is the statement that this whole account is disposable"];
  return realInstallRefusals(want, { homedir: info.homedir, uid: info.uid, realUid: process.getuid?.(), effectiveUid: process.geteuid?.(), realHome }, env, process.platform);
}
/** Why root may not change the launcher of home: an empty list means it may. */
export function rootRefusals(home, env, platform, uid, stat) {
  const why = [];
  if (platform !== "linux") why.push("the root-made state is for a disposable Linux account, not " + platform);
  if (uid !== 0) why.push("this command is run as root (uid " + uid + ")");
  if (typeof home !== "string" || !home.startsWith("/") || home === "/" || home === "/root" || /^\/Users(\/|$)/i.test(home)) why.push("not a disposable account's home: " + home);
  if (env.G5_DISPOSABLE_HOME !== home) why.push("G5_DISPOSABLE_HOME does not name the same home: it is the statement that this whole account is disposable");
  if (why.length > 0) return why;
  let st;
  try { st = stat(home); } catch { return ["the home " + home + " cannot be read"]; }
  if (!st.isDirectory() || st.uid === 0) why.push("the home " + home + " is not a folder owned by a user that is not root");
  try { if (realpathSync(home) !== home) why.push("the home " + home + " is reached through a link"); } catch { why.push("the home " + home + " cannot be resolved"); }
  return why;
}

const direct = (() => { try { return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; } })();
if (direct) {
  const [command, state, argHome] = process.argv.slice(2);
  const refuse = (why) => { console.error("REFUSED; nothing was written: " + [].concat(why).join("; ")); process.exit(2); };
  const say = (home) => console.log(JSON.stringify({ state: launcherState(home) }));
  if (command === "show") {
    const home = state ?? userInfo().homedir;
    if (/^\/Users(\/|$)/i.test(home)) refuse(home + " is under /Users: never a Mac account");
    say(home);
  } else if ((command === "make" || command === "restore") && state === "writable-parent" && argHome === undefined) {
    const why = accountRefusals();
    if (why.length > 0) refuse(why);
    const home = userInfo().homedir;
    const from = command === "make" ? "installed" : "writable-parent";
    if (launcherState(home) !== from) refuse("the launcher state is " + launcherState(home) + ", not " + from);
    chmodSync(guardOf(home), command === "make" ? 0o777 : 0o700);
    say(home);
  } else if ((command === "make" || command === "restore") && state === "wrong-owner" && typeof argHome === "string") {
    const home = argHome;
    const why = rootRefusals(home, process.env, process.platform, process.getuid?.(), lstatSync);
    if (why.length > 0) refuse(why);
    const entry = entryOf(home), saved = savedOf(home);
    if (command === "make") {
      if (launcherState(home) !== "installed") refuse("the launcher state is " + launcherState(home) + ", not installed");
      if (existsSync(saved)) refuse(saved + " exists: an earlier state was not restored");
      const bytes = readFileSync(entry);
      const made = join(guardOf(home), ".g5-root-made");
      const fd = openSync(made, "wx", 0o700);
      try { writeSync(fd, bytes); fsyncSync(fd); } finally { closeSync(fd); }
      chmodSync(made, 0o700);
      chownSync(made, 0, 0);
      renameSync(entry, saved);
      renameSync(made, entry);
    } else {
      if (launcherState(home) !== "wrong-owner") refuse("the launcher state is " + launcherState(home) + ", not wrong-owner");
      const kept = lstatSync(saved, { throwIfNoEntry: false });
      if (kept === undefined || !kept.isFile() || kept.uid !== lstatSync(home).uid) refuse(saved + " is not the account's own saved launcher");
      if (!readFileSync(entry).equals(readFileSync(saved))) refuse("the root-made file no longer holds the launcher's bytes: inspect before removing");
      unlinkSync(entry);
      renameSync(saved, entry);
    }
    say(home);
  } else { console.error("usage: node g5-launcher-state.mjs show [<home>] | make|restore writable-parent | make|restore wrong-owner <home> (as root, with G5_DISPOSABLE_HOME=<home>)"); process.exit(2); }
}
