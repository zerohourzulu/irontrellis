#!/usr/bin/env node
// TEST ONLY (addendum 30, RC4-REMAINING-01 item 2). Prepares, OUTSIDE any test run, the state of a DISPOSABLE account for the
// "disposable account" rows of test/doctor-record.test.mjs, and removes it again. A test run never writes the account folder
// (scripts/with-tmp-guard.mjs fails a run that changes <real home>/.irontrellis, MR-464), so the state is made before the run.
//   node doctor-record-state.mjs show                 what is there: {state: "missing" | "marker" | "other"}; reads only
//   node doctor-record-state.mjs prepare-unverified   writes <home>/.irontrellis/guard/account.json holding MARKER (not a record);
//                                                     refuses when a file is already there
//   node doctor-record-state.mjs remove               removes that file only when it holds exactly MARKER, then the folders this
//                                                     made if they are empty
// The rule for "disposable" is the one of the Hooks harness (packages/hooks/test/support/step1-real-install.mjs
// realInstallRefusals): STEP1_REAL_INSTALL_HOME names this account's own passwd home, HOME is that home, never under /Users
// (never a Mac account), never root, never inside a host session. Refused: exit 2, nothing read or written in the home.
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, rmSync, rmdirSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { realInstallRefusals } from "../../../hooks/test/support/step1-real-install.mjs";

export const MARKER = "doctor-record.test.mjs: not a hook installation record (DOCTOR-RECORD-UNVERIFIED state)\n";
/** Why this account may not be used as a disposable one: an empty list means it may. */
export function disposableRefusals(env = process.env) {
  const info = userInfo();
  let realHome;
  try { realHome = realpathSync(info.homedir); } catch { realHome = undefined; }
  const want = env.STEP1_REAL_INSTALL_HOME;
  if (want === undefined || want === "") return ["STEP1_REAL_INSTALL_HOME is not set: it is the statement that this whole account is disposable"];
  return realInstallRefusals(want, { homedir: info.homedir, uid: info.uid, realUid: process.getuid?.(), effectiveUid: process.geteuid?.(), realHome }, env, process.platform);
}
export const recordFile = () => join(userInfo().homedir, ".irontrellis", "guard", "account.json");
/** "missing": no entry at the record's path; "marker": a regular file holding exactly MARKER; "other": anything else. Reads only. */
export function recordState() {
  const file = recordFile();
  const st = lstatSync(file, { throwIfNoEntry: false });
  if (st === undefined) return "missing";
  if (!st.isFile() || st.size !== Buffer.byteLength(MARKER)) return "other";
  return readFileSync(file, "utf8") === MARKER ? "marker" : "other";
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const command = process.argv[2];
  const why = disposableRefusals();
  if (why.length > 0) { console.error("REFUSED; nothing was read or written in the home: " + why.join("; ")); process.exit(2); }
  const file = recordFile(), guard = join(file, ".."), state = join(guard, "..");
  if (command === "show") console.log(JSON.stringify({ state: recordState() }));
  else if (command === "prepare-unverified") {
    if (recordState() !== "missing") { console.error("REFUSED: " + file + " exists; this never replaces a file"); process.exit(2); }
    const made = [state, guard].filter((dir) => !existsSync(dir));
    mkdirSync(guard, { recursive: true, mode: 0o700 });
    writeFileSync(file, MARKER, { flag: "wx", mode: 0o600 });
    console.log(JSON.stringify({ state: recordState(), madeFolders: made.length }));
  } else if (command === "remove") {
    if (recordState() !== "marker") { console.error("REFUSED: " + file + " does not hold the marker; nothing was removed"); process.exit(2); }
    rmSync(file);
    for (const dir of [guard, state]) { try { rmdirSync(dir); } catch { break; } }
    console.log(JSON.stringify({ state: recordState() }));
  } else { console.error("usage: node doctor-record-state.mjs show | prepare-unverified | remove"); process.exit(2); }
}
