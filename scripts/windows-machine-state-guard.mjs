#!/usr/bin/env node
// MR-301 (4): the test suites own their machine state. On Windows, run before and after the suites: it fails when the record
// folder <CommonApplicationData>\IronTrellis or the approval store HKLM\SOFTWARE\IronTrellis exists, so a test that leaves either
// behind (or a run that starts with one already there) is caught. Elsewhere it does nothing.
// MR-308 (audit M11): an inspection that fails is an error (exit 2), never "clean"; the folder comes from Windows itself
// (CommonApplicationData, as the product asks for it), not from the ProgramData environment variable.
//   node scripts/windows-machine-state-guard.mjs before|after
import { existsSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
const when = process.argv[2] ?? "check";
if (process.platform !== "win32") { console.log("windows-machine-state-guard: not Windows; nothing to check (" + when + ")"); process.exit(0); }
const sys32 = join(process.env.SystemRoot ?? "C:\\Windows", "System32");
const fail = (why) => { console.error("windows-machine-state-guard (" + when + "): could not inspect: " + why); process.exit(2); };
const ps = spawnSync(join(sys32, "WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-NonInteractive", "-Command", "[Environment]::GetFolderPath('CommonApplicationData')"], { encoding: "utf8" });
const common = ps.status === 0 ? ps.stdout.trim() : "";
if (!/^[A-Za-z]:\\/.test(common)) fail("CommonApplicationData not readable (status " + ps.status + ", " + (ps.error?.code ?? ps.stderr.trim()) + ")");
const folder = join(common, "IronTrellis");
const reg = spawnSync(join(sys32, "reg.exe"), ["query", "HKLM\\SOFTWARE\\IronTrellis", "/reg:64"], { encoding: "latin1" });
let keyPresent;
if (reg.status === 0) keyPresent = true;
else if (reg.status === 1 && /unable to find/i.test(reg.stderr + reg.stdout)) keyPresent = false;
else fail("reg.exe query (status " + reg.status + ", " + (reg.error?.code ?? (reg.stderr + reg.stdout).trim().slice(0, 200)) + ")");
const found = [];
if (existsSync(folder)) found.push(folder);
if (keyPresent) found.push("HKLM\\SOFTWARE\\IronTrellis");
if (found.length > 0) {
  console.error("windows-machine-state-guard (" + when + "): machine state the suites must not depend on or leave behind: " + found.join(", "));
  console.error("A test that needs a record folder or an approval must make its own in a temporary place, or create and remove the real one itself.");
  process.exit(1);
}
console.log("windows-machine-state-guard (" + when + "): clean (" + folder + " absent; HKLM\\SOFTWARE\\IronTrellis absent)");
