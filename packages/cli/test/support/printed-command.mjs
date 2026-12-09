// MR-464: a printed command run as a reader pasting it would, in the shell it was printed for: PowerShell on Windows (the shell
// the printed commands quote for, output.ts shellWord, MR-458 (c)4), /bin/sh elsewhere. And the quoting each platform's shell
// rule gives a word, written out here from the rule (shared rule v2), not taken from the product, so a test compares the two.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync } from "node:fs";
import { join } from "node:path";

/** Windows PowerShell 5.1, which every supported Windows has (pwsh may not be installed). */
export const POWERSHELL = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");

/** The word as the printed commands quote it on `platform`: PowerShell's single quotes (' and the curly ones doubled) on Windows,
 * POSIX '…' with '\\'' elsewhere; bare when the platform's rule leaves it bare. */
export function expectedWord(p, platform = process.platform) {
  if (platform === "win32") return /^[A-Za-z0-9_%+=:./-]+$/.test(p) && !/^[+-]?\.?[0-9]/.test(p) ? p : "'" + p.replace(/['‘’‚‛]/g, (q) => q + q) + "'";
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(p) ? p : "'" + p.replace(/'/g, "'\\''") + "'";
}

/**
 * Runs `line` (a printed command) in this platform's shell. `define` names shell functions standing in for a program the reader
 * would have: { irontrellis: "bin" } runs the CLI's bin (env IT_NODE, IT_BIN) with the words the shell produced; { npx: "skip1" }
 * drops the package spec first. On Windows the premise (Windows PowerShell is there) is asserted.
 */
export function runPrinted(line, { cwd, env = process.env, define = {} } = {}) {
  if (process.platform === "win32") {
    assert.ok(existsSync(POWERSHELL), "the premise: Windows PowerShell at " + POWERSHELL);
    // The stand-in replaces the program's name (and npx's package spec) with the call operator on this node and bin; the rest
    // of the line is parsed by PowerShell exactly as printed.
    let command = line;
    for (const [name, how] of Object.entries(define)) {
      const head = how === "bin" ? new RegExp("^" + name + " ") : new RegExp("^" + name + " \\S+ ");
      assert.match(command, head, "the printed line starts with " + name);
      command = command.replace(head, "& $env:IT_NODE $env:IT_BIN ");
    }
    return spawnSyncBounded(POWERSHELL, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command + "; exit $LASTEXITCODE"], { encoding: "utf8", cwd, env }, 60_000);
  }
  const fns = Object.entries(define).map(([name, how]) => how === "bin" ? name + '() { "$IT_NODE" "$IT_BIN" "$@"; }; ' : name + '() { shift; "$IT_NODE" "$IT_BIN" "$@"; }; ').join("");
  return spawnSyncBounded("/bin/sh", ["-c", fns + line], { encoding: "utf8", cwd, env }, 60_000);
}
