// MR-458 (c)4: the commands the irontrellis command prints for an operator to copy (output.ts shellWord, and the always-quoted
// word of dispositions record) are quoted for the shell they are pasted into. POSIX: a POSIX shell, byte for byte as before.
// Windows: PowerShell (the shell the docs and the coding agents use there): a single-quoted string, literal, with a single quote
// (straight or curly) written twice; a drive path is quoted as before (a backslash is literal inside). Before MR-458 a Windows path with an apostrophe was printed in
// the POSIX form '…'\''…', which PowerShell cannot parse.
// Forced platform (any host): the words, pinned. Real arm (this host): the printed word is parsed by this host's own shell
// (PowerShell on Windows, /bin/sh elsewhere) and must give back the original string as one argument.
// Red at 3e6e9f07: shellWord ignored the platform (POSIX words on Windows) and quotedShellWord did not exist.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";

const output = await import("../dist/output.js");
const { shellWord } = output;
const quotedShellWord = output.quotedShellWord;
const WIN = process.platform === "win32";

function asPlatform(platform, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: platform });
  try { return fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
// The paths of the ruling: an apostrophe, a space, a backslash path; plus PowerShell's own specials.
const APOSTROPHE = "C:\\Users\\it's\\h.jsonl", SPACE = "C:\\Program Files\\it\\h.jsonl", BACKSLASH = "C:\\it\\r4f\\h.jsonl";
const WINDOWS_WORDS = [
  [APOSTROPHE, "'C:\\Users\\it''s\\h.jsonl'"],
  [SPACE, "'C:\\Program Files\\it\\h.jsonl'"],
  [BACKSLASH, "'C:\\it\\r4f\\h.jsonl'"],
  ["C:/it/h.jsonl", "C:/it/h.jsonl"],
  ["C:\\it\\it’s.jsonl", "'C:\\it\\it’’s.jsonl'"],
  ["$env:TEMP\\h.jsonl", "'$env:TEMP\\h.jsonl'"],
  ["%TEMP%\\h.jsonl", "'%TEMP%\\h.jsonl'"],
  ["a,b", "'a,b'"],
  ["@h", "'@h'"],
  ["a=b+c%d", "a=b+c%d"],
  // Shared rule v2: a word that starts like a PowerShell number is quoted (PowerShell reads +7d as 7 and 1kb as 1024).
  ["+7d", "'+7d'"], ["7", "'7'"], ["1kb", "'1kb'"], ["-5", "'-5'"], [".5", "'.5'"],
  ["v1.2", "v1.2"], ["C:\\x", "'C:\\x'"],
  ["", "''"],
];

test("MR-458 (c)4 (forced win32, any host): printed words are PowerShell words: an apostrophe doubled, a space quoted, a backslash path quoted", () => {
  assert.deepEqual(asPlatform("win32", () => WINDOWS_WORDS.map(([p]) => [p, shellWord(p)])), WINDOWS_WORDS, "shellWord under win32");
  assert.equal(typeof quotedShellWord, "function", "output.ts exports the always-quoted word (dispositions record's)");
  assert.deepEqual(asPlatform("win32", () => [APOSTROPHE, SPACE, BACKSLASH].map((p) => [p, quotedShellWord(p)])),
    [[APOSTROPHE, "'C:\\Users\\it''s\\h.jsonl'"], [SPACE, "'C:\\Program Files\\it\\h.jsonl'"], [BACKSLASH, "'C:\\it\\r4f\\h.jsonl'"]], "quotedShellWord under win32");
  // The platform can also be named (the call's own argument wins over the host).
  assert.equal(shellWord(APOSTROPHE, "win32"), "'C:\\Users\\it''s\\h.jsonl'");
});

const POSIX_INPUTS = [...WINDOWS_WORDS.map(([p]) => p), "/home/o'brien/h.jsonl", "/tmp/a b/h.jsonl", "/srv/h.jsonl", "a=b", "x+y@z%"];
test("MR-458 (c)4: POSIX shellWord is byte for byte as before, on linux and darwin (a guard: green before and after)", () => {
  // output.ts's function before MR-458, verbatim: the pin.
  const before = (p) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(p) ? p : `'${p.replace(/'/g, "'\\''")}'`);
  for (const platform of ["linux", "darwin"]) asPlatform(platform, () => {
    for (const p of POSIX_INPUTS) assert.equal(shellWord(p), before(p), platform + " " + JSON.stringify(p));
  });
});
test("MR-458 (c)4: POSIX quotedShellWord is byte for byte dispositions record's word before MR-458, on linux and darwin", () => {
  // dispositions-commands.ts's local word before MR-458, verbatim: the pin.
  const beforeQuoted = (value) => `'${value.replace(/'/g, `'\\''`)}'`;
  assert.equal(typeof quotedShellWord, "function", "output.ts exports the always-quoted word");
  for (const platform of ["linux", "darwin"]) asPlatform(platform, () => {
    for (const p of POSIX_INPUTS) assert.equal(quotedShellWord(p), beforeQuoted(p), platform + " " + JSON.stringify(p));
  });
});

/** A script that prints the arguments it was given (a script file, so that node reads no word after it as one of its options). */
const SHOW = join(tracked(mkdtempSync(join(tmpdir(), "mr458-show-"))), "show.cjs");
writeFileSync(SHOW, "process.stdout.write(JSON.stringify(process.argv.slice(2)));\n");
/** The arguments this host's shell gives a program for "<program> <word>". */
function shellArgs(word) {
  const env = { ...process.env, IT_NODE: process.execPath, IT_SHOW: SHOW };
  if (WIN) {
    const ps = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const r = spawnSyncBounded(ps, ["-NoProfile", "-NonInteractive", "-Command", "& $env:IT_NODE $env:IT_SHOW " + word], { encoding: "utf8", env }, 60_000);
    return { status: r.status, out: r.stdout, err: r.stderr };
  }
  const r = spawnSyncBounded("/bin/sh", ["-c", '"$IT_NODE" "$IT_SHOW" ' + word], { encoding: "utf8", env }, 60_000);
  return { status: r.status, out: r.stdout, err: r.stderr };
}

test("MR-458 (c)4 (real arm, this host's shell): the printed word gives back the path as one argument (PowerShell on Windows, sh elsewhere)", () => {
  // Shared rule v2: the number-like words must come back exactly (PowerShell would otherwise hand on 7 for +7d, 1024 for 1kb).
  const NUMBERISH = ["+7d", "7", "1kb", "-5", ".5", "v1.2"];
  const paths = WIN ? [APOSTROPHE, SPACE, BACKSLASH, "C:\\it\\it’s.jsonl", "$env:TEMP\\h.jsonl", ...NUMBERISH] : ["/home/o'brien/h.jsonl", "/tmp/a b/h.jsonl", "/srv/h.jsonl", APOSTROPHE, SPACE, ...NUMBERISH];
  for (const p of paths) {
    for (const [name, word] of [["shellWord", shellWord(p)], ["quotedShellWord", typeof quotedShellWord === "function" ? quotedShellWord(p) : assert.fail("output.ts exports no quotedShellWord")]]) {
      const r = shellArgs(word);
      assert.equal(r.status, 0, name + " " + JSON.stringify(p) + " -> " + word + ": " + r.err);
      assert.deepEqual(JSON.parse(r.out), [p], name + " " + JSON.stringify(p) + " -> " + word);
    }
  }
});
