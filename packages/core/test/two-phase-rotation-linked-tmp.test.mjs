// RW3 under a linked temp folder (Astra 20261214T195742Z; G54, MAC-M24C-TRIAGE-01): the macOS gate cells give TMPDIR as
// /var/folders/..., and /var is a link to /private/var. The product canonicalises the history path (realpathSync in openLocalOwner
// and the store), so a fault injection that compares the fixture's unresolved path never fires there: two RW3 rows failed on
// their own guards on the Mac gate (the gated write never happened). This runs the four RW3 rows of two-phase-rotation.test.mjs in a
// child whose TMPDIR is reached through a symbolic link, and requires all four to run and pass, so the linked-path case is checked
// on every POSIX machine (Linux too), not only where the system temp folder happens to be a link.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const ROWS = "^RW3 a recovered rotation";
const FILE = fileURLToPath(new URL("./two-phase-rotation.test.mjs", import.meta.url));
const MODES = ["rename fails before the replace", "rename fails after the replace", "release fails after the publication", "release fails at its close after the publication"];

test("RW3 linked temp folder: the four RW3 rows run and pass with TMPDIR reached through a symbolic link (the injections compare the path the product uses)", { skip: process.platform === "win32" ? "the linked temp folder is the macOS /var -> /private/var shape; the Windows rows run natively" : false, timeout: 600000 }, async () => {
  const base = tracked(realpathSync(mkdtempSync(join(tmpdir(), "rw3-linked-"))));
  const target = join(base, "real"), link = join(base, "link");
  mkdirSync(target);
  symlinkSync(target, link, "dir");
  assert.ok(lstatSync(link).isSymbolicLink() && realpathSync(link) === target, "guard: the child's temp folder is reached through a link");
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k !== "NODE_TEST_CONTEXT"));
  Object.assign(env, { TMPDIR: link, TMP: link, TEMP: link });
  const child = spawn(process.execPath, ["--experimental-strip-types", "--test", "--test-reporter=tap", "--test-name-pattern=" + ROWS, FILE], { env, stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  child.stderr.on("data", (d) => { out += d; });
  const status = await new Promise((resolve) => child.on("close", (code, signal) => resolve({ code, signal })));
  // Each row as the child reported it: "ok N - RW3 ..." or "not ok N - RW3 ...".
  const rows = [...out.matchAll(/^\s*(not ok|ok) \d+ - (RW3 a recovered rotation[^\n]*?)( # (?:SKIP|TODO)[^\n]*)?$/gm)].map((m) => ({ ok: m[1] === "ok", name: m[2], directive: m[3] }));
  for (const mode of MODES) {
    const row = rows.filter((r) => r.name.includes("whose write " + mode));
    assert.equal(row.length, 1, "the row ran once in the child: " + mode + "\n" + out.slice(-4000));
    assert.equal(row[0].directive, undefined, "the row was not skipped: " + mode + " (" + row[0].directive + ")");
    assert.ok(row[0].ok, "the row passes with a linked TMPDIR (its gated write fired): " + mode + "\n" + out.slice(-6000));
  }
  assert.equal(rows.length, MODES.length, "exactly the four RW3 rows ran: " + rows.map((r) => r.name).join(" | "));
  assert.deepEqual(status, { code: 0, signal: null }, "the child run passed\n" + out.slice(-4000));
});
