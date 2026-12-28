// Batch 15 (MR-504): a NEW private file is the file AT its name. On Windows an exclusive create ("wx", or O_CREAT|O_EXCL; O_NOFOLLOW
// does not exist there) follows a symbolic link at the name to a missing file and creates THAT file; Core's openNewFileAtName decides on
// the opened object before a byte is written. Here: the gateway's record files (durableCreate).
// Native on every platform: POSIX refuses the link by O_EXCL itself (a control, green at the base too); on Windows the base wrote the
// bytes through the link (red there). An account that cannot make a symbolic link (a Windows standard user) skips, by name.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const room = (t) => { const d = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-b15-"))); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
/** A symbolic link at `name` to a file that does not exist; undefined when this account may not make one. */
function plant(name, target) { try { symlinkSync(target, name, "file"); return true; } catch (error) { if (error?.code === "EPERM") return false; throw error; } }
/** After a refused create: no byte reached the link's target (Windows may leave it empty), and the name is still the link. */
function untouched(name, target, label) {
  assert.equal(lstatSync(name).isSymbolicLink(), true, label + ": the name is still the link");
  assert.equal(existsSync(target) ? statSync(target).size : 0, 0, label + ": no byte was written through the link" + (existsSync(target) ? " (found: " + JSON.stringify(readFileSync(target, "utf8").slice(0, 40)) + ")" : ""));
}
/** The refusal of an exclusive create when a link is at the name: POSIX O_EXCL refuses it at the open (EEXIST); on Windows the
 * open follows the link, and Core's openNewFileAtName refuses the opened file (ELOOP, naming the link's target as strayTarget). */
const linkRefused = (error) => process.platform === "win32" ? error?.code === "ELOOP" && typeof error?.strayTarget === "string" : error?.code === "EEXIST";

test("batch 15, gateway: durableCreate refuses a link at the record's name and writes nothing through it", async (t) => {
  const { durableCreate } = await import("../dist/data.js");
  const dir = room(t), name = join(dir, "attempt.json"), target = join(dir, "elsewhere.json");
  if (!plant(name, target)) return t.skip("this account cannot make a symbolic link");
  assert.throws(() => durableCreate(name, { secret: "RECORD-BYTES" }), linkRefused, "a link at the name is refused");
  untouched(name, target, "durableCreate");
});

test("batch 15, gateway, control: durableCreate still creates a new file at a free name, and refuses an existing one (EEXIST)", async (t) => {
  const { durableCreate } = await import("../dist/data.js");
  const dir = room(t), name = join(dir, "attempt.json");
  durableCreate(name, { a: 1 });
  assert.equal(readFileSync(name, "utf8"), JSON.stringify({ a: 1 }));
  assert.throws(() => durableCreate(name, { a: 2 }), (error) => error?.code === "EEXIST");
  assert.equal(readFileSync(name, "utf8"), JSON.stringify({ a: 1 }), "the first file is unchanged");
});
