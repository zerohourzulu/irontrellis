// The first client's walk removes the two old key files that renew names on its screen, and nothing outside the walk's own folder.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { removeOldKeys } from "./walk-first-client.mjs";

const only = { skip: process.platform === "win32" && "the walk needs /bin/sh" };
function place(t) {
  const root = mkdtempSync(join(tmpdir(), "it-walk-")); t.after(() => rmSync(root, { recursive: true, force: true }));
  const walk = join(root, "walk"), key = (...parts) => { const file = join(root, ...parts); writeFileSync(file, "x"); return file; };
  for (const folder of [["walk"], ["walk", "case"], ["walk-2"], ["other"]]) mkdirSync(join(root, ...folder));
  return { root, walk, key, own: [key("walk", "case", "a.key"), key("walk", "case", "b.key")], screen: (...files) => "Old keys, no longer used:\n" + files.map((file) => "  " + file + "\n").join("") };
}

test("the two old key files inside the walk's folder are removed", only, (t) => {
  const f = place(t); removeOldKeys(f.walk, f.screen(...f.own));
  for (const file of f.own) assert.equal(existsSync(file), false, file);
});

test("a named file that lies outside the walk's folder stops the walk, and no file is removed", only, (t) => {
  const f = place(t); symlinkSync(join(f.root, "other"), join(f.walk, "linked"));
  const real = f.key("other", "real.key"), beside = f.key("walk-2", "beside.key");
  for (const [name, file] of Object.entries({ "another folder": real, "a folder whose name begins the same": beside, "through ..": f.walk + "/../other/real.key", "through a link": f.walk + "/linked/real.key" })) {
    assert.throws(() => removeOldKeys(f.walk, f.screen(f.own[0], file)), /outside the walk.s folder, and nothing was removed/, name);
    for (const kept of [real, beside, ...f.own]) assert.equal(existsSync(kept), true, name + ": " + kept);
  }
});

test("another number of named files than two stops the walk, and no file is removed", only, (t) => {
  const f = place(t);
  assert.throws(() => removeOldKeys(f.walk, f.screen(f.own[0])), /should name the two old key files/);
  assert.equal(existsSync(f.own[0]), true);
});
