import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createLocalOwner, openLocalOwner, createLocalDomain } from "../src/owner.ts";
import { TRELLIS_FORMAT } from "../src/events.ts";
import { FORMAT1_TEST_TOOLING } from "../src/format1-tooling.ts";
import { tracked } from "./support/tmp.mjs";

test("public owner library opens and rotates using the real history sidecars through a file symlink", { skip: process.platform === "win32" }, async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-owner-library-alias-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "real.jsonl"), alias = join(dir, "alias.jsonl");
  const options = { historyFile, domain: createLocalDomain(), owner: "owner", controller: "controller", now: () => 100, witness: false };
  const original = await createLocalOwner(options);
  await original.flush(); original.close();
  symlinkSync(historyFile, alias);
  const viaAlias = openLocalOwner({ ...options, historyFile: alias });
  await viaAlias.rotateOwnerKey();
  await viaAlias.createAgent({ id: "via-alias" });
  await viaAlias.flush(); viaAlias.close();
  assert.equal(existsSync(`${alias}.owner-key.json`), false);
  assert.equal(existsSync(`${alias}.owner-next-key.json`), false);
  const reopened = openLocalOwner(options);
  await reopened.createAgent({ id: "via-real" });
  assert.equal(reopened.verify().ok, true);
  reopened.close();
});

test("a format-1 history through a symlink remains read-only by default", { skip: process.platform === "win32" }, async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-owner-library-format1-alias-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const historyFile = join(dir, "real.jsonl"), alias = join(dir, "alias.jsonl");
  const options = { historyFile, domain: createLocalDomain({ format: TRELLIS_FORMAT }), owner: "owner", controller: "controller", now: () => 100, witness: false };
  const writer = await createLocalOwner({ ...options, format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true });
  await writer.flush(); writer.close(); symlinkSync(historyFile, alias);
  const reader = openLocalOwner({ ...options, historyFile: alias });
  await assert.rejects(reader.createAgent({ id: "must-not-write" }), (e) => e.code === "FORMAT_READ_ONLY" && e.detail.reason === "FORMAT_1");
  assert.equal(reader.verify().ok, true); reader.close();
});
