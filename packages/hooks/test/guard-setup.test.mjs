// Synthetic metadata only. Never access setup files, history or keys.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { fileIdentity, matchesSetup, recordNames, separateFromSessions } from "../dist/guard-setup.js";

test("H9: pending files and the absolute policy are records, independent of which signer is active", () => {
  const history = resolve("example", "history");
  const policy = resolve("policy.json");
  const expected = ["", ".pin", ".witness.json", ".owner-key.pending.json", ".owner-next-key.pending.json",
    ".rotation.pending.json", ".connector.json", ".head", ".anchors"].map(name => history + name);
  assert.deepEqual(recordNames(history, undefined), expected);
  assert.deepEqual(recordNames(history, "relative"), expected);
  assert.deepEqual(recordNames(history, policy), [...expected, policy]);
});

test("H9: compare the entire observed identity and keep the settings limit inclusive", () => {
  const file = { dev: 23n, ino: 9007199254740992n, size: 4194304n };
  const expected = fileIdentity(file);
  assert.equal(matchesSetup(expected, file, true), true);
  assert.equal(matchesSetup(expected, { ...file, size: file.size + 1n }, true), false);
  assert.equal(matchesSetup(expected, { ...file, size: file.size + 1n }, false), true);
  for (const settings of [false, true]) {
    assert.equal(matchesSetup(expected, { ...file, ino: file.ino + 1n }, settings), false);
    assert.equal(matchesSetup(expected, { ...file, dev: file.dev + 1n }, settings), false);
  }
  assert.notEqual(fileIdentity({ dev: 1n, ino: 23n }), fileIdentity({ dev: 12n, ino: 3n }));
});

test("H9: a direct session file or an unresolved additional link cannot supply setup text", () => {
  const sessions = { dev: 1n, ino: 11n };
  const parent = { dev: 1n, ino: 12n };
  const file = { dev: 1n, ino: 13n, nlink: 1n };
  assert.equal(separateFromSessions(file, sessions, sessions), false);
  assert.equal(separateFromSessions(file, parent, sessions), true);
  assert.equal(separateFromSessions({ ...file, nlink: 2n }, parent, sessions), false);
  assert.equal(separateFromSessions({ ...file, nlink: 2n, dev: 2n }, parent, sessions), true);
});
