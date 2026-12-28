import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { SEAMS_LIVE } from "#test-seams";
import { checkHistoryVariable, folderModeNotice, installMessage } from "../dist/guard-account-publish.js";
import { macAccountEnvironment } from "./support/step1-account.mjs";
import { tracked } from "./support/tmp.mjs";

test("Mac setup and later readers share the checkout profile and history", {
  skip: process.platform !== "darwin" && "the checkout account binding is macOS only",
}, () => {
  assert.equal(SEAMS_LIVE, true);
  const user = "/example/fixture home";
  const source = Object.freeze({
    HOME: user, USERPROFILE: user, IRONTRELLIS_HOME: user + "/.irontrellis",
    CLAUDE_CONFIG_DIR: "/example/claude", CODEX_HOME: "/example/codex",
    IRONTRELLIS_HISTORY: "/example/history.jsonl",
    IRONTRELLIS_TEST_RUN: process.env.IRONTRELLIS_TEST_RUN,
    NODE_OPTIONS: process.env.NODE_OPTIONS,
  });
  const child = macAccountEnvironment({ user }, source);
  for (const key of ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "IRONTRELLIS_HISTORY"]) {
    assert.equal(Object.hasOwn(child, key), false);
    assert.equal(Object.hasOwn(source, key), true);
  }
  for (const key of ["HOME", "USERPROFILE", "IRONTRELLIS_HOME", "IRONTRELLIS_TEST_RUN"]) {
    assert.equal(child[key], source[key]);
  }
  const preload = new URL("./support/step1-account-preload.mjs", import.meta.url);
  preload.searchParams.set("home", user);
  assert.equal(child.NODE_OPTIONS, `--import=${preload.href} ${source.NODE_OPTIONS}`);
});

test("an install with IRONTRELLIS_HISTORY naming another history is refused with a text that names the variable and shows no path", () => {
  const history = "/state/projects/a/history.jsonl";
  checkHistoryVariable(null, history);
  checkHistoryVariable(history, history);
  for (const other of ["/work/b/history.jsonl", "./history.jsonl", ""]) assert.throws(() => checkHistoryVariable(other, history), (error) => {
    assert.equal(installMessage(error), "IRONTRELLIS_HISTORY names another history than this project's. Unset it, then run the command again.");
    return true;
  }, JSON.stringify(other));
});

test("an install refused for the mode of an IronTrellis folder names the kind of folder and the mode 0700, and shows no path", {
  skip: process.platform === "win32" ? "Windows has no file modes" : false,
}, () => {
  const folder = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-folder-mode-"))));
  const said = (mode, level) => { chmodSync(folder, mode); const notice = folderModeNotice(folder, level); return notice && installMessage(notice); };
  const next = " Set its mode to 0700, then run the command again.";
  for (const mode of [0o775, 0o757]) assert.equal(said(mode, "parent"), "Your account's IronTrellis folder can be changed by other accounts." + next);
  for (const mode of [0o775, 0o755]) assert.equal(said(mode, "guard"), "The guard folder in your account's IronTrellis folder doesn't have the mode 0700." + next);
  assert.equal(said(0o755, "parent"), undefined, "the check accepts this mode: the reason is another one");
  for (const level of ["parent", "guard"]) assert.equal(said(0o700, level), undefined);
});
