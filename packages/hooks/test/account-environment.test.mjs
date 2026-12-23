import assert from "node:assert/strict";
import test from "node:test";
import { SEAMS_LIVE } from "#test-seams";
import { macAccountEnvironment } from "./support/step1-account.mjs";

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
