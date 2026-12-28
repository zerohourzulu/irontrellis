/**
 * Item 17, step 1 (1.0.0-rc.4), Part A: the doctor's copy of the installed timeouts (src/doctor.ts INSTALLED_TIMEOUTS, used by
 * HOOKS_ENTRY_TIMEOUT, -04 L12) equals the Codex and Cursor rows of the hooks package's own table (HOOK_TIMEOUTS beside
 * GUARD_EVENTS in packages/hooks/bin/guard-events.mjs). The CLI does not depend on the hooks package, so the copy is kept
 * equal by this test.
 */
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { INSTALLED_TIMEOUTS } from "../dist/doctor.js";

const GUARD_EVENTS_MODULE = new URL("../../hooks/bin/guard-events.mjs", import.meta.url).href;

test("item 17 L12: the doctor's copy of the installed timeouts equals the hooks package's Codex and Cursor rows, event by event", async () => {
  const { HOOK_TIMEOUTS } = await import(GUARD_EVENTS_MODULE);
  assert.ok(HOOK_TIMEOUTS !== null && typeof HOOK_TIMEOUTS === "object", "the hooks package exports HOOK_TIMEOUTS");
  const plain = (v) => JSON.parse(JSON.stringify(v));
  assert.deepEqual(Object.keys(INSTALLED_TIMEOUTS).sort(), ["codex", "cursor"], "the doctor copies the Codex and Cursor rows");
  for (const host of ["codex", "cursor"]) {
    assert.ok(Object.keys(HOOK_TIMEOUTS[host] ?? {}).length > 0, `${host}: the hooks package has a row`);
    assert.deepEqual(plain(INSTALLED_TIMEOUTS[host]), plain(HOOK_TIMEOUTS[host]), `${host}: the doctor's row equals the hooks package's (events and seconds)`);
  }
});
