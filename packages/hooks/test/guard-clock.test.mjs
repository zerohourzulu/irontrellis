// Ordinary route and elapsed checks. This file never launches a real hook.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { nodeClientEntry } from "../dist/guard-clock.js";
import { GUARD_EVENTS, SESSION_WAITS, frontIsOn, frontLimitMs } from "../bin/guard-events.mjs";
import { droppedRouteSkip } from "./support/dropped-route.mjs";

test("plugin and session invocations keep the ordinary argument list", () => {
  const ordinary = [["plugin", "claude-code", "PreToolUse"]];
  for (const [host, events] of Object.entries(SESSION_WAITS)) {
    for (const event of Object.keys(events)) {
      ordinary.push([host, event]);
      if (host === "claude-code") ordinary.push(["plugin", host, event]);
    }
  }
  for (const args of ordinary) assert.equal(nodeClientEntry(args).ordinary, args);
});

for (const [host, events] of Object.entries(GUARD_EVENTS)) {
  for (const event of events) {
    const args = [host, event];
    // MR-585 F2: a dropped route keeps its test, reported as a named skip. A system without the front registers none, as before.
    const dropped = droppedRouteSkip(args);
    if (!dropped && !frontIsOn(args)) continue;
    const limit = frontLimitMs(host, event);
    test("Node keeps the original front age for " + args.join(" "), { skip: dropped }, () => {
      const { budget } = nodeClientEntry(args);
      assert.ok(budget);
      assert.equal(budget.limitMs, limit);
      const { origin } = budget;
      assert.equal(origin.wallStart, performance.timeOrigin - origin.leadMs);
      assert.ok(budget.elapsedAtPairMs >= origin.perfAtPair + origin.leadMs);
      const r = budget.read();
      assert.ok(r.elapsedMs >= r.perfMs + origin.leadMs);
      assert.ok(r.elapsedMs >= r.wallMs - origin.wallStart);
      assert.ok(budget.elapsed() < limit);
    });
  }
}
