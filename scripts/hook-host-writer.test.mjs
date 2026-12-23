import assert from "node:assert/strict";
import test from "node:test";
import { eventClass, eventLists, fixedHostReply, writerProblems } from "./hook-host-writer.mjs";
import { GUARD_EVENTS, SESSION_WAITS } from "../packages/hooks/bin/guard-events.mjs";

test("both launchers carry the same tool and session table as the package", () => {
  assert.deepEqual(writerProblems(), []);
  const lists = eventLists();
  assert.deepEqual(Object.keys(lists).sort(), Object.keys(GUARD_EVENTS).sort());
  assert.deepEqual(Object.keys(lists).sort(), Object.keys(SESSION_WAITS).sort());
  for (const [host, { tools, sessions }] of Object.entries(lists)) {
    assert.deepEqual(tools, GUARD_EVENTS[host]);
    assert.deepEqual(sessions, Object.keys(SESSION_WAITS[host]));
    for (const event of tools) assert.deepEqual(eventClass(host, event), { tool: true, session: false });
    for (const event of sessions) assert.deepEqual(eventClass(host, event), { tool: false, session: true });
  }
});

test("the fixed host texts fit a pipe write, including a preceding line break", () => {
  for (const [host, { tools, sessions }] of Object.entries(eventLists())) {
    for (const event of [...tools, ...sessions]) {
      const session = sessions.includes(event);
      for (const stage of ["load", "ready", "guard", "worker"]) {
        const [stdout, stderr] = fixedHostReply(host, event, session, false, stage);
        assert.ok(Buffer.byteLength(stdout) <= 512);
        assert.ok(Buffer.byteLength(stderr) + 1 <= 512);
        assert.match(stderr, /\[HOOK_NO_ANSWER\]/);
        if (stage === "load") assert.match(stderr, /the IronTrellis hook could not load.*irontrellis doctor/);
        if (!session && stage === "ready") assert.match(stderr, /ended before an answer/);
        if (session || stage === "guard" || stage === "worker") assert.doesNotMatch(stderr, /Nothing was changed/);
        if (host === "cursor" && !session) assert.deepEqual(JSON.parse(stdout),
          { permission: "deny", user_message: stderr.trimEnd(), agent_message: stderr.trimEnd() });
        else assert.equal(stdout, "");
      }
    }
  }
});
