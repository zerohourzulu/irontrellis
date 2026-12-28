// L7, independent of the held-worker suites. No processes or fixture files.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import { EVENT_WAIT_SENTENCES } from "../dist/failure-text.js";
import assert from "node:assert/strict";
import { FRAME_MAX_BYTES, parseFrame, replyOf, sessionOpening, sessionEnding, sessionFrame, takeFrames, FRONT_CODES, hostFormProblem, sessionFrontError, validSessionReply } from "../dist/front.js";
import { PROTOCOLS } from "../dist/protocols/index.js";
import { FRONT_COMBINATIONS, frontIsOn, frontLimitMs, isGuardEvent, sessionWaitOf } from "../bin/guard-events.mjs";
import { nodeClientEntry, nodeGuardBudget } from "../dist/guard-clock.js";

// MR-539 applies only to an unidentified final end. Exact text excludes a guessed command or expiry.
for (const agent of ["claude-code", "codex", "cursor"]) {
  const end = agent === "cursor" ? "sessionEnd" : "SessionEnd";
  const check = (code, why, effects) => {
    const prefix = "IronTrellis: " + why + ". [" + code + "] ";
    const advice = " Check session status before retrying.";
    const answer = sessionFrontError(agent, code, true);
    assert.deepEqual(answer, { stdout: "", stderr: prefix + effects + advice, exitCode: 1 });
    assert.equal(validSessionReply(agent, end, { ...answer, writes: false }), true);
    assert.doesNotMatch(sessionFrontError(agent, code, false).stderr, /release/i);
  };
  test("L15 S53 MR-539: busy final end before session work for " + agent, () => {
    check("HOOK_STILL_WORKING", "the session route is busy",
      "This call did not start session work. This call did not release the session.");
  });
  test("L15 S53 MR-539: unconfirmed final end without a usable answer for " + agent, () => {
    const effects = "Work already started may still finish. Session release is unconfirmed.";
    check("HOOK_TIME_LIMIT", "the session hook reached its time limit", effects);
    check("HOOK_NO_ANSWER", "the session hook gave no usable answer", effects);
  });
}

const routes = [["claude-code"], ["plugin", "claude-code"], ["codex"], ["cursor"]];
for (const route of routes) {
  const agent = route.at(-1);
  const protocol = PROTOCOLS[agent];
  const names = agent === "cursor" ? ["sessionStart", "stop", "sessionEnd"] : ["SessionStart", "Stop", "SessionEnd"];
  const [start, stop, end] = names;
  const frame = (reply) => ({ ...reply, writes: false });
  test("L7 bounded session frames for " + route.join(" "), () => {
    function decode(reply, event) {
      const emitted = { ...reply, stderr: reply.stderr && !reply.stderr.endsWith("\n") ? reply.stderr + "\n" : reply.stderr };
      const bytes = sessionFrame(emitted, event === end);
      assert.equal(bytes.readUInt32BE(0), bytes.length - 4);
      assert.ok(bytes.length - 4 <= FRAME_MAX_BYTES);
      const { frames, rest, error } = takeFrames(bytes);
      assert.equal(error, undefined);
      assert.equal(rest.length, 0);
      assert.equal(frames.length, 1);
      const value = replyOf(parseFrame(frames[0]));
      assert.equal(validSessionReply(agent, event, value), true);
      return value;
    }
    const large = "🎋\"\\\n".repeat(16000);
    const small = sessionOpening(protocol, "context", "warning", "brief", true, true);
    assert.deepEqual(small, { reply: protocol.replySessionStart("context\n\nbrief", "warning"), shown: true });
    const largeOpening = sessionOpening(protocol, large, "warning", "brief", true, true);
    const reply = decode(largeOpening.reply, start);
    assert.equal(reply.exitCode, 0);
    assert.ok(reply.stdout.includes("context too long") && reply.stdout.includes("brief"));
    assert.equal(reply.stderr, "warning\n");
    assert.equal(largeOpening.shown, true);
    const dropped = sessionOpening(protocol, "context", "warning", large, true, true);
    assert.equal(dropped.shown, false);
    assert.match(decode(dropped.reply, start).stdout, /too long/);
    const refused = sessionOpening(protocol, large, large, undefined, false, true);
    const refusal = decode(refused.reply, start);
    assert.equal(refusal.exitCode, 1);
    assert.match(refusal.stderr, /NOT admitted/);
    const note = "Whether this session was released is not known. Use the session command.";
    const ending = decode(sessionEnding(protocol, large, note, "record.json", true), end);
    assert.equal(ending.exitCode, 0);
    assert.ok(ending.stderr.endsWith(note + "\n") && ending.stderr.includes("record.json"));
    assert.ok(decode(sessionEnding(protocol, large, note, large, true), end).stderr.endsWith(note + "\n"));
    assert.equal(decode(sessionEnding(protocol, large, "", "record.json", true), stop).exitCode, 0);
    assert.deepEqual(sessionOpening(protocol, large, undefined, undefined, true, false).reply, protocol.replySessionStart(large));
    assert.deepEqual(sessionEnding(protocol, large, note, "record.json", false), protocol.replySessionEnd(large + "\n" + note));
    const base = protocol.replySessionEnd("a");
    const room = FRAME_MAX_BYTES - sessionFrame(base, false).readUInt32BE(0);
    const exact = protocol.replySessionEnd("a".repeat(room + 1));
    assert.equal(sessionFrame(exact, true).length, 4 + FRAME_MAX_BYTES);
    const fallback = replyOf(parseFrame(takeFrames(sessionFrame({ ...exact, stderr: exact.stderr + "b" }, true)).frames[0]));
    assert.equal(fallback.exitCode, 1);
    assert.ok(validSessionReply(agent, end, fallback));
    assert.match(fallback.stderr, /release is unconfirmed/);
    assert.match(sessionFrontError(agent, "HOOK_STILL_WORKING", true).stderr, /did not release/);
    assert.doesNotMatch(sessionFrontError(agent, "HOOK_STILL_WORKING").stderr, /may still finish/);
    assert.match(sessionFrontError(agent, "HOOK_TIME_LIMIT", true).stderr, /release is unconfirmed/);
    assert.doesNotMatch(sessionFrontError(agent, "HOOK_TIME_LIMIT").stderr, /release is unconfirmed/);
  });
  test("L7 opening counts final warnings before recording a briefing for " + route.join(" "), () => {
    const warning = "Owner warning: 🎋 \"quoted\"";
    const finalize = r => ({ ...r, stderr: r.stderr + "\n" + warning + "\n" });
    const opening = n => sessionOpening(protocol, "a".repeat(n), "route", "brief", true, true, finalize);
    const frameOf = x => sessionFrame(finalize(x.reply), false);
    const exact = FRAME_MAX_BYTES - frameOf(opening(1)).readUInt32BE(0) + 1;
    const onLimit = opening(exact);
    assert.equal(frameOf(onLimit).readUInt32BE(0), FRAME_MAX_BYTES);
    assert.equal(onLimit.shown, true);
    const large = opening(exact + 1);
    const out = replyOf(parseFrame(takeFrames(frameOf(large)).frames[0]));
    assert.equal(out.exitCode, 0);
    assert.equal(out.stderr, "route\n" + warning + "\n");
    assert.equal(large.shown, out.stdout.includes("brief"));
    assert.match(out.stdout, /context too long/);
    assert.match(out.stdout, /brief/);
    const omitted = sessionOpening(protocol, "context", "route", "brief".repeat(20000), true, true, finalize);
    assert.equal(omitted.shown, false);
    assert.doesNotMatch(omitted.reply.stdout, /brief/);
  });
  test("L7 end keeps the release and pending-work notice together for " + route.join(" "), () => {
    const note = "This event released the session.";
    const finalize = r => ({ ...r, stderr: r.stderr + "\n" + EVENT_WAIT_SENTENCES.pending + "\n" });
    const ending = n => sessionEnding(protocol, "a".repeat(n), note, "handover.json", true, finalize);
    const frameOf = r => sessionFrame(finalize(r), true);
    const exact = FRAME_MAX_BYTES - frameOf(ending(1)).readUInt32BE(0) + 1;
    assert.equal(frameOf(ending(exact)).readUInt32BE(0), FRAME_MAX_BYTES);
    const out = replyOf(parseFrame(takeFrames(frameOf(ending(exact + 1))).frames[0]));
    assert.equal(out.exitCode, 0);
    assert.equal(out.stderr, "IronTrellis: summary too long. See the handover record: handover.json\n" + note + "\n" + EVENT_WAIT_SENTENCES.pending + "\n");
    assert.equal(validSessionReply(agent, end, out), true);
  });
  test("L7 session dispatch and deadline for " + route.join(" "), () => {
    const expectedFront = [
      "claude-code/linux/entry",
      "claude-code/darwin/entry",
      "codex/linux/entry",
      "codex/darwin/entry",
    ];
    assert.equal(Object.isFrozen(FRONT_COMBINATIONS), true);
    assert.deepEqual(FRONT_COMBINATIONS, expectedFront);
    const kind = route.length === 1 ? "entry" : "plugin";
    const tools = agent === "cursor" ? ["beforeShellExecution", "beforeMCPExecution", "preToolUse"] : ["PreToolUse"];
    for (const platform of ["linux", "darwin"]) {
      const enabled = expectedFront.includes([agent, platform, kind].join("/"));
      for (const tool of tools) {
        const command = [...route, tool];
        assert.equal(isGuardEvent(command), true);
        assert.equal(frontIsOn(command, platform), enabled);
        if (platform === process.platform && !enabled) {
          assert.deepEqual(nodeClientEntry(command), { ordinary: command });
          const result = nodeGuardBudget(command);
          assert.equal("budget" in result, false);
          assert.equal(result.refusal.code, "HOOK_TIME_LIMIT");
          assert.equal(result.diagnostic, "time budget could not be established");
        }
      }
    }
    for (const [index, event] of names.entries()) {
      const args = [...route, event];
      const deadline = index !== 2 ? 24_000 : agent === "codex" ? 2_400 : 8_000;
      assert.equal(isGuardEvent(args), false);
      assert.equal(frontLimitMs(agent, event), deadline);
      for (const platform of ["linux", "darwin"]) {
        const enabled = expectedFront.includes([agent, platform, kind].join("/"));
        assert.equal(frontIsOn(args, platform), enabled);
        const wait = sessionWaitOf(args, platform);
        if (enabled) assert.equal(wait.deadlineMs, deadline);
        else assert.equal(wait, undefined);
        assert.equal(frontIsOn([...args, "--version"], platform), false);
      }
      assert.equal(frontIsOn(args, "win32"), false);
    }
    assert.equal(frontIsOn(["plugin", "codex", "SessionStart"], "linux"), false);
    assert.equal(frontIsOn(["init", start], "linux"), false);
  });

  test("L7 session and tool replies stay separate for " + route.join(" "), () => {
    const opening = frame(protocol.replySessionStart("opening context", "warning"));
    const ending = frame(protocol.replySessionEnd("summary"));
    assert.equal(validSessionReply(agent, start, opening), true);
    assert.equal(validSessionReply(agent, start, frame(protocol.replySessionStart("context"))), true);
    assert.equal(validSessionReply(agent, start, frame(protocol.replyIgnored())), true);
    assert.equal(validSessionReply(agent, stop, ending), true);
    assert.equal(validSessionReply(agent, end, ending), true);
    assert.equal(validSessionReply(agent, end, opening), false);
    assert.equal(validSessionReply(agent, start, ending), false);
    assert.equal(validSessionReply(agent, start, { ...opening, writes: true }), false);
    assert.equal(validSessionReply(agent, start, { ...opening, stdout: "null" }), false);
    assert.equal(validSessionReply(agent, start, { ...opening, stdout: opening.stdout + "{}" }), false);
    assert.equal(validSessionReply(agent, start, { ...opening, stdout: '{"permission":"deny"}' }), false);
    assert.equal(validSessionReply(agent, protocol.toolEvents[0], opening), false);
    assert.notEqual(hostFormProblem(agent, opening), undefined);
    for (const code of FRONT_CODES) {
      const error = sessionFrontError(agent, code);
      assert.equal(error.exitCode, 1);
      assert.equal(error.stdout, "");
      assert.ok(error.stderr.includes("[" + code + "]"));
      assert.doesNotMatch(error.stderr, /[\r\n]|Nothing was changed|call is refused/);
      assert.equal(validSessionReply(agent, start, frame(error)), true);
      assert.equal(validSessionReply(agent, start, frame(protocol.replyError("refused", true))), false);
    }
  });
}
