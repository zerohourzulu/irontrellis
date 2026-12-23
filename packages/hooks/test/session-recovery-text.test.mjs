import assert from "node:assert/strict";
import test from "node:test";
import { configurationProblem, flag, parse, sessionReleaseArgument } from "../dist/argv.js";
import { refusalText } from "../dist/hook.js";

const config = { agentId: "agent:editor" };
const historyId = "session:previous:2";
const message = expiresAt => refusalText(config, { liveSession: historyId, expiresAt }, "incoming");

test("session recovery distinguishes a held key from a running host", () => {
  const text = message(undefined);
  assert.match(text, /incoming was NOT admitted/);
  assert.match(text, /agent:editor already has a live session \(session:previous:2\) in the history/);
  assert.match(text, /SESSION_NOT_FOUND/);
  assert.match(text, /same configuration/);
  assert.match(text, /confirming that host session has ended.*session release/);
  assert.match(text, /field after `live`/);
  assert.match(text, /Skip `\?`/);
  assert.doesNotMatch(text, /whose host session has not ended|expires |--all/);
  assert.equal(message(Date.UTC(2026, 11, 18)), text.replace(historyId, historyId + ", expires 2026-12-18T00:00:00.000Z"));
});

test("the recovery commands accept the single selector printed by session list", () => {
  const commands = [...message(undefined).matchAll(/`irontrellis-hook ([^`]+)`/g)].map(m => m[1]);
  assert.deepEqual(commands, ["session list", "session release <target>"]);
  assert.equal(configurationProblem(parse(commands[0].split(" "))), undefined);
  for (const host of ["previous", "Design review", "-draft"]) {
    const command = commands[1].replace("<target>", sessionReleaseArgument(host));
    const options = parse(command.split(" "));
    assert.equal(configurationProblem(options), undefined);
    assert.deepEqual(options.positionals, ["session", "release", host]);
    assert.equal(flag(options, "all"), false);
  }
});
