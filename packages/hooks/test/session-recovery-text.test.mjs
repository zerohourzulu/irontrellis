import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { configurationProblem, flag, parse, sessionReleaseArgument } from "../dist/argv.js";
import { refusalText, releaseNote } from "../dist/hook.js";

const config = { agentId: "agent:editor" };
const historyId = "session:previous:2";
const message = expiresAt => refusalText(config, { liveSession: historyId, expiresAt }, "incoming");

test("session recovery distinguishes a held key from a running host", () => {
  const text = message(undefined);
  assert.match(text, /incoming was NOT admitted/);
  assert.match(text, /agent:editor already has a live session \(session:previous:2\) in the history/);
  assert.match(text, /SESSION_NOT_FOUND/);
  assert.match(text, /same configuration/);
  assert.match(text, /confirming that host session has ended.*\nirontrellis-hook session release/);
  assert.match(text, /field after `live`/);
  assert.match(text, /Skip `\?`/);
  assert.doesNotMatch(text, /whose host session has not ended|expires |--all/);
  assert.equal(message(Date.UTC(2026, 11, 18)), text.replace(historyId, historyId + ", expires 2026-12-18T00:00:00.000Z"));
});

test("the recovery commands accept the single selector printed by session list", () => {
  const commands = [...message(undefined).matchAll(/^irontrellis-hook (.+)$/gm)].map(m => m[1]);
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

test("final session advice puts the exact single selector on its own command line", () => {
  for (const form of ["not-known", "not-released"]) {
    for (const id of ["review", "review.", "Design review", "-draft"]) {
      for (const expiry of [undefined, Date.UTC(2026, 11, 23)]) {
        const note = releaseNote(form, id, expiry);
        const lines = note.split("\n");
        assert.equal(lines.length, expiry === undefined ? 2 : 3);
        assert.match(lines[0], /host session has ended and the key is still held/);
        assert.match(lines[0], /same configuration/);
        assert.equal(lines[1], "irontrellis-hook session release " + sessionReleaseArgument(id));
        const options = parse(lines[1].split(" ").slice(1));
        assert.equal(configurationProblem(options), undefined);
        assert.equal(flag(options, "all"), false);
        assert.deepEqual(options.positionals, ["session", "release", id]);
        if (expiry !== undefined) assert.equal(lines[2], "Otherwise it ends by itself at 2026-12-23T00:00:00.000Z.");
      }
    }
  }
  for (const form of ["released", "already"]) {
    assert.doesNotMatch(releaseNote(form, "review"), /irontrellis-hook/);
  }
});

test("Codex admission notice gives the wait and single-session recovery steps", () => {
  const text = refusalText(config, { liveSession: historyId }, "incoming", "codex");
  assert.match(text, /wait about a minute/);
  assert.match(text, /SESSION_NOT_FOUND/);
  assert.deepEqual(text.split("\n").filter(line => line.startsWith("irontrellis-hook ")),
    ["irontrellis-hook session list", "irontrellis-hook session release <target>"]);
});
