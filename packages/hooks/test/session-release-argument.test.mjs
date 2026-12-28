import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { configurationProblem, flag, parse, sessionReleaseArgument } from "../dist/argv.js";

const read = (...args) => parse(["session", "release", ...args]);

test("session release keeps ordinary IDs readable", () => {
  for (const id of ["s1", "meeting-2", "abc_3.1", "id:14", "f7450e84-8be8-454c-9473-26466564face"]) {
    assert.equal(sessionReleaseArgument(id), id);
    assert.equal(configurationProblem(read(id)), undefined);
  }
});

test("the displayed selector names one exact session across scripts and whitespace", () => {
  assert.equal(sessionReleaseArgument("-A"), "--host-id-hex=2d004100");
  for (const id of ["-draft", "Design review", "a  b", "Sábado", "Sa\u0301bado", "予定 📅", "a.b c"]) {
    const argument = sessionReleaseArgument(id);
    assert.match(argument, /^--host-id-hex=(?:[a-f0-9]{4})+$/);
    const options = read(argument, "--dir", "my project");
    assert.equal(configurationProblem(options), undefined);
    assert.deepEqual(options.positionals, ["session", "release", id]);
    assert.equal(options.flags.get("dir"), "my project");
    assert.equal(flag(options, "all"), false);
  }
});

test("session release requires one complete selector", () => {
  const word = sessionReleaseArgument("Design review");
  for (const args of [[word, "--all"], ["--all", word], ["s1", word], [word, "s1"], [word, word]]) {
    assert.equal(typeof configurationProblem(read(...args)), "string");
  }
  for (const value of ["", "1", "01", "fff", "zzzz", "0100ff", "41 0"]) {
    assert.match(configurationProblem(read("--host-id-hex=" + value)), /host-id-hex/);
  }
  assert.equal(configurationProblem(read("--all")), undefined);
});
