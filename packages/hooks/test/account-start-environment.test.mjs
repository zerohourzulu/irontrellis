import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { test } from "node:test";
import { GUARD_EXEC_PREFIX, validAccountStartEnvironment as valid } from "../dist/guard-entry.js";

const fixed = { PATH: "/usr/bin:/bin", LC_ALL: "C" };
const withEncoding = value => ({ ...fixed, __CF_USER_TEXT_ENCODING: value });

test("account start keeps the two fixed assignments on both platforms", () => {
  assert.deepEqual(GUARD_EXEC_PREFIX, ["/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C"]);
  for (const platform of ["darwin", "linux"]) {
    assert.equal(valid(platform, fixed), true);
    for (const env of [{ PATH: fixed.PATH }, { LC_ALL: "C" }, { ...fixed, PATH: "/bin" },
      { ...fixed, LC_ALL: "en_US" }, { ...fixed, LANG: "C" }]) {
      assert.equal(valid(platform, env), false);
    }
  }
  assert.equal(valid("win32", fixed), false);
});

const observed = [
  ["0x1F6:0:0", 502], ["0x1F5:0x0:0x0", 501],
  ["0x1F5:0x0:0x2", 501], ["0x1F5:0:0x3", 501], ["0x1F5:0x1:0xE", 501],
];
const bounded = [
  ["0x1f6:0:0x0", 502],
  ["0x1F5:0:3", 501], ["0x1F5:25:52", 501], ["0xabcdef12:0:0xABcd1234", 0xabcdef12],
  ["0x1:0x1:0", 1], ["0x1:0:0x1", 1], ["0x1:00:0", 1], ["0x1:0:1", 1],
  ["0x1:0xffffffff:1234567890", 1], ["0x1:1234567890:0xFFFFFFFF", 1],
];

test("only Darwin accepts the macOS text encoding forms observed after env -i", () => {
  for (const [value, uid] of observed) {
    const env = withEncoding(value);
    assert.equal(valid("darwin", env, uid), true, value);
    assert.equal(valid("freebsd", env, uid), false, value);
    assert.equal(valid("darwin", { ...env, LC_ALL: "" }, uid), false);
    assert.equal(valid("darwin", { ...env, PATH: "/bin" }, uid), false);
  }
});

test("Darwin accepts bounded decimal and hex script and region fields", () => {
  for (const [value, uid] of bounded) assert.equal(valid("darwin", withEncoding(value), uid), true, value);
});

test("Darwin refuses a mismatched or unavailable UID", () => {
  for (const [value, uid] of [...observed, ...bounded]) {
    assert.equal(valid("darwin", withEncoding(value), uid + 1), false, value);
    assert.equal(valid("darwin", withEncoding(value)), false, value);
  }
});

test("Darwin refuses missing or extra text encoding fields", () => {
  for (const value of ["0x1:0", "0x1:0:0:0"]) assert.equal(valid("darwin", withEncoding(value), 1), false, value);
});

test("Darwin refuses malformed text encoding syntax", () => {
  assert.equal(valid("darwin", withEncoding("1F6:0:0"), 502), false);
  for (const value of [undefined, "", "0x:0:0", "0x1::0", "0x1:0:", "0x1:0x:0", "0x1:0:0xZ",
    "0x1:zz:0", "0x1:-1:0", "0x1:0:+3", " 0x1:0:0", "0x1: 1:0", "0x1:0:0 ", "0x1:0:0\n"]) {
    assert.equal(valid("darwin", withEncoding(value), 1), false, String(value));
  }
});

test("Darwin refuses overlong text encoding fields", () => {
  assert.equal(valid("darwin", withEncoding("0x123456789:0:0"), 0x123456789), false);
  for (const value of ["0x1:0x123456789:0", "0x1:0:0x123456789",
    "0x1:12345678901:0", "0x1:0:12345678901"]) {
    assert.equal(valid("darwin", withEncoding(value), 1), false, value);
  }
});

test("Darwin refuses any other extra environment name", () => {
  assert.equal(valid("darwin", { ...fixed, CF_USER_TEXT_ENCODING: "0x1F6:0:0" }, 502), false);
  for (const [value, uid] of observed) assert.equal(valid("darwin", { ...withEncoding(value), LANG: "C" }, uid), false);
});

test("other platforms refuse the macOS text encoding variable", () => {
  for (const [value, uid] of [...observed, ...bounded]) {
    for (const platform of ["linux", "win32"]) assert.equal(valid(platform, withEncoding(value), uid), false, value);
  }
});

test("Darwin accepts UID zero and requires canonical UID digits and lowercase hex prefixes", () => {
  assert.equal(valid("darwin", withEncoding("0x0:0:0"), 0), true);
  assert.equal(valid("darwin", withEncoding("0x0:0:0"), 1), false);
  assert.equal(valid("darwin", withEncoding("0x01F5:0:0"), 501), false);
  for (const value of ["0X1F5:0:0", "0x1F5:0X1:0", "0x1F5:0:0X1"]) {
    assert.equal(valid("darwin", withEncoding(value), 501), false, value);
  }
});
