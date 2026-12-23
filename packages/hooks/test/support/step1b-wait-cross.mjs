// Explicit offline fixture check. The only child is the compiled C reader with one stdin buffer.
// Build hooks first. Supply the compiled step1b-wait-reference program as the sole argument.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { plain } from "./spawn-guard.mjs";
import { resolve } from "node:path";
import { declines } from "../../dist/guard-handback-wire.js";
import { GuardWait } from "../../dist/guard-wait.js";
import { verdictSha256, verdictLine, VERDICT_KINDS } from "./step1b-reply.mjs";

assert.equal(process.argv.length, 3);
const program = resolve(process.argv[2]);
const id = "0123456789abcdef".repeat(2);
const totals = { handBack: 0, checkVerdict: 0, refuse: 0 };
function compare(bytes, expected, identifier = id) {
  const w = new GuardWait(identifier);
  assert.equal(w.beginRequest(121), true);
  w.receive(bytes, 510);
  const result = w.finish(1999.99);
  assert.deepEqual(result, expected);
  assert.equal(w.abort(), undefined);
  const split = new GuardWait(identifier);
  assert.equal(split.beginRequest(121), true);
  for (let i = 0; i < bytes.length; i++) split.receive(bytes.subarray(i, i + 1), 510);
  assert.deepEqual(split.finish(1999.99), expected);
  const dispatch = new GuardWait(identifier);
  assert.equal(dispatch.beginRequest(121), true);
  dispatch.receive(bytes, 510);
  assert.deepEqual(dispatch.finishAction(1999.99), expected.kind === "hand-back" ? { kind: "run-full-hook" } : expected);
  assert.equal(dispatch.abortAction(), undefined);
  const c = plain.spawnSync(program, [identifier], { input: bytes, timeout: 5000 });
  assert.ifError(c.error);
  assert.equal(c.status, 0, c.stderr.toString());
  assert.equal(c.stderr.length, 0);
  if (expected.kind === "check-verdict") {
    const { reply, unverifiedWrites, sha256 } = expected.candidate;
    const out = Buffer.from(reply.stdout), err = Buffer.from(reply.stderr);
    const metadata = ["check-verdict\n" + Number(unverifiedWrites), reply.exitCode, out.length, err.length, sha256].join(" ");
    assert.deepEqual(c.stdout, Buffer.concat([Buffer.from(metadata + "\n"), out, err]));
    totals.checkVerdict++;
  } else if (expected.kind === "hand-back") {
    assert.equal(c.stdout.toString(), expected.answer.reason + "\n");
    totals.handBack++;
  } else {
    assert.equal(c.stdout.toString(), "refuse\n");
    totals.refuse++;
  }
}
const refuse = { kind: "refuse" };
const line = value => Buffer.from(JSON.stringify(value) + "\n");
for (const reason of [...declines, "CHANGED_DURING_DECISION"]) {
  const kind = reason === "CHANGED_DURING_DECISION" ? "withdraw" : "decline";
  const answer = { v: 2, kind, id, reason };
  const b = line(answer);
  compare(b, { kind: "hand-back", answer });
  for (const change of [{ v: 1 }, { id: "0".repeat(32) }, { kind: kind === "decline" ? "withdraw" : "decline" },
    { reason: "UNKNOWN" }, { extra: true }]) compare(line({ ...answer, ...change }), refuse);
  for (const other of [b.subarray(0, -1), Buffer.concat([b, b]), Buffer.concat([b, Buffer.from(" ")])]) compare(other, refuse);
}
compare(line({ fallback: "CLIENT_VERSION" }), refuse);
compare(Buffer.alloc(0), refuse);
compare(Buffer.from("\n"), refuse);
const handBack = line({ v: 2, kind: "decline", id, reason: "PROTECTIVE" });
compare(Buffer.concat([handBack.subarray(0, -1), Buffer.from("\r\n")]), refuse);
compare(Buffer.concat([handBack, Buffer.from("x")]), refuse);
const cases = JSON.parse(readFileSync(new URL("./step1b-verdict-vectors.json", import.meta.url), "utf8"));
assert.equal(cases.length, 34);
for (const { lineHex, decoded, id: expectedId } of cases) {
  const bytes = Buffer.from(lineHex, "hex");
  if (!decoded) compare(bytes, refuse, expectedId);
  else {
    const reply = { stdout: Buffer.from(decoded.stdoutHex, "hex").toString(),
      stderr: Buffer.from(decoded.stderrHex, "hex").toString(), exitCode: decoded.exitCode };
    compare(bytes, { kind: "check-verdict", candidate: {
      id: expectedId, verdictKind: decoded.verdictKind, reply, unverifiedWrites: decoded.writes, sha256: decoded.sha256,
    } }, expectedId);
  }
}
const empty = { stdout: "", stderr: "", exitCode: 0 };
const full = { ...empty, stderr: "X".repeat(65536 - Buffer.byteLength(JSON.stringify(empty))) };
// MR-539 addendum 17: the full-size line under each formatter name, with the digest bound to that name.
// The C reader prints no kind. Its digest column is the bound digest, which differs between the two names.
for (const kind of VERDICT_KINDS) for (const writes of [false, true]) {
  const bytes = verdictLine(id, kind, full, writes);
  compare(bytes, { kind: "check-verdict", candidate: { id, verdictKind: kind, reply: full, unverifiedWrites: writes, sha256: verdictSha256(kind, full) } });
  compare(Buffer.concat([bytes, Buffer.from(" ")]), refuse);
}
assert.equal(totals.handBack, 6);
assert.equal(totals.handBack + totals.checkVerdict + totals.refuse, 101);
console.log("H8: 101 complete and byte-at-a-time comparisons on Node " + process.versions.node, totals);
