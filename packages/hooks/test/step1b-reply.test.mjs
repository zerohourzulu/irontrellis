import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { replyBytes, replyBytesSha256, verdictSha256, VERDICT_KINDS, MAX_REPLY_BYTES, readReply, readVerdict, verdictLine } from "./support/step1b-reply.mjs";

const vectors = JSON.parse(readFileSync(new URL("./support/step1b-reply-vectors.json", import.meta.url), "utf8"));
test("v2 fixture includes the S43 denial and distinguishes final line feeds", () => {
  assert.equal(vectors.length, 9);
  assert.equal(new Set(vectors.map((v) => v.sha256)).size, vectors.length);
  // MR-539 addendum 17: each example also pins the two wire digests, one per formatter name. All 27 digests differ.
  assert.deepEqual(VERDICT_KINDS, ["replyTool", "replyError"]);
  for (const v of vectors) assert.deepEqual(Object.keys(v.verdictSha256), ["replyTool", "replyError"], v.label);
  assert.equal(new Set(vectors.flatMap((v) => [v.sha256, v.verdictSha256.replyTool, v.verdictSha256.replyError])).size, 27);
  assert.deepEqual(vectors.find((v) => v.label === "s43-deny").reply,
    { stdout: "", stderr: "\nIronTrellis · DENY: s43 guard verdict (FAKE_GUARD)\n", exitCode: 2 });
  assert.equal(vectors.find((v) => v.label === "no-final-lf").reply.stderr + "\n", vectors.find((v) => v.label === "final-lf").reply.stderr);
});
for (const {label, reply, utf8Hex, sha256, verdictSha256: pinned} of vectors) {
  test("v2 reply bytes and digest: " + label, () => {
    const { exitCode, stderr, stdout } = reply;
    assert.equal(replyBytes(reply).toString("hex"), utf8Hex);
    assert.equal(replyBytesSha256({exitCode, stderr, stdout}), sha256);
    // The wire digest names the formatter. Each kind has its own pinned digest, and its line reads back as that kind.
    for (const kind of VERDICT_KINDS) {
      assert.equal(verdictSha256(kind, {exitCode, stderr, stdout}), pinned[kind], kind);
      for (const writes of [false, true]) {
        const read = readVerdict(verdictLine(id, kind, reply, writes), id);
        assert.equal(read.verdictKind, kind);
        assert.deepEqual(read, { v: 2, kind: "verdict", id, verdictKind: kind, reply, writes, sha256: pinned[kind] });
      }
    }
  });
}
test("v2 rejects invalid reply fields without coercion or Unicode replacement", () => {
  const r = {stdout:"",stderr:"",exitCode:0};
  for (const other of [null, {}, { ...r, writes: false }, { ...r, stdout: null }, { ...r, stdout: "\ud800" },
    { ...r, stderr: "\udc00" }, ...["0", false, -0, -1, 3, 1.5].map((exitCode) => ({...r, exitCode}))]) {
    assert.throws(() => replyBytesSha256(other), TypeError);
    for (const kind of VERDICT_KINDS) assert.throws(() => verdictSha256(kind, other), TypeError);
  }
  // No default kind. A missing, unknown or misspelled formatter name gives no digest and no line.
  const kindError = { name: "TypeError", message: "verdict kind" };
  for (const kind of [undefined, null, "", "replytool", "ReplyTool", "replyOther", "tool", "blocking", 0, r]) {
    assert.throws(() => verdictSha256(kind, r), kindError);
    assert.throws(() => verdictLine(id, kind, r, false), kindError);
  }
});

const wire = JSON.parse(readFileSync(new URL("./support/step1b-wire-vectors.json", import.meta.url), "utf8"));
const id = "1".repeat(32);
const invalidReply = { name: "TypeError", message: "invalid v2 reply" };
const rejection = new Map([
  ["json", SyntaxError],
  ["utf8", { name: "TypeError", code: "ERR_ENCODING_INVALID_ENCODED_DATA" }],
  ["shape", invalidReply],
]);
test("v2 wire objects decode before hashing, rejecting malformed bytes and ambiguous fields", () => {
  assert.equal(wire.length, 125);
  assert.equal(new Set(wire.map((r) => r.label)).size, wire.length);
  const respelled = new Set();
  for (const row of wire) {
    const b = Buffer.from(row.wireHex, "hex");
    if (row.canonicalHex === null) {
      assert.ok(rejection.has(row.reject), "missing or unknown rejection class for " + row.label);
      assert.throws(() => readReply(b), rejection.get(row.reject), row.label);
      continue;
    }
    assert.equal(Object.hasOwn(row, "reject"), false, row.label);
    const decoded = readReply(b);
    assert.equal(Buffer.from(decoded.stdout).toString("hex"), row.stdoutHex, row.label);
    assert.equal(Buffer.from(decoded.stderr).toString("hex"), row.stderrHex, row.label);
    assert.equal(decoded.exitCode, row.exitCode, row.label);
    assert.equal(replyBytes(decoded).toString("hex"), row.canonicalHex, row.label);
    assert.equal(replyBytesSha256(decoded), row.sha256);
    const canonical = Buffer.from(row.canonicalHex, "hex");
    for (const kind of VERDICT_KINDS) {
      const head = Buffer.from('{"v":2,"kind":"verdict","id":"' + id + '","verdictKind":"' + kind + '","reply":');
      const tail = (sha256) => Buffer.from(',"writes":true,"sha256":"' + sha256 + '"}\n');
      const read = readVerdict(Buffer.concat([head, canonical, tail(verdictSha256(kind, decoded))]), id);
      assert.equal(read.verdictKind, kind, row.label);
      assert.deepEqual(read.reply, decoded, row.label);
      // The digest of the reply alone (the file's sha256) is not a wire digest.
      assert.throws(() => readVerdict(Buffer.concat([head, canonical, tail(row.sha256)]), id), invalidReply, row.label);
      // MR-539 addendum 19 M6: another spelling of the same reply is not the line, whatever digest it carries.
      if (row.wireHex !== row.canonicalHex) {
        respelled.add(row.label);
        assert.throws(() => readVerdict(Buffer.concat([head, b, tail(verdictSha256(kind, decoded))]), id), invalidReply, row.label);
      }
    }
  }
  assert.equal(respelled.size, 7);
  for (const { reply, utf8Hex } of vectors) assert.deepEqual(readReply(Buffer.from(utf8Hex, "hex")), reply);
});
test("v2 complete verdict bytes pin decoded streams independently of the digest", () => {
  const cases = JSON.parse(readFileSync(new URL("./support/step1b-verdict-vectors.json", import.meta.url), "utf8"));
  assert.equal(cases.length, 34);
  const kinds = {};
  assert.equal(new Set(cases.map(c => c.label)).size, cases.length);
  for (const { label, lineHex, id: expectedId, decoded } of cases) {
    const line = Buffer.from(lineHex, "hex");
    if (decoded === null) {
      assert.throws(() => readVerdict(line, expectedId), invalidReply, label);
      continue;
    }
    const { verdictKind, reply, writes, sha256 } = readVerdict(line, expectedId);
    assert.equal(verdictKind, decoded.verdictKind, label + ": the kind");
    kinds[verdictKind] = (kinds[verdictKind] ?? 0) + 1;
    assert.deepEqual({ verdictKind, writes, sha256, stdoutHex: Buffer.from(reply.stdout).toString("hex"),
      stderrHex: Buffer.from(reply.stderr).toString("hex"), exitCode: reply.exitCode }, decoded, label);
  }
  assert.deepEqual(kinds, { replyTool: 3, replyError: 1 });
  // The five kind rows and the respelled row, by name: one accepted as replyError, the others refused.
  assert.deepEqual(cases.filter(c => /^kind-|^two-stream-/.test(c.label)).map(c => [c.label, c.decoded?.verdictKind ?? null]), [
    ["two-stream-encoding", null], ["two-stream-canonical", "replyTool"], ["kind-replyError", "replyError"],
    ["kind-digest-of-other-kind", null], ["kind-reply-only-digest", null], ["kind-missing", null], ["kind-unknown", null]]);
});
test("v2 enforces the bound in encoded bytes and refuses invalid verdicts before output", () => {
  const base = { stdout: "", stderr: "", exitCode: 0 };
  const room = MAX_REPLY_BYTES - replyBytes(base).length;
  const escapedSlash = Buffer.from(JSON.stringify({ ...base, stdout: "a".repeat(room - 1) + "/" }).replace("/", "\\/"));
  assert.equal(escapedSlash.length, MAX_REPLY_BYTES + 1);
  assert.equal(replyBytes(JSON.parse(escapedSlash.toString())).length, MAX_REPLY_BYTES);
  assert.throws(() => readReply(escapedSlash), invalidReply);
  const exact = { ...base, stdout: "a".repeat(room - 4) + "🎋" };
  const over = { ...exact, stdout: exact.stdout + "b" };
  assert.equal(replyBytes(exact).length, 65536);
  for (const kind of VERDICT_KINDS) {
    assert.deepEqual(readVerdict(verdictLine(id, kind, exact, false), id).reply, exact);
    assert.throws(() => verdictLine(id, kind, over, false), invalidReply);
  }
  assert.throws(() => readReply(Buffer.from(JSON.stringify(over))), invalidReply);
  assert.throws(() => verdictLine(id, "replyTool", { ...base, stderr: "\uD800" }, true), { name: "TypeError", message: "reply stream" });
  const good = verdictLine(id, "replyTool", base, false);
  assert.equal(readVerdict(good, id).verdictKind, "replyTool");
  const text = good.toString();
  assert.throws(() => readVerdict(good, "2".repeat(32)), invalidReply);
  for (const other of [text.replace('"v":2', '"v":2.0'), text.replace('"reply":', '"id":"'+id+'","reply":'),
    text.replace('"writes":', '"extra":1,"writes":'), text.replace(verdictSha256("replyTool", base), "0".repeat(64)),
    // The kind: changed under its digest, bound to the other kind, the reply-only digest, missing, unknown, moved.
    text.replace('"verdictKind":"replyTool"', '"verdictKind":"replyError"'),
    text.replace(verdictSha256("replyTool", base), verdictSha256("replyError", base)),
    text.replace(verdictSha256("replyTool", base), replyBytesSha256(base)),
    text.replace('"verdictKind":"replyTool",', ""), text.replace('"verdictKind":"replyTool"', '"verdictKind":"replyOther"'),
    text.replace('"verdictKind":"replyTool",', "").replace(',"writes"', ',"verdictKind":"replyTool","writes"'),
    text.replace('"stdout":""', '"stdout":"x"'), text.slice(0,-1), text + " ", text + text, "\uFEFF" + text]) {
    assert.notEqual(other, text);
    assert.throws(() => readVerdict(Buffer.from(other), id), invalidReply);
  }
});
