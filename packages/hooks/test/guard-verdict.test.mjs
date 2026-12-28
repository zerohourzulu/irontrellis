// The v2 byte codec alone. No sockets, clients, guard, host delivery or recording.
// MR-539 addendum 17: the line names the formatter (verdictKind) and the digest covers {"verdictKind","reply"}.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { encodeVerdict, decodeVerdict, VERDICT_LINE_LIMIT } from "../dist/guard-verdict.js";
import { verdictLine, verdictSha256, replyBytesSha256, VERDICT_KINDS } from "./support/step1b-reply.mjs";

function vectors(name, count) {
  const cases = JSON.parse(readFileSync(new URL("./support/step1b-" + name + "-vectors.json", import.meta.url), "utf8"));
  assert.equal(cases.length, count);
  assert.equal(new Set(cases.map(r => r.label)).size, count);
  return cases;
}
const id = "0123456789abcdef".repeat(2);
const hex = bytes => Buffer.from(bytes, "hex");
const other = kind => kind === "replyTool" ? "replyError" : "replyTool";
// The digest over raw bytes as they would stand in the bound object, for any text in the kind position.
const boundRaw = (kind, raw) => createHash("sha256").update('{"verdictKind":"' + kind + '","reply":').update(raw).update("}").digest("hex");
function rawLine(raw, kind, writes, sha256) {
  return Buffer.concat([Buffer.from('{"v":2,"kind":"verdict","id":"' + id + '","verdictKind":"' + kind + '","reply":'), raw,
    Buffer.from(',"writes":' + writes + ',"sha256":"' + sha256 + '"}\n')]);
}

test("v2 codec: the two formatter names and no other", () => {
  assert.deepEqual(VERDICT_KINDS, ["replyTool", "replyError"]);
});

test("v2 codec: exact line and host bytes for the original and compact examples", () => {
  const rows = [
    // Each original example under both kinds, with the digest pinned for each.
    ...vectors("reply", 9).flatMap(({ label, reply, verdictSha256: pinned }) => VERDICT_KINDS.map(kind => ({ label, kind, reply, sha256: pinned[kind] }))),
    // Each compact form under the one kind its form is sent with.
    ...vectors("compact", 6).map(({ label, form, verdictKind, reply, sha256 }) => {
      assert.equal(verdictKind, { tool: "replyTool", blocking: "replyError" }[form], label + ": the kind of this form");
      return { label, kind: verdictKind, reply, sha256 };
    }),
  ];
  assert.equal(rows.length, 24);
  for (const { label, kind, reply, sha256 } of rows) {
    assert.match(sha256, /^[0-9a-f]{64}$/, label);
    for (const writes of [false, true]) {
      const line = encodeVerdict(id, kind, reply, writes);
      assert.deepEqual(line, verdictLine(id, kind, reply, writes), label + " " + kind);
      const decoded = decodeVerdict(line, id);
      assert.equal(decoded.verdictKind, kind, label + ": the decoded kind");
      assert.equal(decoded.sha256, sha256, label + ": the digest bound to " + kind);
      assert.deepEqual(decoded, { id, verdictKind: kind, reply, unverifiedWrites: writes, sha256 }, label);
      // The same reply under the other name is another line with another digest. Neither digest serves the other line.
      const twin = decodeVerdict(encodeVerdict(id, other(kind), reply, writes), id);
      assert.equal(twin.verdictKind, other(kind), label);
      assert.notEqual(twin.sha256, sha256, label);
      const raw = Buffer.from(JSON.stringify(reply));
      assert.deepEqual(decodeVerdict(rawLine(raw, kind, writes, sha256), id), decoded, label);
      assert.equal(decodeVerdict(rawLine(raw, other(kind), writes, sha256), id), undefined, label + ": kind changed under the digest");
      assert.equal(decodeVerdict(rawLine(raw, kind, writes, twin.sha256), id), undefined, label + ": digest bound to the other kind");
      assert.equal(decodeVerdict(rawLine(raw, kind, writes, replyBytesSha256(reply)), id), undefined, label + ": digest of the reply alone");
    }
  }
});

test("v2 codec: complete lines keep their own ID, intent, stream bytes and digest", () => {
  const kinds = {};
  for (const { label, id: expected, lineHex, decoded } of vectors("verdict", 34)) {
    const actual = decodeVerdict(hex(lineHex), expected);
    if (decoded === null) {
      assert.equal(actual, undefined, label);
      continue;
    }
    assert.equal(actual.id, expected, label);
    assert.equal(actual.verdictKind, decoded.verdictKind, label + ": the kind");
    kinds[actual.verdictKind] = (kinds[actual.verdictKind] ?? 0) + 1;
    assert.deepEqual({ verdictKind: actual.verdictKind, writes: actual.unverifiedWrites, sha256: actual.sha256, stdoutHex: Buffer.from(actual.reply.stdout).toString("hex"),
      stderrHex: Buffer.from(actual.reply.stderr).toString("hex"), exitCode: actual.reply.exitCode }, decoded, label);
  }
  assert.deepEqual(kinds, { replyTool: 3, replyError: 1 });
});

test("v2 codec: an unchanged digest leaves the recording flag unverified", () => {
  const reply = { stdout: "", stderr: "denied", exitCode: 2 };
  const raw = Buffer.from(JSON.stringify(reply));
  for (const kind of VERDICT_KINDS) {
    const sha256 = verdictSha256(kind, reply);
    for (const flag of [false, true]) {
      const decoded = decodeVerdict(rawLine(raw, kind, flag, sha256), id);
      assert.deepEqual(decoded, { id, verdictKind: kind, reply, unverifiedWrites: flag, sha256 });
      assert.equal(Object.hasOwn(decoded, "writes"), false);
    }
  }
});

// Give malformed examples the bound digest of their raw bytes and, where possible, of
// their normalized values. A permanently wrong digest could conceal a permissive decoder.
function rejectedDigests(raw, kind) {
  const options = new Set([boundRaw(kind, raw)]);
  try {
    const text = raw.toString("utf8").replace(/^\uFEFF/, "").replace(/[\x00-\x1f]/g, c => JSON.stringify(c).slice(1, -1));
    const { stdout, stderr, exitCode } = JSON.parse(text);
    for (const r of [{ stdout, stderr, exitCode },
      { stdout: stdout.toWellFormed(), stderr: stderr.toWellFormed(), exitCode: Number(exitCode) }])
      options.add(boundRaw(kind, JSON.stringify(r)));
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  return options;
}

// MR-539 addendum 19 M6 (the Coordinator's ruling of 20261217T234726Z): the client compares the raw line byte for byte
// with its own canonical re-encoding. Before it, an alternative escape was accepted under the canonical digest.
test("v2 codec: only the canonical spelling of a reply is a line, and another escape is refused under every digest (addendum 19 M6)", () => {
  const seen = { rejected: 0, canonical: 0, respelled: 0 };
  for (const row of vectors("wire", 125)) {
    const raw = hex(row.wireHex);
    if (row.canonicalHex === null) seen.rejected++;
    else if (row.canonicalHex === row.wireHex) seen.canonical++;
    else seen.respelled++;
    for (const kind of VERDICT_KINDS) for (const writes of [false, true]) {
      if (row.canonicalHex === null) {
        for (const hash of rejectedDigests(raw, kind)) assert.equal(decodeVerdict(rawLine(raw, kind, writes, hash), id), undefined, row.label);
        continue;
      }
      // The wire file pins the digest of the canonical reply bytes. The line carries the digest bound to its kind.
      const canonical = hex(row.canonicalHex);
      assert.equal(createHash("sha256").update(canonical).digest("hex"), row.sha256, row.label);
      const sha256 = boundRaw(kind, canonical);
      const reply = { stdout: hex(row.stdoutHex).toString(), stderr: hex(row.stderrHex).toString(), exitCode: row.exitCode };
      // The canonical spelling of this reply is the line, whichever spelling the row has.
      const decoded = decodeVerdict(rawLine(canonical, kind, writes, sha256), id);
      assert.equal(decoded.verdictKind, kind, row.label);
      assert.deepEqual(decoded, { id, verdictKind: kind, reply, unverifiedWrites: writes, sha256 }, row.label);
      assert.deepEqual(encodeVerdict(id, kind, reply, writes), rawLine(canonical, kind, writes, sha256), row.label);
      assert.equal(decodeVerdict(rawLine(canonical, kind, writes, row.sha256), id), undefined, row.label + ": digest of the reply alone");
      assert.equal(decodeVerdict(rawLine(canonical, kind, writes, boundRaw(other(kind), canonical)), id), undefined, row.label + ": other kind's digest");
      if (row.canonicalHex === row.wireHex) continue;
      // Another spelling of the same reply: refused with the canonical digest and with the digest of its own bytes.
      for (const hash of [sha256, boundRaw(kind, raw)])
        assert.equal(decodeVerdict(rawLine(raw, kind, writes, hash), id), undefined, row.label + ": not the canonical spelling");
    }
  }
  assert.deepEqual(seen, { rejected: 113, canonical: 5, respelled: 7 });
});

test("v2 codec: both widths obey the byte limit, including an escape that shrinks on decoding", () => {
  // The limit is the longest line: the longer name (replyError) with writes false.
  assert.equal(VERDICT_LINE_LIMIT, 65728);
  const widths = { replyTool: [65727, 65726], replyError: [65728, 65727] };
  const base = { stdout: "", stderr: "", exitCode: 0 };
  const room = 65536 - Buffer.byteLength(JSON.stringify(base));
  const exact = { ...base, stdout: "a".repeat(room - 5) + "🎋/" };
  for (const kind of VERDICT_KINDS) for (const writes of [false, true]) {
    const line = encodeVerdict(id, kind, exact, writes);
    assert.equal(line.length, widths[kind][Number(writes)], kind + " " + writes);
    const decoded = decodeVerdict(line, id);
    assert.equal(decoded.verdictKind, kind);
    assert.deepEqual(decoded.reply, exact);
    const larger = Buffer.from(JSON.stringify(exact).replace("/", "\\/"));
    assert.equal(larger.length, 65537);
    assert.equal(decodeVerdict(rawLine(larger, kind, writes, verdictSha256(kind, exact)), id), undefined);
    assert.equal(encodeVerdict(id, kind, { ...exact, stdout: exact.stdout + "b" }, writes), undefined);
  }
});

test("v2 codec: no coercion, extra fields or replacement of an unpaired surrogate", () => {
  const base = { stdout: "", stderr: "", exitCode: 0 };
  for (const kind of VERDICT_KINDS) {
    for (const bad of [null, {}, { ...base, extra: 1 }, { ...base, stderr: "\ud800" }, { ...base, stdout: "\udfff" },
      { ...base, stdout: null }, ...[false, -0, 1.5, 3, "0"].map(exitCode => ({ ...base, exitCode }))])
      assert.equal(encodeVerdict(id, kind, bad, true), undefined);
    assert.equal(encodeVerdict(id, kind, base, 1), undefined);
    const line = encodeVerdict(id, kind, base, false);
    assert.equal(decodeVerdict(line, id).verdictKind, kind);
    for (const bad of [id.toUpperCase(), id + "\n", id.slice(1), null]) {
      assert.equal(encodeVerdict(bad, kind, base, false), undefined);
      assert.equal(decodeVerdict(line, bad), undefined);
    }
    assert.equal(decodeVerdict(line, "0".repeat(32)), undefined);
    assert.equal(decodeVerdict(Buffer.concat([line, line]), id), undefined);
    for (let i = 0; i < line.length; i++) assert.equal(decodeVerdict(line.subarray(0, i), id), undefined);
  }
});

test("v2 codec: only the two exact formatter names encode or decode", () => {
  const base = { stdout: "", stderr: "", exitCode: 0 };
  const raw = Buffer.from(JSON.stringify(base));
  assert.ok(encodeVerdict(id, "replyTool", base, false));
  for (const bad of [undefined, null, "", "replytool", "ReplyTool", "replyTool ", "replyOther", "tool", "blocking", 0, true, ["replyTool"], { kind: "replyTool" }])
    assert.equal(encodeVerdict(id, bad, base, false), undefined, String(bad));
  // The old three-argument call (the reply in the kind position) encodes nothing.
  assert.equal(encodeVerdict(id, base, false), undefined);
  for (const name of ["replytool", "ReplyTool", "replyTool ", "replyOther", "reply", ""])
    for (const writes of [false, true])
      assert.equal(decodeVerdict(rawLine(raw, name, writes, boundRaw(name, raw)), id), undefined, JSON.stringify(name));
  // The line before addendum 17: no verdictKind, the digest of the reply alone.
  const before = Buffer.concat([Buffer.from('{"v":2,"kind":"verdict","id":"' + id + '","reply":'), raw,
    Buffer.from(',"writes":false,"sha256":"' + replyBytesSha256(base) + '"}\n')]);
  assert.equal(decodeVerdict(before, id), undefined);
  // The kind after the reply, or twice, is not the line either.
  const good = verdictLine(id, "replyTool", base, false).toString();
  assert.ok(decodeVerdict(Buffer.from(good), id));
  // An escaped spelling of the name or of its key is not the line (MR-539 addendum 19 M7).
  const escapes = [good.replace('"verdictKind":"replyTool"', '"verdictKind":"\\u0072eplyTool"'),
    good.replace('"verdictKind":"replyTool"', '"\\u0076erdictKind":"replyTool"'),
    good.replace('"verdictKind":"replyTool"', '"verdictKind":"reply\\u0054ool"')];
  for (const moved of [...escapes, good.replace('"verdictKind":"replyTool","reply":' + raw, '"reply":' + raw + ',"verdictKind":"replyTool"'),
    good.replace('"verdictKind":"replyTool",', '"verdictKind":"replyTool","verdictKind":"replyTool",'),
    good.replace('"verdictKind":"replyTool",', '"verdictKind":"replyError","verdictKind":"replyTool",')]) {
    assert.notEqual(moved, good);
    assert.equal(decodeVerdict(Buffer.from(moved), id), undefined);
  }
});
