// compare-pack's tarball comparison fails closed: a difference in a link target is a difference; a path that occurs
// twice, a malformed header (checksum, magic, numeric field), truncated data, a bad PAX record, an unsupported entry
// type or PAX key, and a missing or dirty end of archive are errors (exit 2), never a match.
//   node --test scripts/compare-pack.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { compareTarballs, readTar, TarFormatError } from "./compare-pack.mjs";

const SCRIPT = fileURLToPath(new URL("./compare-pack.mjs", import.meta.url));

/** One ustar header (checksum filled in unless `checksum` is given); `fields` overrides any field by offset. */
function header({ path, size = 0, type = "0", linkname = "", mode = "0000644", mtime = "00000000000", magic = "ustar\u000000", checksum, fields = [] }) {
  const h = Buffer.alloc(512);
  const put = (value, offset, length) => h.write(value, offset, length, "latin1");
  put(path, 0, 100); put(`${mode}\0`, 100, 8); put("0000000\0", 108, 8); put("0000000\0", 116, 8);
  put(`${size.toString(8).padStart(11, "0")}\0`, 124, 12); put(`${mtime}\0`, 136, 12);
  put("        ", 148, 8); put(type, 156, 1); put(linkname, 157, 100); put(magic, 257, 8);
  for (const [offset, value] of fields) put(value, offset, value.length);
  const sum = checksum ?? h.reduce((s, b) => s + b, 0);
  put(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8);
  return h;
}
const pad = (data) => Buffer.alloc((512 - (data.length % 512)) % 512);
const file = (path, text, extra = {}) => { const data = Buffer.from(text); return [header({ path, size: data.length, ...extra }), data, pad(data)]; };
const link = (path, target, type = "2") => [header({ path, type, linkname: target })];
const paxRecord = (key, value) => { const body = ` ${key}=${value}\n`; let n = body.length + 1; while (`${n}${body}`.length !== n) n += 1; return `${n}${body}`; };
const pax = (records) => { const data = Buffer.from(records); return [header({ path: "PaxHeader", size: data.length, type: "x" }), data, pad(data)]; };
const END = Buffer.alloc(1024);
const tar = (...parts) => Buffer.concat([...parts.flat(), END]);
const tgz = (...parts) => gzipSync(tar(...parts));
const PJ = () => file("package/package.json", '{"name":"x","version":"1.0.0"}\n');

const formatError = (pattern) => (e) => e instanceof TarFormatError && pattern.test(e.message);

test("controls: identical archives match; a content difference, a mode difference and a PAX long path are read", () => {
  const a = tgz(PJ(), file("package/index.js", "x\n"));
  assert.deepEqual(compareTarballs(a, a).differences, []);
  assert.match(compareTarballs(a, tgz(PJ(), file("package/index.js", "y\n"))).differences.join("\n"), /package\/index\.js: content differs/);
  assert.match(compareTarballs(a, tgz(PJ(), file("package/index.js", "x\n", { mode: "0000755" }))).differences.join("\n"), /tar header mode/);
  const long = `package/${"d/".repeat(60)}f.js`;
  const entries = readTar(tar(pax(paxRecord("path", long) + paxRecord("mtime", "1700000000.5")), file("ignored-name", "z")));
  assert.deepEqual([entries[0].path, entries[0].mtime], [long, "1700000000.5"]);
});

test("a symbolic or hard link whose only difference is its target is a difference", () => {
  for (const type of ["2", "1"]) {
    const a = tgz(PJ(), link("package/entry-link", "safe-target", type));
    const b = tgz(PJ(), link("package/entry-link", "different-target", type));
    const { differences } = compareTarballs(a, b);
    assert.ok(differences.some((d) => /package\/entry-link: tar header linkpath "safe-target" != "different-target"/.test(d)), `type ${type}: ${differences}`);
  }
  // A PAX linkpath overrides the header's field, and is compared too.
  const viaPax = tgz(PJ(), pax(paxRecord("linkpath", "elsewhere")), link("package/entry-link", "safe-target"));
  assert.ok(compareTarballs(tgz(PJ(), link("package/entry-link", "safe-target")), viaPax).differences.some((d) => /linkpath "safe-target" != "elsewhere"/.test(d)));
});

test("a path that occurs twice (package.json or a payload file) is refused, in either tarball", () => {
  const good = tgz(PJ(), file("package/index.js", "x\n"));
  for (const dup of [tgz(PJ(), PJ(), file("package/index.js", "x\n")), tgz(PJ(), file("package/index.js", "evil\n"), file("package/index.js", "x\n"))]) {
    assert.throws(() => compareTarballs(good, dup), formatError(/published tarball holds a path more than once/));
    assert.throws(() => compareTarballs(dup, good), formatError(/local pack holds a path more than once/));
  }
});

test("malformed tar is refused: checksum, magic, a non-octal number, base-256, truncated data, unaligned length", () => {
  const ok = file("package/a.js", "x");
  assert.throws(() => readTar(tar([header({ path: "package/a.js", size: 1, checksum: 1 }), Buffer.from("x"), pad(Buffer.from("x"))])), formatError(/checksum/));
  assert.throws(() => readTar(tar([header({ path: "package/a.js", magic: "notustar" })])), formatError(/not a ustar or GNU tar header/));
  assert.throws(() => readTar(tar([header({ path: "package/a.js", fields: [[124, "9zz0000000\0"]] })])), formatError(/size: .* is not an octal number/));
  assert.throws(() => readTar(tar([header({ path: "package/a.js", fields: [[124, "\x80\0\0\0\0\0\0\0\0\0\0\x01"]] })])), formatError(/base-256/));
  const truncated = Buffer.concat([header({ path: "package/a.js", size: 4096 }), Buffer.alloc(512)]);
  assert.throws(() => readTar(truncated), formatError(/run past the end of the stream/));
  assert.throws(() => readTar(Buffer.concat([tar(ok), Buffer.from("x")])), formatError(/not a whole number of 512-byte blocks/));
  // The CLI turns a malformed tarball into an error (exit 2), not a match.
  const dir = mkdtempSync(join(tmpdir(), "compare-pack-cli-"));
  try {
    writeFileSync(join(dir, "a.tgz"), tgz(PJ())); writeFileSync(join(dir, "bad.tgz"), gzipSync(truncated)); writeFileSync(join(dir, "not-gzip.tgz"), "plain");
    for (const other of ["bad.tgz", "not-gzip.tgz"]) {
      const r = spawnSync(process.execPath, [SCRIPT, "--local", join(dir, "a.tgz"), "--published", join(dir, other)], { encoding: "utf8" });
      assert.equal(r.status, 2, `${other}: ${r.stdout}${r.stderr}`);
      assert.match(r.stdout, /^ERROR /);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("bad PAX extended headers are refused: a wrong record length, a record without key=value, an unsupported key, a bad number", () => {
  const entry = file("package/a.js", "x");
  assert.throws(() => readTar(tar(pax("99 path=package/a.js\n"), entry)), formatError(/does not end at its newline/));
  assert.throws(() => readTar(tar(pax("x path=package/a.js\n"), entry)), formatError(/without a valid length/));
  assert.throws(() => readTar(tar(pax("11 novalue\n"), entry)), formatError(/without key=value/)); // 11 bytes, no "="
  assert.throws(() => readTar(tar(pax(paxRecord("SCHILY.xattr.user.x", "1")), entry)), formatError(/PAX key "SCHILY\.xattr\.user\.x" is not supported/));
  assert.throws(() => readTar(tar(pax(paxRecord("uid", "-1")), entry)), formatError(/PAX uid: .* is not a whole number/));
  assert.throws(() => readTar(tar(pax(paxRecord("size", "999999")), entry)), formatError(/PAX size\) run past the end/));
});

test("unsupported entry types and a broken end of archive are refused", () => {
  for (const type of ["3", "4", "6", "7", "S", "V", "g"]) assert.throws(() => readTar(tar([header({ path: "package/dev", type })])), formatError(/is not supported/), `type ${type}`);
  const entry = file("package/a.js", "x");
  assert.throws(() => readTar(Buffer.concat(entry)), formatError(/ends without the two zero blocks/));
  assert.throws(() => readTar(Buffer.concat([...entry, Buffer.alloc(512), header({ path: "package/b.js" })])), formatError(/a zero block not followed by a second one/));
  assert.throws(() => readTar(Buffer.concat([...entry, END, header({ path: "package/hidden.js" })])), formatError(/data after the end of the archive/));
  assert.throws(() => readTar(tar(pax(paxRecord("path", "package/x.js")))), formatError(/an extended header with no entry after it/));
  assert.throws(() => readTar(tar(link("package/l", ""))), formatError(/without a target/));
  // Zero padding after the end (tar's blocking factor) is fine.
  assert.equal(readTar(Buffer.concat([tar(entry), Buffer.alloc(8192)])).length, 1);
});

test("PAX numbers are compared exactly: an id beyond 2^53 is refused, and times differing past a Number's precision differ", () => {
  const entry = file("package/a.js", "x");
  // Two uids that round to the same Number (2^53 + 1 and 2^53 + 2): refused, never a match.
  for (const uid of ["9007199254740993", "9007199254740994", "99999999999999999999"]) {
    assert.throws(() => readTar(tar(pax(paxRecord("uid", uid)), entry)), formatError(/PAX uid: \d+ is beyond the exact integer range/), uid);
  }
  assert.throws(() => readTar(tar(pax(paxRecord("size", "9007199254740993")), entry)), formatError(/beyond the exact integer range/));
  // mtimes equal as Numbers but not as written: a difference.
  const a = tgz(PJ(), pax(paxRecord("mtime", "1700000000.1234567891")), file("package/a.js", "x"));
  const b = tgz(PJ(), pax(paxRecord("mtime", "1700000000.1234567892")), file("package/a.js", "x"));
  assert.equal(Number("1700000000.1234567891"), Number("1700000000.1234567892"), "the control: Number rounds them equal");
  assert.ok(compareTarballs(a, b).differences.some((d) => /package\/a\.js: tar header mtime/.test(d)), "compared exactly");
  // The largest exact uid still reads.
  assert.equal(readTar(tar(pax(paxRecord("uid", String(Number.MAX_SAFE_INTEGER))), entry))[0].uid, Number.MAX_SAFE_INTEGER);
});
