/**
 * F1C: the shared line cases for the TypeScript and Python history readers (format 1 and legacy continuity-0.2 lines).
 * Each case is one store line with the previousHash and position it is read at, and the verdict both readers must give:
 * "accept", "duplicate key", "not in canonical form" (each refused with exactly that reason), or "refuse" (refused, for any
 * reason: the readers may name a different first defect). The cases are built from
 * genuine writer lines (respelled one way at a time) and from synthetic records whose record hash is computed here (the
 * line layer checks structure, chain, hash and form, never the event schema). `files` are whole histories for the
 * line-ending rule (all LF or all CRLF, as record 0) and for line 0, which is read once with duplicate names refused in
 * every format (format 2 included); expect {ok} or the {position, reason} of the record-layer refusal.
 * The committed copy is
 * fixtures/f1c/line-cases-v1.json; format1-line-form.test.mjs checks that this builder still produces it byte for byte,
 * and python/tests/test_history_line_form.py reads it.
 *   node --experimental-strip-types packages/core/test/support/f1c-line-cases.mjs --write
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const BS = String.fromCharCode(92);
const F1 = "irontrellis-event/1", LEGACY = "continuity-event/0.2";
const V1 = "irontrellis-portable-file-store/1", V02 = "continuity-portable-file-store/0.2";
export const CASES_PATH = fileURLToPath(new URL("../fixtures/f1c/line-cases-v1.json", import.meta.url));

export async function buildLineCases() {
  const store = await import("../../src/store.ts");
  const { hashCanonical } = await import("../../src/hash.ts");
  const read = (rel) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8").split("\n").filter((l) => l.length > 0);
  const cases = [];
  const add = (id, format, previousHash, position, line, expect, note) => cases.push({ id, format, previousHash, position, line, expect, ...(note === undefined ? {} : { note }) });
  const once = (text, from, to) => { const at = text.indexOf(from); if (at < 0 || text.indexOf(from, at + 1) >= 0) throw new Error("case builder: " + from + " must occur once"); return text.slice(0, at) + to + text.slice(at + from.length); };

  // ---- format 1: genuine lines of the d26 fixture (rc.2.3-era writer), line 2 is AGENT_CREATED (initialControlEpoch 1, timestamp 1006)
  const d26 = read("../../../mcp-gateway/test/fixtures/d26-snapshot-copy/ordinary/history.jsonl");
  const prev2 = JSON.parse(d26[1]).recordHash, L = d26[2];
  const f1 = (id, line, expect, note) => add("format1/" + id, F1, prev2, 2, line, expect, note);
  f1("genuine", L, "accept");
  f1("space-after-colons", L.replaceAll('":', '": '), "not in canonical form");
  f1("space-after-commas", L.replaceAll(',"', ', "'), "not in canonical form");
  f1("leading-space", " " + L, "not in canonical form");
  f1("trailing-spaces", L + "  ", "not in canonical form");
  f1("crlf", L + "\r", "accept", "one CR before the LF is the file's line ending, not part of the line (the file rows check uniformity)");
  f1("two-crs", L + "\r\r", "not in canonical form");
  f1("cr-inside-the-line", once(L, ',"previousHash"', ',\r"previousHash"'), "not in canonical form");
  f1("u-escape-of-a-plain-character", once(L, '"type":"AGENT_CREATED"', '"type":"' + BS + 'u0041GENT_CREATED"'), "not in canonical form");
  f1("escaped-slash", once(L, '"version":"irontrellis-portable-file-store/1"', '"version":"irontrellis-portable-file-store' + BS + '/1"'), "not in canonical form");
  f1("number-1.0", once(L, '"initialControlEpoch":1,', '"initialControlEpoch":1.0,'), "not in canonical form");
  f1("number-1e0", once(L, '"initialControlEpoch":1,', '"initialControlEpoch":1e0,'), "not in canonical form");
  f1("number-1.006e3", once(L, '"timestamp":1006,', '"timestamp":1.006e3,'), "not in canonical form");
  const rec = JSON.parse(L);
  const reverse = (v) => Array.isArray(v) ? v.map(reverse) : v !== null && typeof v === "object" ? Object.fromEntries(Object.keys(v).reverse().map((k) => [k, reverse(v[k])])) : v;
  f1("key-order-top", JSON.stringify({ previousHash: rec.previousHash, version: rec.version, event: rec.event, recordHash: rec.recordHash }), "not in canonical form");
  f1("key-order-event", once(L, JSON.stringify(rec.event), JSON.stringify({ type: rec.event.type, timestamp: rec.event.timestamp, id: rec.event.id, data: rec.event.data })), "not in canonical form");
  f1("key-order-data", once(L, JSON.stringify(rec.event.data), JSON.stringify(reverse(rec.event.data))), "not in canonical form");
  f1("duplicate-top-recordHash", once(L, '{"version"', '{"recordHash":"0x' + "de".repeat(32) + '","version"'), "duplicate key");
  f1("duplicate-event-type", once(L, '"event":{', '"event":{"type":"AUTHORITY_REVOKED",'), "duplicate key");
  f1("duplicate-data-controllerId", once(L, '"data":{', '"data":{"controllerId":"other",'), "duplicate key");
  f1("duplicate-data-initialControlEpoch", once(L, '"data":{', '"data":{"initialControlEpoch":9,'), "duplicate key");
  f1("duplicate-deep-controlAuthorization-keyId", once(L, '"controlAuthorization":{', '"controlAuthorization":{"keyId":"owner:9",'), "duplicate key");
  f1("duplicate-same-value", once(L, '"data":{', '"data":{"agentId":"agent:0",'), "duplicate key");
  f1("duplicate-after-a-respelled-number", once(once(L, '"timestamp":1006,', '"timestamp":1.006e3,'), '"type":"AGENT_CREATED"', '"type":"X","type":"AGENT_CREATED"'), "duplicate key");
  f1("duplicate-after-an-escaped-lone-surrogate", once(L, '"data":{', '"data":{"x":"' + BS + 'ud800","x":1,'), "duplicate key");
  f1("extra-member-top", once(L, '{"version"', '{"x":1,"version"'), "refuse");
  f1("extra-member-event", once(L, '"event":{', '"event":{"x":1,'), "refuse");
  f1("extra-member-data", once(L, '"data":{', '"data":{"x":1,'), "refuse");
  f1("timestamp-changed", once(L, '"timestamp":1006,', '"timestamp":1007,'), "refuse");
  f1("negative-zero", once(L, '"initialControlEpoch":1,', '"initialControlEpoch":-0,'), "refuse");

  // ---- format 1: synthetic records at position 0 (structure, hash and form only)
  const syn1 = (id, event, expect, respell) => {
    const recordHash = hashCanonical({ version: V1, previousHash: null, event }, "sha256");
    let line = store.format1LineV1(V1, null, event, recordHash);
    if (respell !== undefined) line = respell(line);
    add("format1/synthetic/" + id, F1, null, 0, line, expect);
  };
  const text = "a" + String.fromCharCode(10) + "b" + String.fromCharCode(9) + "c" + String.fromCharCode(1) + "d" + String.fromCharCode(8) + String.fromCharCode(12) + String.fromCharCode(13) + "e";
  syn1("c0-controls", { note: text }, "accept");
  syn1("c0-controls-as-u-escapes", { note: text }, "not in canonical form", (l) => once(l, BS + "n", BS + "u000a"));
  syn1("c0-control-uppercase-hex", { note: "x" + String.fromCharCode(31) }, "not in canonical form", (l) => once(l, BS + "u001f", BS + "u001F"));
  syn1("non-ascii-raw", { note: "caf" + String.fromCharCode(0xe9) + " " + String.fromCodePoint(0x1f600) + " " + String.fromCharCode(0x4e2d) }, "accept");
  syn1("non-ascii-escaped", { note: "caf" + String.fromCharCode(0xe9) }, "not in canonical form", (l) => once(l, String.fromCharCode(0xe9), BS + "u00e9"));
  syn1("astral-as-escaped-pair", { note: String.fromCodePoint(0x1f600) }, "not in canonical form", (l) => once(l, String.fromCodePoint(0x1f600), BS + "ud83d" + BS + "ude00"));
  syn1("u2028-raw", { note: "a" + String.fromCharCode(0x2028) + "b" }, "accept");
  syn1("u2028-escaped", { note: "a" + String.fromCharCode(0x2028) + "b" }, "not in canonical form", (l) => once(l, String.fromCharCode(0x2028), BS + "u2028"));
  syn1("del-raw", { note: "a" + String.fromCharCode(0x7f) + "b" }, "accept");
  syn1("quote-and-backslash", { note: 'say "hi" ' + BS + " ok" }, "accept");
  syn1("bigint-marker", { amount: 123456789012345678901234567890n }, "accept");
  syn1("bigint-marker-spaced", { amount: 5n }, "not in canonical form", (l) => once(l, '{"$continuity.bigint":"5"}', '{"$continuity.bigint": "5"}'));
  syn1("bigint-marker-leading-zero", { amount: 5n }, "refuse", (l) => once(l, '{"$continuity.bigint":"5"}', '{"$continuity.bigint":"05"}'));
  syn1("integer-like-keys", { map: { "10": 1, "2": 2, b: 3 } }, "accept");
  syn1("integer-like-keys-numeric-order", { map: { "10": 1, "2": 2, b: 3 } }, "not in canonical form", (l) => once(l, '{"10":1,"2":2,"b":3}', '{"2":2,"10":1,"b":3}'));
  syn1("nested-empty-containers", { a: [], b: {}, c: [[], [{}]], d: null, e: true, f: false, g: 0 }, "accept");
  syn1("duplicate-in-array-element", { list: [{ k: 1 }] }, "duplicate key", (l) => once(l, '[{"k":1}]', '[{"k":0,"k":1}]'));
  syn1("duplicate-at-depth-6", { a: { b: { c: { d: { e: 1 } } } } }, "duplicate key", (l) => once(l, '{"e":1}', '{"e":0,"e":1}'));
  // A lone surrogate: JSON.stringify writes it as an escape; the canonical layer refuses the string (never a canonical record).
  add("format1/synthetic/lone-surrogate-escaped", F1, null, 0, '{"version":"' + V1 + '","previousHash":null,"event":{"note":"' + BS + 'ud800"},"recordHash":"0x' + "00".repeat(32) + '"}', "refuse");

  // ---- legacy: a genuine line of the Continuity 0.2 reference fixture (AUTHORITY_REVOKED at position 24, ["number",24])
  const lg = read("../../../reference-0.2/tests/fixtures/handover-history.jsonl");
  const at = lg.findIndex((l) => l.includes('["number",24]'));
  const prevL = JSON.parse(lg[at - 1]).recordHash, G = lg[at];
  const l2 = (id, line, expect) => add("legacy/" + id, LEGACY, prevL, at, line, expect);
  l2("genuine", G, "accept");
  l2("space-after-colons", G.replaceAll('":', '": '), "not in canonical form");
  l2("space-after-commas", G.replaceAll(',[', ', ['), "not in canonical form");
  l2("trailing-spaces", G + "  ", "not in canonical form");
  l2("crlf", G + "\r", "accept");
  l2("two-crs", G + "\r\r", "not in canonical form");
  l2("u-escape-of-a-plain-character", once(G, '["type",["string","AUTHORITY_REVOKED"]]', '["type",["string","' + BS + 'u0041UTHORITY_REVOKED"]]'), "not in canonical form");
  l2("escaped-slash", once(G, '"version":"continuity-portable-file-store/0.2"', '"version":"continuity-portable-file-store' + BS + '/0.2"'), "not in canonical form");
  l2("number-24.0", once(G, '["number",24]', '["number",24.0]'), "not in canonical form");
  l2("number-24E+0", once(G, '["number",24]', '["number",24E+0]'), "not in canonical form");
  const grec = JSON.parse(G);
  l2("key-order-top", JSON.stringify({ previousHash: grec.previousHash, version: grec.version, event: grec.event, recordHash: grec.recordHash }), "not in canonical form");
  const swapped = structuredClone(grec.event); swapped[1].reverse();
  l2("tagged-entry-order", JSON.stringify({ version: grec.version, previousHash: grec.previousHash, event: swapped, recordHash: grec.recordHash }), "not in canonical form");
  l2("duplicate-top-recordHash", once(G, '{"version"', '{"recordHash":"0x' + "de".repeat(32) + '","version"'), "duplicate key");
  l2("duplicate-top-same-value", once(G, '{"version"', '{"version":"' + V02 + '","version"'), "duplicate key");
  l2("extra-member-top", once(G, '{"version"', '{"x":1,"version"'), "refuse");
  l2("number-changed", once(G, '["number",24]', '["number",23]'), "refuse");

  // ---- legacy: synthetic records at position 0
  const tag = (v) => v === null ? ["null"] : typeof v === "bigint" ? ["bigint", v.toString()] : Array.isArray(v) ? ["array", v.map(tag)] : typeof v === "object" ? ["object", Object.entries(v).map(([k, x]) => [k, tag(x)])] : [typeof v, v];
  const synL = (id, event, expect, respell) => {
    const recordHash = hashCanonical({ version: V02, previousHash: null, event }, "keccak256");
    let line = store.legacyLineV1(V02, null, event, recordHash);
    if (respell !== undefined) line = respell(line);
    add("legacy/synthetic/" + id, LEGACY, null, 0, line, expect);
  };
  synL("c0-controls", { note: text }, "accept");
  synL("c0-controls-as-u-escapes", { note: text }, "not in canonical form", (l) => once(l, BS + "n", BS + "u000a"));
  synL("non-ascii-raw", { note: "caf" + String.fromCharCode(0xe9) + " " + String.fromCodePoint(0x1f600) }, "accept");
  synL("non-ascii-escaped", { note: "caf" + String.fromCharCode(0xe9) }, "not in canonical form", (l) => once(l, String.fromCharCode(0xe9), BS + "u00e9"));
  synL("bigint", { amount: 123456789012345678901234567890n }, "accept");
  synL("integer-like-keys", { map: { "10": 1, "2": 2, b: 3 } }, "accept");
  synL("integer-like-keys-code-point-order", { map: { "10": 1, "2": 2, b: 3 } }, "refuse", (l) => once(l, '[["2",["number",2]],["10",["number",1]]', '[["10",["number",1]],["2",["number",2]]'));
  synL("code-point-order-past-u-e000", { map: { [String.fromCodePoint(0x1f600)]: 1, [String.fromCharCode(0xfffd)]: 2 } }, "accept");
  if (JSON.stringify(tag({})) !== '["object",[]]') throw new Error("case builder: tag");

  // ---- whole files: a legacy or format-1 history is all LF or all CRLF, as its record 0 is (refusal at the first other line)
  const files = [];
  const file = (id, format, lines, endings, expect) => files.push({ id, format, text: lines.map((l, i) => l + endings(i) + "\n").join(""), expect });
  const LF = () => "", CRLF = () => "\r";
  file("format1/all-lf", F1, d26, LF, { ok: true });
  file("format1/all-crlf", F1, d26, CRLF, { ok: true });
  file("format1/crlf-only-at-record-2", F1, d26, (i) => (i === 2 ? "\r" : ""), { position: 2, reason: "line ending differs from record 0" });
  file("format1/crlf-except-record-3", F1, d26, (i) => (i === 3 ? "" : "\r"), { position: 3, reason: "line ending differs from record 0" });
  file("format1/cr-cr-lf-at-record-1", F1, d26, (i) => (i === 1 ? "\r\r" : "\r"), { position: 1, reason: "not in canonical form" });
  file("format1/lone-cr-inside-record-1", F1, d26.map((l, i) => (i === 1 ? once(l, ',"previousHash"', ',\r"previousHash"') : l)), LF, { position: 1, reason: "not in canonical form" });
  file("legacy/all-crlf", LEGACY, lg, CRLF, { ok: true });
  file("legacy/crlf-only-at-record-5", LEGACY, lg, (i) => (i === 5 ? "\r" : ""), { position: 5, reason: "line ending differs from record 0" });
  file("legacy/lf-at-last-record", LEGACY, lg, (i) => (i === lg.length - 1 ? "" : "\r"), { position: lg.length - 1, reason: "line ending differs from record 0" });

  // ---- line 0 is read once, duplicate names refused first, in every format: the version named twice (either order), nested names
  const F2 = "irontrellis-event/2", V2 = "irontrellis-portable-file-store/2";
  const f2 = read("../../../../conformance/v2-regenerated/histories/capacity-v2.jsonl");
  const dupFirst = (l, v) => '{"version":"' + v + '",' + l.slice(1);
  const dupLast = (l, v) => l.slice(0, -1) + ',"version":"' + v + '"}';
  const with0 = (lines, l0) => [l0, ...lines.slice(1)];
  const dup0 = { position: 0, reason: "duplicate key" };
  file("format1/line0-version-twice-format2-first", F1, with0(d26, dupFirst(d26[0], V2)), LF, dup0);
  file("format1/line0-version-twice-format2-last", F1, with0(d26, dupLast(d26[0], V2)), LF, dup0);
  file("format1/line0-version-twice-legacy-first", F1, with0(d26, dupFirst(d26[0], V02)), LF, dup0);
  file("format1/line0-version-twice-legacy-last", F1, with0(d26, dupLast(d26[0], V02)), LF, dup0);
  file("format1/line0-version-twice-same-value", F1, with0(d26, dupFirst(d26[0], V1)), LF, dup0);
  file("format1/line0-duplicate-at-depth-4-domain", F1, with0(d26, once(d26[0], '"domain":{', '"domain":{"deploymentId":"other",')), LF, dup0);
  file("format1/line0-duplicate-at-depth-5-owner-key", F1, with0(d26, once(d26[0], '"ownerKeys":[{', '"ownerKeys":[{"keyId":"owner:9",')), LF, dup0);
  file("legacy/line0-version-twice-format1-first", LEGACY, with0(lg, dupFirst(lg[0], V1)), LF, dup0);
  file("legacy/line0-version-twice-format1-last", LEGACY, with0(lg, dupLast(lg[0], V1)), LF, dup0);
  file("format2/line0-version-twice-format1-first", F2, with0(f2, dupFirst(f2[0], V1)), LF, dup0);
  file("format2/line0-version-twice-format1-last", F2, with0(f2, dupLast(f2[0], V1)), LF, dup0);
  file("format2/line0-version-twice-legacy-last", F2, with0(f2, dupLast(f2[0], V02)), LF, dup0);
  file("format2/line0-duplicate-at-depth-4-domain", F2, with0(f2, once(f2[0], '"domain":{', '"domain":{"deploymentId":"other",')), LF, dup0);
  return { version: "f1c-line-cases/1", generatedBy: "packages/core/test/support/f1c-line-cases.mjs", cases, files };
}
export const casesText = (built) => JSON.stringify(built, null, 1) + "\n";

if (process.argv.includes("--write")) writeFileSync(CASES_PATH, casesText(await buildLineCases()));
