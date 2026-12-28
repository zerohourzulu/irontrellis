/**
 * Source files, and single functions, that are held as copies. A fix to one copy must reach the others, so this test compares
 * them. To change one, change every copy in its row. refusal-shape.ts has its own test (scripts/refusal-shape-parity.test.mjs).
 * A copy is compared here when a difference could change a decision, a hash or what is recorded.
 */
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { parseStrictJson as plainParser } from "../../managed-agents/src/strict-json.mjs";
import { parseStrictJson as typedParser } from "../../mcp-evidence/src/strict-json.ts";

const read = (path) => readFileSync(new URL("../../../" + path, import.meta.url), "utf8");
const COPIES = [
  ["packages/managed-agents/src/strict-json.mjs", "packages/remote-tools/strict-json.mjs", "integrations/protected-evidence-mcp/strict-json.mjs"],
  ["packages/mcp-evidence/src/guard.ts", "packages/mcp-gateway/src/guard.ts"],
  ["packages/witness/src/cause-token.ts", "packages/hooks/src/cause-token.ts"],
  ["packages/core/src/seam-read.ts", "packages/cli/src/seam-read.ts"],
];

for (const [first, ...others] of COPIES) {
  test("copies of " + first + " are the same file", () => {
    const text = read(first);
    assert.ok(text.length > 400, first + " has content");
    for (const other of others) assert.equal(read(other), text, other + " differs from " + first);
  });
}

/** The one top-level function of this name in a file, without "export" and without its whole-line comments. */
function functionText(path, name) {
  const lines = read(path).split("\n");
  const starts = lines.flatMap((l, i) => /^(?:export )?function (\w+)/.exec(l)?.[1] === name ? [i] : []);
  assert.equal(starts.length, 1, path + ": one top-level function " + name);
  const end = lines.indexOf("}", starts[0]);
  assert.ok(end > starts[0] + 1, path + ": " + name + " has a body");
  return lines.slice(starts[0], end + 1).filter((l) => !l.trimStart().startsWith("//")).join("\n").replace(/^export /, "");
}
/** Copies of one function, the first against the others. */
const FUNCTIONS = [
  // Which duties count as outstanding, in Core's facts and in the gateway's.
  ["summarizeDutiesInReads", "packages/core/src/history-facts-duty-summary.ts", "packages/mcp-gateway/src/inspect-duty-summary.ts"],
  // How a decoded or copied value gets a field such as __proto__: the value is then checked, hashed and recorded.
  ["assignable", "packages/core/src/canonical.ts", "packages/core/src/input.ts", "packages/mcp-gateway/src/data.ts"],
  ["defineField", "packages/core/src/canonical.ts", "packages/core/src/input.ts", "packages/mcp-gateway/src/data.ts"],
];

for (const [name, first, ...others] of FUNCTIONS) {
  test("copies of the function " + name + " are the same", () => {
    for (const other of others) assert.equal(functionText(other, name), functionText(first, name), name + " in " + other + " differs from " + first);
  });
}

// ownSeam decides whether a test switch counts: only a plain value on the object itself does. Every copy in the packages' sources
// is found and compared; only the name of its one local constant may differ.
const SEAM_FIRST = "packages/core/src/seam-read.ts";
const SEAM_GATEWAY = "packages/mcp-gateway/src/cli.ts";
const seamText = (path) => {
  const text = functionText(path, "ownSeam"), local = /^ {2}const (\w+) = Object\.getOwnPropertyDescriptor\(seams, key\);$/m.exec(text)?.[1];
  assert.ok(local !== undefined, path + ": ownSeam reads the own descriptor first");
  return text.replace(new RegExp("\\b" + local + "\\b", "g"), "descriptor");
};

test("copies of ownSeam are the same", () => {
  const root = new URL("../../../", import.meta.url);
  const files = readdirSync(new URL("packages/", root)).map((p) => "packages/" + p + "/src").filter((d) => existsSync(new URL(d, root)))
    .flatMap((d) => readdirSync(new URL(d, root), { recursive: true }).map((f) => d + "/" + f.replaceAll("\\", "/")))
    .filter((f) => f.endsWith(".ts") && /^(?:export )?function ownSeam\b/m.test(read(f)));
  assert.ok(files.includes(SEAM_FIRST) && files.includes(SEAM_GATEWAY) && files.length > 2, "the copies were found: " + files.join(", "));
  const first = seamText(SEAM_FIRST);
  assert.equal(first.split("\n").length, 4, "a first line, two statements and the end");
  for (const file of files) assert.equal(seamText(file), first, "ownSeam in " + file + " differs from " + SEAM_FIRST);
});

// The gateway's parser is the evidence server's parser plus the count of the memory it holds: one import, and one step between
// reading the text and checking it. Without those two parts the files are the same.
const COUNT_IMPORT = "import {borrowCommandBuffers,borrowCommandText} from './command-buffer-accounting.ts';\n";
const COUNT_STEP = [
  "  const releaseInput=borrowCommandBuffers([bytes]);",
  "  try {",
  "    const releaseText=borrowCommandText(source);",
  "    try { return parseStrictSource(source,maxDepth,maxNodes); } finally { releaseText(); }",
  "  } finally { releaseInput(); }",
  "}",
  "/** Decoded input text remains live throughout validation and final object parsing. */",
  "function parseStrictSource(source:string,maxDepth:number,maxNodes:number):unknown {",
  "",
].join("\n");

test("the gateway's strict-json.ts is the evidence server's, apart from its memory count", () => {
  let gateway = read("packages/mcp-gateway/src/strict-json.ts");
  for (const part of [COUNT_IMPORT, COUNT_STEP]) {
    assert.equal(gateway.split(part).length, 2, "the memory count is there once: " + part.split("\n")[0]);
    gateway = gateway.replace(part, () => "");
  }
  assert.equal(gateway, read("packages/mcp-evidence/src/strict-json.ts"));
});

// The JavaScript and the TypeScript parser are written differently, so they are compared by their answers.
const bytes = (text) => new TextEncoder().encode(text);
const nested = (depth) => bytes("[".repeat(depth) + "]".repeat(depth));
const list = (length) => bytes("[" + Array(length).fill("0").join(",") + "]");
const LIMIT = 2 * 1024 * 1024;
/** The six-character JSON escape of a UTF-16 code unit. */
const escape = (unit) => "\\" + "u" + unit.toString(16).padStart(4, "0");
const REFUSED = [
  ["a repeated key", bytes('{"a":1,"a":2}'), {}, "DUPLICATE_KEY"], ["a repeated key, once escaped", bytes('{"a":1,"' + escape(0x61) + '":2}'), {}, "DUPLICATE_KEY"],
  ["a repeated key further in", bytes('[{"b":{"a":1,"a":1}}]'), {}, "DUPLICATE_KEY"], ["bytes that are not UTF-8", Uint8Array.of(0x22, 0xff, 0x22), {}, "INVALID_UTF8"],
  ["a byte order mark", Uint8Array.of(0xef, 0xbb, 0xbf, 0x7b, 0x7d), {}, "INVALID_JSON"], ["no text", bytes(""), {}, "INVALID_JSON"], ["two values", bytes("1 2"), {}, "INVALID_JSON"],
  ["a leading zero", bytes("01"), {}, "INVALID_JSON"], ["a comma before ]", bytes("[1,]"), {}, "INVALID_JSON"], ["a comma before }", bytes('{"a":1,}'), {}, "INVALID_JSON"],
  ["an unknown escape", bytes('"\\x"'), {}, "INVALID_JSON"], ["a short escape", bytes('"' + escape(0x12).slice(0, 4) + '"'), {}, "INVALID_JSON"],
  ["a raw control character", Uint8Array.of(0x22, 0x01, 0x22), {}, "INVALID_JSON"],
  ["an open string", bytes('"a'), {}, "INVALID_JSON"], ["an open object", bytes('{"a":1'), {}, "INVALID_JSON"], ["a number too large", bytes("1e999"), {}, "INVALID_JSON_NUMBER"],
  ["one level too deep", nested(65), {}, "JSON_DEPTH_EXCEEDED"], ["one value too many", bytes("[1,2,3]"), { maxNodes: 3 }, "JSON_NODES_EXCEEDED"],
  ["one byte too many", bytes("[1]"), { maxBytes: 2 }, "JSON_BYTES_EXCEEDED"], ["one byte over the usual limit", new Uint8Array(LIMIT + 1).fill(0x20), {}, "JSON_BYTES_EXCEEDED"],
  ["one value over the usual limit", list(100_000), {}, "JSON_NODES_EXCEEDED"],
];
const ACCEPTED = [
  ["an object", bytes(' {"a" : [1, -2.5e3, true, false, null, "x\\n' + escape(0xe9) + '"], "b":{}}\r\n\t'), {}, { a: [1, -2500, true, false, null, "x\n" + String.fromCharCode(0xe9)], b: {} }],
  ["the deepest allowed", nested(64), {}, JSON.parse("[".repeat(64) + "]".repeat(64))], ["exactly enough values", bytes("[1,2,3]"), { maxNodes: 4 }, [1, 2, 3]],
  ["exactly enough bytes", bytes("[1]"), { maxBytes: 3 }, [1]], ["half of a surrogate pair, escaped", bytes('"' + escape(0xd800) + '"'), {}, String.fromCharCode(0xd800)],
  ["the usual limit of bytes", bytes('"' + "a".repeat(LIMIT - 2) + '"'), {}, "a".repeat(LIMIT - 2)], ["the usual limit of values", list(99_999), {}, Array(99_999).fill(0)],
];

for (const [name, parse] of [["managed-agents/src/strict-json.mjs", plainParser], ["mcp-evidence/src/strict-json.ts", typedParser]]) {
  test("the strict JSON rules, as " + name + " applies them", () => {
    for (const [what, input, limits, code] of REFUSED) assert.throws(() => parse(input, limits), { name: "StrictJsonError", code }, what);
    for (const [what, input, limits, expected] of ACCEPTED) {
      let value; assert.doesNotThrow(() => { value = parse(input, limits); }, what);
      assert.deepEqual(value, expected, what);
    }
  });
}
