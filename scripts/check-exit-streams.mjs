// Static check only. Parse the test source without loading or running a test.
// Use the compiler already installed by the Hooks workspace.
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { relative, sep } from "node:path";

const require = createRequire(new URL("../packages/hooks/package.json", import.meta.url));
const exits = new Set(["status", "exit", "exitCode", "code"]);
const streams = new Set(["stdout", "stderr", "out", "err"]);
const equals = new Set(["equal", "strictEqual", "deepEqual", "deepStrictEqual"]);
const sha = s => createHash("sha256").update(s).digest("hex");
let ts;

// A finding's whole identifier: path:line:column:SHA-256 of the assertion's text. The exceptions below and the committed
// baseline of scripts/check-test-asserts.mjs are both keyed by it.
export const isFindingId = s => /^\S+:\d+:\d+:[a-f0-9]{64}$/.test(s);
export const findingIdOf = finding => /^(\S+:\d+:\d+:[a-f0-9]{64})(?= |$)/.exec(finding)?.[1];

// Each exception must identify one assertion and justify it in review.
// The key is the finding's whole identifier: path:line:column:SHA-256 of the assertion's text. An edit of that
// assertion, or a move to another line, reopens the finding; an entry covers nothing else.
// MR-582 A (Coordinator 20261220T041829Z): the nine below are approved with exactly these reasons
// (PRE-H-DISPOSITIONS-01, rows 7 to 15). Add no entry without a ruling that names it.
const exceptions = new Map([
  ["packages/hooks/test/step1-helper.test.mjs:106:3:6ca6b40bdc50a977f640e1d6dc7021ce0cf01111772f8962387c8f908338627f",
    "H4: exit code of the helper process as the preload recorded it. The helper's output is not captured and is not a host reply. The front's reply is compared byte for byte with the control at line 103."],
  ["packages/hooks/test/step1-limit.test.mjs:439:9:51e31e45a18a94f219a016effa2b7840f9a0daf0432ad9120964f258e59381f0",
    "Delivery bound: the refusal goes to a host stream the test supplies. On the full stream it is not read before the bound and on the closed stream no byte exists, by design. The reason for the same setup is compared at line 467."],
  ["packages/hooks/test/step1-limit.test.mjs:906:7:85b9a3b29f34f733d8f6f1f328ae72ba07a7336de65e38a2d3ce40c26d7864e8",
    "S29 (b), (c): the reply is written to a full or closed host stream; the row's point is that nothing more is written and nothing is recorded (line 907). No bytes reach a reader."],
  ["packages/hooks/test/step1-limit.test.mjs:924:7:9a5f91c0aa6862ee1e5ad3399bbe08d18a735191f0eb04acb8dbb1a2919a5410",
    "S29 (e): the front's own refusal against a full or closed host stream; no bytes reach a reader. The row asserts the exit code and the delivery bounds of MR-569 item 2."],
  ["packages/hooks/test/step1-pins.test.mjs:160:3:3008bf473ff9d1c8d87055e078e6b3111bf36bbe1c49284f91c9882fb2a74247",
    "S33 (c): the worker's exit code as the preload recorded it, after its front was ended. The worker writes nothing by design and its output is not captured. No effect is asserted at line 161."],
  ["packages/hooks/test/step1-worker.test.mjs:50:3:61c38830cefebafd93f998a56c93cb4100a653e0a6f2c603648da11da5a1ec04",
    "S5: the worker's exit code as the preload recorded it, after its front was ended. The worker writes nothing by design and its output is not captured. No effect is asserted at line 51."],
  ["packages/hooks/test/step1-worker.test.mjs:177:5:08805f1a5756e5aa85f3d4fa6c13af384c4d30b0964e1be64e1e9ca72df08ed2",
    "S9 delivery: the worker's exit code as the preload recorded it, after its front was ended. The worker writes nothing by design and its output is not captured. The front's reply is compared exactly at line 173."],
  ["packages/hooks/test/step1-worker.test.mjs:297:3:ac76368ee29fd77ef92a87d9e55a1405a25f45e148a2779dfd3e6a9d467e943f",
    "S22 (d): the worker's exit code as the preload recorded it, after its front was ended. The worker writes nothing by design and its output is not captured. No effect is asserted at line 298."],
  ["packages/hooks/test/step1-worker.test.mjs:356:3:5cfcaeb3f5ede6ec79add07b12d5bc11dc153f63e2a1be4065164853888c5ba6",
    "S31 (a): the worker's exit code as the preload recorded it, after its front was ended. The worker writes nothing by design and its output is not captured. No effect is asserted at line 357."],
]);

export function exitStreamFindings(root, file, source) {
  if (!source.includes("2") || !/\b(?:exit|exitCode|status|code)\b/.test(source)) return [];
  ts ??= require("typescript");
  const path = relative(root, file).split(sep).join("/");
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const blocks = new Map();

  function bare(n) {
    while (n && (ts.isParenthesizedExpression(n) || ts.isAsExpression(n) ||
        ts.isNonNullExpression(n) || ts.isTypeAssertionExpression(n))) n = n.expression;
    return n;
  }
  function key(n) {
    if (ts.isPropertyAccessExpression(n)) return n.name.text;
    if (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression)) return n.argumentExpression.text;
  }
  function result(n, fields) {
    n = bare(n);
    if (!n) return;
    if (ts.isIdentifier(n) && fields.has(n.text)) return "<local>";
    if (!fields.has(key(n))) return;
    const base = bare(n.expression);
    // Two calls with identical text may represent different invocations.
    let ref = base;
    while (ts.isPropertyAccessExpression(ref)) ref = bare(ref.expression);
    return ts.isIdentifier(ref) ? base.getText(tree) : "expression@" + base.pos;
  }
  function stream(n) {
    n = bare(n);
    while (n && ts.isCallExpression(n)) {
      if (n.expression.getText(tree) === "JSON.parse" && n.arguments.length === 1) {
        n = bare(n.arguments[0]);
      } else if (key(n.expression) === "toString" ||
          (["trim", "trimStart", "trimEnd"].includes(key(n.expression)) && !n.arguments.length)) {
        n = bare(n.expression.expression);
      } else break;
    }
    return result(n, streams);
  }
  // Look for positive literal text, without executing a pattern from the
  // file. Leave ambiguous constructs for individual review. Character
  // classes, counts, flags and zero-width tests do not identify a reason.
  function specificPattern(n) {
    const source = n.text.slice(1, n.text.lastIndexOf("/"));
    const plain = source
      .replace(/\\(?:[pP]\{[^}]*\}|u\{[^}]*\}|u[\da-fA-F]{4}|x[\da-fA-F]{2}|.)/g, " ")
      .replace(/\[[^\]]*\]/g, " ");
    if (/\(\?(?!:)|\)[?*]|\)\{0/.test(plain)) return false;
    return plain.split("|").every(branch =>
      /[a-zA-Z][a-zA-Z0-9_]{2}/.test(branch
        .replace(/.(?:[?*]|\{0(?:,\d*)?\})/g, " ")
        .replace(/\{\d+,?\d*\}/g, " ")));
  }
  function positiveContent(n) {
    n = bare(n);
    if (!n || !ts.isCallExpression(n)) return;
    const method = key(n.expression);
    if (!["includes", "startsWith", "endsWith", "equals", "test"].includes(method)) return;
    const input = method === "test" ? n.arguments[0] : n.expression.expression;
    const expected = method === "test" ? n.expression.expression : n.arguments[0];
    return nonempty(expected) ? stream(input) : undefined;
  }
  function nonempty(n) {
    n = bare(n);
    if (!n || n.kind === ts.SyntaxKind.NullKeyword || n.kind === ts.SyntaxKind.FalseKeyword ||
        n.kind === ts.SyntaxKind.TrueKeyword || ts.isNumericLiteral(n)) return false;
    if (ts.isIdentifier(n)) return n.text !== "undefined";
    if (ts.isRegularExpressionLiteral(n)) return specificPattern(n);
    if (ts.isStringLiteralLike(n)) return n.text.trim().length > 0;
    if (ts.isObjectLiteralExpression(n)) return n.properties.length > 0;
    if (ts.isArrayLiteralExpression(n)) return n.elements.length > 0;
    if (ts.isCallExpression(n) && ["from","alloc"].includes(key(n.expression))) return nonempty(n.arguments[0]);
    return true;
  }
  function compare(a, b, add) {
    a = bare(a); b = bare(b);
    if (!a || !b) return;
    if (b.kind === ts.SyntaxKind.TrueKeyword) add("bytes", positiveContent(a));
    // A parsed stdout object is itself the compared value. Its members
    // describe the reply, not fields on the process result.
    const output = stream(a);
    if (output !== undefined) {
      if (nonempty(b) && output !== stream(b)) add("bytes", output);
      return;
    }
    if (ts.isArrayLiteralExpression(a) && ts.isArrayLiteralExpression(b)) {
      a.elements.forEach((item, i) => compare(item, b.elements[i], add));
      return;
    }
    if (ts.isObjectLiteralExpression(b)) {
      for (const p of b.properties) {
        if (!ts.isPropertyAssignment(p)) continue;
        const name = p.name.text;
        if (ts.isObjectLiteralExpression(a)) {
          const q = a.properties.find(x => x.name?.text === name);
          if (q && (ts.isPropertyAssignment(q) || ts.isShorthandPropertyAssignment(q))) compare(q.initializer ?? q.name, p.initializer, add);
        } else {
          const owner = ts.isIdentifier(a) ? a.text : "expression@" + a.pos;
          const value = bare(p.initializer);
          if (exits.has(name) && ts.isNumericLiteral(value) && value.text === "2") add("exit", owner);
          if (streams.has(name) && nonempty(value)) add("bytes", owner);
        }
      }
      return;
    }
    if (ts.isNumericLiteral(b) && b.text === "2") add("exit", result(a, exits));
  }
  function examine(call) {
    const expr = call.expression;
    const method = ts.isIdentifier(expr) ? expr.text : key(expr);
    if (!method) return;
    const direct = ts.isIdentifier(expr);
    if (!direct && !/^(?:assert(?:\.strict)?|strict|t\.assert)$/.test(expr.expression.getText(tree))) return;
    const [first, second] = call.arguments;
    if (!first) return;
    let a = first, b = second;
    if (method === "match") {
      if (nonempty(second)) add("bytes", stream(first));
      return;
    }
    if (method === "ok" || method === "assert" || method === "strict") {
      const owner = positiveContent(first);
      if (owner !== undefined) { add("bytes", owner); return; }
      const equality = bare(first);
      if (!ts.isBinaryExpression(equality) || ![ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken].includes(equality.operatorToken.kind)) return;
      a = equality.left; b = equality.right;
    } else if (!equals.has(method)) return;
    if (!b) return;

    function add(kind, owner) {
      if (owner === undefined) return;
      let block = call.parent;
      while (!ts.isBlock(block) && !ts.isSourceFile(block) && !ts.isFunctionLike(block) &&
          !ts.isCaseClause(block) && !ts.isDefaultClause(block) && !ts.isIfStatement(block)) block = block.parent;
      let group = blocks.get(block);
      if (!group) { group = new Map(); blocks.set(block, group); }
      let record = group.get(owner);
      if (!record) { record = { exits: new Set(), bytes: false }; group.set(owner, record); }
      if (kind === "exit") record.exits.add(call);
      else record.bytes = true;
    }
    compare(a, b, add);
    compare(b, a, add);
  }
  function visit(n) {
    if (ts.isCallExpression(n)) examine(n);
    ts.forEachChild(n, visit);
  }
  visit(tree);
  const findings = [];
  for (const group of blocks.values()) {
    for (const record of group.values()) {
      if (record.bytes) continue;
      for (const call of record.exits) {
        const pos = tree.getLineAndCharacterOfPosition(call.getStart(tree));
        const at = path + ":" + (pos.line + 1) + ":" + (pos.character + 1);
        const id = at + ":" + sha(call.getText(tree));
        if (!exceptions.get(id)?.trim()) findings.push(id + " exit 2 needs a byte comparison on the same result");
      }
    }
  }
  return findings;
}
