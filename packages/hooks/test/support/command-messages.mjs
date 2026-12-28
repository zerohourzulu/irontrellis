// Walk authored operator messages without loading a package or invoking a command.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";

const tool = String.raw`(?:irontrellis(?:-[\w-]+)?|ssh-keygen|ssh-add|npm|pnpm|npx|node|python3?|git|sudo|brew|systemctl|launchctl)`;
const starts = new RegExp("(?<![\\w./@-])" + tool + "(?=\\s+[-a-zA-Z<§]|$)|¤", "g");
const commandValue = /^(?:\w+\.)*(?:\w*[Cc]ommand|\w*[Pp]review|cmd|advice|recoveryAdvice)$/;
function shape(ts, expr) {
  if (ts.isStringLiteralLike(expr)) return expr.text;
  if (ts.isParenthesizedExpression(expr)) return shape(ts, expr.expression);
  if (ts.isTemplateExpression(expr))
    return expr.head.text + expr.templateSpans.map(part => shape(ts, part.expression) + part.literal.text).join("");
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken)
    return shape(ts, expr.left) + shape(ts, expr.right);
  return commandValue.test(expr.getText()) ? "¤" : "§";
}

// § denotes an expression. ¤ denotes a command-valued expression.
// Captions (such as "daemon: ...") and explanatory prose after the command
// are not operands. Inspect each occurrence, including joined fragments.
export function punctuated(text) {
  if (/^irontrellis-hook session release (?:--host-id-hex=)?[A-Za-z0-9_:.+-]+[.,;!?)\]](?:\s|$)/.test(text)) return true;
  if (/^¤[.,;:!?)\]]/.test(text)) return true;
  if (!/^(?:irontrellis(?:-[\w-]+)?|ssh-add|ssh-keygen|npm|pnpm|npx|node|python3?|git|sudo|brew|systemctl|launchctl)\s/.test(text)) return false;
  const command = text.split(/(?:\x60|[.,;!?]\s|\s(?:has up to|through PATH|in the project settings|are checked|in the settings|or launcher path|as another account)\s)/, 1)[0];
  if (/^(?:irontrellis-hook daemon:|irontrellis-hook init \(|node §, launcher )/.test(text)) return false;
  const match = /[§¤][.,;!?)\]](?=\s|$|[§¤])/.exec(text);
  if (!match || match.index >= command.length) return false;
  return true;
}

export function inventory(root, tsLib) {
  const ts = createRequire(join(root, "packages/hooks/package.json"))(tsLib ?? "typescript");
  const files = [], messages = [], findings = [], references = [];
  function walk(dir) {
    for (const d of readdirSync(join(root, dir), { withFileTypes: true })) {
      const name = dir + "/" + d.name;
      if (d.isDirectory()) walk(name);
      else if (d.isFile() && /\.(?:[cm]?[jt]sx?|py|sh)$/.test(d.name)) files.push(name);
    }
  }
  for (const p of readdirSync(join(root, "packages"), { withFileTypes: true })) {
    if (!p.isDirectory()) continue;
    for (const d of readdirSync(join(root, "packages", p.name), { withFileTypes: true }))
      if (d.isDirectory() && ["src", "bin"].includes(d.name)) walk("packages/" + p.name + "/" + d.name);
  }
  walk("python/src");
  walk("plugins");
  for (const file of files.sort()) {
    const code = readFileSync(join(root, file), "utf8");
    function inspect(value, line) {
      for (const text of value.split(/\r?\n/)) {
        for (const found of text.matchAll(starts)) {
          const after = text.slice(found.index);
          const row = { file, line, text: after };
          messages.push(row);
          if (punctuated(after)) findings.push(row);
          // Flag literal examples and prose references for wording review too.
          // A period on a verb in prose need not belong to a command.
          else if (/^[\w-]+ (?:[\w-]+ |§ |<[^<>]+> ){0,9}(?:[\w-]+|<[^<>]+>)[.,;!?)\]](?:\s|$)/.test(after))
            references.push(row);
        }
        line++;
      }
    }
    if (/\.(?:py|sh)$/.test(file)) { inspect(code, 1); continue; }
    const source = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true);
    if (source.parseDiagnostics.length) throw Error("Cannot parse " + file);
    function visit(node) {
      if (ts.isTemplateExpression(node) || ts.isStringLiteralLike(node) ||
          (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken)) {
        inspect(shape(ts, node), source.getLineAndCharacterOfPosition(node.getStart()).line + 1);
      }
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  return { files, messages, findings, references };
}
