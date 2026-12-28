// MR-341 (P2, repo guard), MR-346 (M1): every INVALID_HISTORY Core constructs carries a closed reason (detail.reason). A scan of
// the TypeScript AST (the compiler API; no pattern over raw text, so comments, strings and escapes cannot satisfy it) finds:
//   - new EngineError(<code>, message, detail) and new IronTrellisError(<code>, mayHaveCommitted, message, detail), either quote
//     style or an escaped literal, whose code is "INVALID_HISTORY";
//   - requireCondition(value, "INVALID_HISTORY", detail);
//   - every call of a local helper whose body builds INVALID_HISTORY with a detail or reason taken from one of its parameters
//     (store.ts invalid and refuse, s1/foundation.ts invalid, continuity-directory.ts fail, ...), found by the scan, not listed
//     here; a helper of a helper is followed, also across a relative import.
// Each must give detail.reason as a string literal in INVALID_HISTORY_REASONS, a conditional whose every arm is one, or a value
// passed through Core's one helper closedReason(x) (history-reader-text.ts: x when it is in the set, else READER_FAILURE).
// The set is the public errorReason set for INVALID_HISTORY and is listed in docs/reference/REFUSALS.md with its meanings.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { INVALID_HISTORY_REASONS, INVALID_HISTORY_REASON_MEANINGS, closedReason } from "../src/history-reader-text.ts";
import { STRICT_JSON_CODES } from "../src/strict-json.ts";

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const CODE = "INVALID_HISTORY";
/** Where each constructor's code and detail arguments are: EngineError(code, message, detail); IronTrellisError(code,
 * mayHaveCommitted, message, detail); requireCondition(value, code, detail). */
const CONSTRUCTORS = { EngineError: { code: 0, detail: 2 }, IronTrellisError: { code: 0, detail: 3 } };
const CONDITION = { requireCondition: { code: 1, detail: 2 } };

const unwrap = (node) => {
  while (node !== undefined && (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) ||
    ts.isTypeAssertionExpression(node) || (ts.isSatisfiesExpression !== undefined && ts.isSatisfiesExpression(node)))) node = node.expression;
  return node;
};
const literalText = (node) => { const n = unwrap(node); return n !== undefined && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : undefined; };
const isFunctionLike = (n) => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n);
/** The name a function is called by: its declaration's, or the variable it initialises. */
function functionName(fn) {
  if ((ts.isFunctionDeclaration(fn) || ts.isMethodDeclaration(fn) || ts.isFunctionExpression(fn)) && fn.name !== undefined && ts.isIdentifier(fn.name)) return fn.name.text;
  const parent = fn.parent;
  if (parent !== undefined && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name) && parent.initializer === fn) return parent.name.text;
  return undefined;
}
/** The function that declares the parameter "name" as seen from "node", with its index, or undefined. */
function parameterOf(node, name) {
  for (let n = node.parent; n !== undefined; n = n.parent) {
    if (!isFunctionLike(n)) continue;
    const index = n.parameters.findIndex((p) => ts.isIdentifier(p.name) && p.name.text === name);
    if (index >= 0) return { fn: n, index };
  }
  return undefined;
}

/**
 * The scanner. files: [{ name, text }]. Returns every site (a construction, a call of a helper, or a later change of an error's
 * code, detail or detail.reason) with ok and why, and the helpers found. A helper is a named function whose INVALID_HISTORY takes
 * its detail or reason (and, MR-355, possibly its code) from its parameters: its calls are the sites, checked the same way (and
 * may forward again). options.packageImports: { root, imports } (a package.json "imports" table) to resolve "#..." specifiers.
 */
export function scanInvalidHistory(files, reasons = INVALID_HISTORY_REASONS, options = {}) {
  const set = new Set(reasons);
  // MR-355: one in-memory TypeScript program over the scanned files, for the checker (a code that is not a literal is resolved
  // through its declaration or its type). Each file is served at /virtual/<name>; imports of anything else resolve to nothing.
  const VROOT = "/virtual/";
  const parsed = files.map((f) => ({ ...f, sf: ts.createSourceFile(VROOT + f.name, f.text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS) }));
  const byV = new Map(parsed.map((p) => [p.sf.fileName, p]));
  const byName = new Map(parsed.map((p) => [p.name, p]));
  const fileOf = (sf) => byV.get(sf.fileName);
  let checker;
  const getChecker = () => {
    if (checker !== undefined) return checker;
    const compilerOptions = { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, moduleResolution: ts.ModuleResolutionKind.Bundler,
      allowImportingTsExtensions: true, noEmit: true, skipLibCheck: true, strict: true, types: [], lib: ["lib.es2023.d.ts"] };
    const host = ts.createCompilerHost(compilerOptions, true);
    const getSourceFile = host.getSourceFile.bind(host), fileExists = host.fileExists.bind(host), readFile = host.readFile.bind(host);
    host.getSourceFile = (name, ...rest) => byV.get(name)?.sf ?? (name.startsWith(VROOT) ? undefined : getSourceFile(name, ...rest));
    host.fileExists = (name) => byV.has(name) || (!name.startsWith(VROOT) && fileExists(name));
    host.readFile = (name) => byV.get(name)?.text ?? (name.startsWith(VROOT) ? undefined : readFile(name));
    host.directoryExists = (dir) => !dir.startsWith(VROOT) || parsed.some((p) => p.sf.fileName.startsWith(dir.endsWith("/") ? dir : dir + "/"));
    host.realpath = (name) => name;
    checker = ts.createProgram({ rootNames: [...byV.keys()], options: compilerOptions, host }).getTypeChecker();
    return checker;
  };
  const where = (p, node) => p.name + ":" + (p.sf.getLineAndCharacterOfPosition(node.getStart(p.sf)).line + 1);
  const sites = [], helpers = new Map(); // "file#name" -> { file, name, index, kind, optional, codeIndex?, fixed?, defined }
  const closedImported = (p) => /history-reader-text\.ts$/.test(p.name) || p.sf.statements.some((s) => ts.isImportDeclaration(s) &&
    /(^|\/)history-reader-text\.ts$/.test(s.moduleSpecifier.text) && s.importClause?.namedBindings !== undefined &&
    ts.isNamedImports(s.importClause.namedBindings) && s.importClause.namedBindings.elements.some((e) => e.name.text === "closedReason" && (e.propertyName ?? e.name).text === "closedReason"));

  /** MR-355: the string values a code expression can have: { values } (closed), { param } (a parameter of a function) or
   * { unknown } (any string). A literal, a conditional (every arm), a const (through its declaration, also imported) or, last,
   * the checker's type (a union of string literals is closed; anything wider is unknown). */
  function codeOf(p, expr, depth = 0) {
    const n = unwrap(expr);
    if (n === undefined) return { values: new Set() };
    const text = literalText(n);
    if (text !== undefined) return { values: new Set([text]) };
    if (depth > 8) return { unknown: true };
    if (ts.isConditionalExpression(n) || (ts.isBinaryExpression(n) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(n.operatorToken.kind))) {
      const arms = ts.isConditionalExpression(n) ? [n.whenTrue, n.whenFalse] : [n.left, n.right];
      const got = arms.map((a) => codeOf(p, a, depth + 1));
      if (got.every((g) => g.values !== undefined)) return { values: new Set(got.flatMap((g) => [...g.values])) };
      return got.find((g) => g.param !== undefined && got.every((h) => h.values !== undefined || h === g)) ?? { unknown: true };
    }
    if (ts.isIdentifier(n)) {
      if (n.text === "undefined") return { values: new Set() };
      const param = parameterOf(n, n.text);
      if (param !== undefined) {
        // A parameter whose declared type is a closed set of codes without INVALID_HISTORY cannot carry it.
        const typed = typeValues(n);
        return typed.values !== undefined && !typed.values.has(CODE) ? typed : { param };
      }
      let symbol = getChecker().getSymbolAtLocation(n);
      if (symbol !== undefined && (symbol.flags & ts.SymbolFlags.Alias) !== 0) symbol = getChecker().getAliasedSymbol(symbol);
      const decl = symbol?.declarations?.[0];
      if (decl !== undefined && ts.isVariableDeclaration(decl) && decl.initializer !== undefined && (ts.getCombinedNodeFlags(decl) & ts.NodeFlags.Const) !== 0) {
        const owner = fileOf(decl.getSourceFile());
        if (owner !== undefined) return codeOf(owner, decl.initializer, depth + 1);
      }
    }
    return typeValues(n);
  }
  function typeValues(node) {
    let type;
    try { type = getChecker().getTypeAtLocation(node); } catch { return { unknown: true }; }
    return valuesOfType(type);
  }
  function valuesOfType(type) {
    const parts = type.isUnion() ? type.types : [type];
    const values = new Set();
    for (const t of parts) {
      if (t.isStringLiteral()) values.add(t.value);
      else if ((t.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null | ts.TypeFlags.Never | ts.TypeFlags.Void)) !== 0) continue;
      else return { unknown: true };
    }
    return { values };
  }
  const could = (c) => c.values === undefined || c.values.has(CODE);
  /** MR-355: whether a value is, or could be, an INVALID_HISTORY error: a construction whose code could be it, a const holding
   * one, or (by the checker) a value whose type is any or unknown, or has a code that could be INVALID_HISTORY. */
  function couldBeError(p, expr, depth = 0) {
    const n = unwrap(expr);
    if (n === undefined || depth > 8) return true;
    // A fresh object (a literal, or Object.create(...)) is not an error.
    if (ts.isObjectLiteralExpression(n) || ts.isArrayLiteralExpression(n) || (ts.isCallExpression(n) && n.expression.getText(p.sf) === "Object.create")) return false;
    if (ts.isNewExpression(n) && ts.isIdentifier(n.expression)) {
      const shape = constructorShape(n.expression.text);
      if (shape !== undefined) return could(codeOf(p, n.arguments?.[shape.code]));
    }
    if (ts.isIdentifier(n)) {
      let symbol = getChecker().getSymbolAtLocation(n);
      if (symbol !== undefined && (symbol.flags & ts.SymbolFlags.Alias) !== 0) symbol = getChecker().getAliasedSymbol(symbol);
      const decl = symbol?.declarations?.[0];
      if (decl !== undefined && ts.isVariableDeclaration(decl) && decl.initializer !== undefined && (ts.getCombinedNodeFlags(decl) & ts.NodeFlags.Const) !== 0) {
        const owner = fileOf(decl.getSourceFile());
        if (owner !== undefined) return couldBeError(owner, decl.initializer, depth + 1);
      }
    }
    let type;
    try { type = getChecker().getTypeAtLocation(n); } catch { return true; }
    if ((type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) !== 0) return true;
    const parts = type.isUnion() ? type.types : [type];
    return parts.some((t) => {
      if ((t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) !== 0) return true;
      const code = t.getProperty?.("code");
      return code !== undefined && could(valuesOfType(getChecker().getTypeOfSymbolAtLocation(code, n)));
    });
  }

  /** A reason value: ok, bad (why) or forwarded to a parameter. */
  function reasonOf(p, expr) {
    const n = unwrap(expr);
    if (n === undefined) return { bad: "no reason" };
    const text = literalText(n);
    if (text !== undefined) return set.has(text) ? { ok: true } : { bad: "reason " + JSON.stringify(text) + " is not in INVALID_HISTORY_REASONS" };
    if (ts.isConditionalExpression(n)) {
      const bad = [reasonOf(p, n.whenTrue), reasonOf(p, n.whenFalse)].find((a) => !a.ok);
      return bad === undefined ? { ok: true } : { bad: "a conditional reason with an arm that is not a closed code (" + (bad.bad ?? "a forwarded value") + ")" };
    }
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "closedReason") {
      return closedImported(p) ? { ok: true } : { bad: "closedReason is not Core's (history-reader-text.ts)" };
    }
    if (ts.isIdentifier(n)) {
      const param = parameterOf(n, n.text);
      if (param !== undefined) return { forward: { ...param, kind: "reason" } };
      return { bad: "reason is the variable " + n.text + ", not checked against the set (use closedReason)" };
    }
    return { bad: "reason is not a closed code: " + n.getText(p.sf).slice(0, 60) };
  }
  /** An object literal's reason after its properties and spreads, in order: none, ok, bad, opaque, partial or forwarded.
   * own: MR-355, a rethrow's own detail (X.detail, beside X.code) passes when spread whole. */
  function objectReason(p, obj, own) {
    let state = { none: true };
    for (const prop of obj.properties) {
      const named = (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) && !ts.isComputedPropertyName(prop.name);
      if (named && prop.name.text === "reason") state = reasonOf(p, ts.isPropertyAssignment(prop) ? prop.initializer : prop.name);
      else if (ts.isSpreadAssignment(prop)) {
        const s = spreadReason(p, prop.expression, own);
        if (s.none) continue;
        if (s.partial !== undefined && state.ok === true) continue; // a closed reason before, a closed one on some arms
        state = s.forward !== undefined ? { forward: { ...s.forward, optional: state.ok === true } } : s;
      } else if (ts.isPropertyAssignment(prop) && ts.isComputedPropertyName(prop.name)) state = { opaque: "a computed property may set reason" };
    }
    return state;
  }
  function spreadReason(p, expr, own) {
    const n = unwrap(expr);
    if (ts.isObjectLiteralExpression(n)) return objectReason(p, n, own);
    if (own !== undefined && n.getText(p.sf) === own + ".detail") return { ok: true };
    if (ts.isConditionalExpression(n)) {
      const arms = [spreadReason(p, n.whenTrue, own), spreadReason(p, n.whenFalse, own)];
      if (arms.every((a) => a.none)) return { none: true };
      if (arms.every((a) => a.ok === true)) return { ok: true };
      // A rethrow's own detail on one arm and nothing on the other passes on whatever reason the original had.
      if (arms.every((a) => a.ok === true || a.none)) return own !== undefined ? { ok: true } : { partial: "a conditional spread sets reason on one arm only" };
      return { bad: "a conditional spread with a reason that is not a closed code" };
    }
    if (ts.isIdentifier(n)) {
      const param = parameterOf(n, n.text);
      if (param !== undefined) return { forward: { ...param, kind: "detail" } };
    }
    return { opaque: "a spread of " + n.getText(p.sf).slice(0, 40) + " may set reason" };
  }
  /** A detail argument (optional: a helper's detail that may be left out, the reason being set before it). own: see objectReason. */
  function detailOf(p, expr, optional, own) {
    const n = unwrap(expr);
    if (n === undefined) return optional ? { ok: true } : { bad: "no detail (so no reason)" };
    if (ts.isIdentifier(n) && n.text === "undefined") return optional ? { ok: true } : { bad: "detail is undefined (so no reason)" };
    if (own !== undefined && n.getText(p.sf) === own + ".detail") return { ok: true };
    if (ts.isObjectLiteralExpression(n)) {
      const s = objectReason(p, n, own);
      if (s.ok === true || s.forward !== undefined || s.bad !== undefined) return s;
      if (s.partial !== undefined) return optional ? { ok: true } : { bad: s.partial };
      if (s.opaque !== undefined) return { bad: s.opaque };
      return optional ? { ok: true } : { bad: "the detail has no reason" };
    }
    if (ts.isConditionalExpression(n)) {
      const bad = [detailOf(p, n.whenTrue, optional, own), detailOf(p, n.whenFalse, optional, own)].find((a) => a.ok !== true);
      return bad === undefined ? { ok: true } : { bad: "a conditional detail with an arm without a closed reason (" + (bad.bad ?? "a forwarded value") + ")" };
    }
    if (ts.isIdentifier(n)) {
      const param = parameterOf(n, n.text);
      if (param !== undefined) return { forward: { ...param, kind: "detail", optional: false } };
    }
    return { bad: "detail is not an object literal with a closed reason: " + n.getText(p.sf).slice(0, 60) };
  }
  function register(p, node, label, entry) {
    const name = functionName(entry.fn);
    if (name === undefined) { sites.push({ where: where(p, node), label, ok: false, why: "forwards a parameter of an unnamed function" }); return; }
    const key = p.name + "#" + name, found = helpers.get(key);
    const record = { file: p, name, index: entry.index, kind: entry.kind, optional: entry.optional === true, codeIndex: entry.codeIndex, fixed: entry.fixed, defined: where(p, node) };
    // Two helpers of one name in one file (store.ts has a module invalid and parseLine's own) are checked as one: they must
    // forward the same arguments the same way, or the calls could be judged against the wrong one.
    if (found === undefined) helpers.set(key, record);
    else if (found.index !== record.index || found.kind !== record.kind || found.optional !== record.optional || found.codeIndex !== record.codeIndex || (found.fixed?.ok) !== (record.fixed?.ok)) sites.push({ where: where(p, node), label, ok: false, why: "two helpers named " + name + " in one file forward different arguments" });
  }
  /** A site: its code (closed values, a parameter, or unknown) and its detail (or reason) result. */
  function judge(p, node, code, result, label) {
    if (code.values !== undefined && !code.values.has(CODE)) return; // cannot be INVALID_HISTORY: not a site
    if (code.param !== undefined) {
      // MR-355: the code is a parameter: the function is a helper whose calls give the code (and the detail, when forwarded too).
      if (result.forward !== undefined && result.forward.fn !== code.param.fn) { sites.push({ where: where(p, node), label, ok: false, why: "the code and the detail come from different functions' parameters" }); return; }
      if (result.forward === undefined && result.ok === true) { sites.push({ where: where(p, node), label, ok: true }); return; }
      register(p, node, label, result.forward !== undefined ? { ...result.forward, codeIndex: code.param.index } : { fn: code.param.fn, index: -1, kind: "fixed", codeIndex: code.param.index, fixed: result });
      return;
    }
    if (result.forward !== undefined) { register(p, node, label, result.forward); return; }
    sites.push({ where: where(p, node), label, ok: result.ok === true, ...(result.ok === true ? {} : { why: (code.unknown ? "(a code that could be INVALID_HISTORY) " : "") + result.bad }) });
  }

  // MR-355: error classes, found by the scan: a class whose constructor sets this.code (and this.detail) from its parameters, or
  // that extends one and passes them to super(...). EngineError and IronTrellisError are the fallback when not scanned.
  const classes = new Map(); // name -> { code, detail } parameter indexes (detail -1: none)
  const ctorOf = (cls) => cls.members.find((m) => ts.isConstructorDeclaration(m));
  for (let grew = true; grew;) {
    grew = false;
    for (const p of parsed) for (const s of p.sf.statements) {
      if (!ts.isClassDeclaration(s) || s.name === undefined || classes.has(s.name.text)) continue;
      const ctor = ctorOf(s);
      if (ctor === undefined || ctor.body === undefined) continue;
      const params = ctor.parameters.map((q) => ts.isIdentifier(q.name) ? q.name.text : undefined);
      let code, detail = -1;
      for (const st of ctor.body.statements) {
        const e = ts.isExpressionStatement(st) ? st.expression : undefined;
        if (e !== undefined && ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(e.left) && e.left.expression.kind === ts.SyntaxKind.ThisKeyword && ts.isIdentifier(unwrap(e.right))) {
          const at = params.indexOf(unwrap(e.right).text);
          if (at >= 0 && e.left.name.text === "code") code = at;
          if (at >= 0 && e.left.name.text === "detail") detail = at;
        }
        if (e !== undefined && ts.isCallExpression(e) && e.expression.kind === ts.SyntaxKind.SuperKeyword) {
          const base = s.heritageClauses?.[0]?.types?.[0]?.expression;
          const shape = base !== undefined && ts.isIdentifier(base) ? constructorShape(base.text) : undefined;
          if (shape !== undefined) {
            const c = unwrap(e.arguments[shape.code]), d = unwrap(e.arguments[shape.detail]);
            if (c !== undefined && ts.isIdentifier(c) && params.includes(c.text)) code = params.indexOf(c.text);
            if (d !== undefined && ts.isIdentifier(d) && params.includes(d.text)) detail = params.indexOf(d.text);
          }
        }
      }
      if (code !== undefined) { classes.set(s.name.text, { code, detail, file: p.name }); grew = true; }
    }
  }
  function constructorShape(name) { return classes.get(name) ?? CONSTRUCTORS[name]; }
  /** Inside an error class's own constructor (or requireCondition in input.ts, whose calls are the sites): not a site. */
  const insideDefinition = (p, node) => {
    for (let n = node.parent; n !== undefined; n = n.parent) {
      if (ts.isConstructorDeclaration(n) && n.parent !== undefined && ts.isClassDeclaration(n.parent) && n.parent.name !== undefined && classes.get(n.parent.name.text)?.file === p.name) return true;
      if (ts.isFunctionDeclaration(n) && n.name?.text === "requireCondition" && /(^|\/)input\.ts$/.test(p.name)) return true;
    }
    return false;
  };
  /** MR-355: X when a code is X.code (a rethrow), so X.detail passes on the reason checked where X was built. */
  const rethrowOf = (p, expr) => { const n = unwrap(expr); return n !== undefined && ts.isPropertyAccessExpression(n) && n.name.text === "code" ? unwrap(n.expression).getText(p.sf) : undefined; };

  // 1. Constructions, any other call given the code, and (MR-355) later changes of an error's code, detail or detail.reason.
  const ASSIGN = new Set([ts.SyntaxKind.EqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.AmpersandAmpersandEqualsToken]);
  const propName = (n) => ts.isPropertyAccessExpression(n) ? n.name.text : ts.isElementAccessExpression(n) ? literalText(n.argumentExpression) : undefined;
  for (const p of parsed) {
    const visit = (node) => {
      const isNew = ts.isNewExpression(node), isCall = ts.isCallExpression(node);
      if ((isNew || isCall) && !insideDefinition(p, node)) {
        const callee = ts.isIdentifier(node.expression) ? node.expression.text : undefined;
        const shape = callee === undefined ? undefined : isNew ? constructorShape(callee) : CONDITION[callee];
        const args = node.arguments ?? [];
        if (shape !== undefined) {
          const code = codeOf(p, args[shape.code]);
          if (could(code)) judge(p, node, code, detailOf(p, args[shape.detail], false, rethrowOf(p, args[shape.code])), callee);
        } else if (args.some((a) => literalText(a) === CODE || (ts.isIdentifier(unwrap(a)) && parameterOf(unwrap(a), unwrap(a).text) === undefined && codeOf(p, a).values?.has(CODE)))) {
          sites.push({ where: where(p, node), label: callee ?? node.expression.getText(p.sf), ok: false, why: "INVALID_HISTORY passed to a call this scan does not know" });
        }
        // Object.assign(target, ...sources) and Object.defineProperty(target, key, ...).
        if (isCall && ts.isPropertyAccessExpression(node.expression) && node.expression.expression.getText(p.sf) === "Object") {
          const fn = node.expression.name.text, target = unwrap(args[0]);
          if (fn === "assign" && target !== undefined) {
            const ofDetail = propName(target) === "detail" ? unwrap(target.expression) : undefined;
            const isError = ofDetail === undefined && couldBeError(p, target), isDetail = ofDetail !== undefined && couldBeError(p, ofDetail);
            for (const source of args.slice(1)) {
              const s = unwrap(source);
              if (!ts.isObjectLiteralExpression(s)) {
                if (isError || isDetail) sites.push({ where: where(p, node), label: "Object.assign", ok: false, why: "Object.assign of a value that is not an object literal onto an error (or its detail) that could be INVALID_HISTORY" });
                continue;
              }
              for (const prop of s.properties) {
                const key = (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) && !ts.isComputedPropertyName(prop.name) ? prop.name.text : undefined;
                const value = ts.isPropertyAssignment(prop) ? prop.initializer : ts.isShorthandPropertyAssignment(prop) ? prop.name : undefined;
                if (key === undefined) { if (isError || isDetail) sites.push({ where: where(p, node), label: "Object.assign", ok: false, why: "Object.assign with a spread or computed key onto an error (or its detail) that could be INVALID_HISTORY" }); continue; }
                if (key === "code" && ofDetail === undefined && could(codeOf(p, value))) sites.push({ where: where(p, node), label: "Object.assign", ok: false, why: "Object.assign sets a code that could be INVALID_HISTORY on an error after it is built" });
                if (key === "detail" && isError) { const r = detailOf(p, value, false); sites.push({ where: where(p, node), label: "Object.assign", ok: r.ok === true, ...(r.ok === true ? {} : { why: "Object.assign replaces the detail: " + (r.bad ?? "a forwarded value") }) }); }
                if (key === "reason" && isDetail) { const r = reasonOf(p, value); sites.push({ where: where(p, node), label: "Object.assign", ok: r.ok === true, ...(r.ok === true ? {} : { why: "Object.assign sets detail.reason: " + (r.bad ?? "a forwarded value") }) }); }
              }
            }
          }
          if (fn === "defineProperty" && target !== undefined && ["code", "detail"].includes(literalText(args[1])) && couldBeError(p, target)) {
            sites.push({ where: where(p, node), label: "Object.defineProperty", ok: false, why: "Object.defineProperty sets " + literalText(args[1]) + " on an error that could be INVALID_HISTORY" });
          }
        }
      }
      if (ts.isBinaryExpression(node) && ASSIGN.has(node.operatorToken.kind) && !insideDefinition(p, node)) {
        const left = unwrap(node.left), name = propName(left);
        if (name === "code" && could(codeOf(p, node.right))) sites.push({ where: where(p, node), label: "code =", ok: false, why: "the code is set to a value that could be INVALID_HISTORY after the error is built" });
        if (name === "detail" && couldBeError(p, left.expression)) { const r = detailOf(p, node.right, false); sites.push({ where: where(p, node), label: "detail =", ok: r.ok === true, ...(r.ok === true ? {} : { why: "the detail is replaced after the error is built: " + (r.bad ?? "a forwarded value") }) }); }
        if (name === "reason") {
          const holder = unwrap(left.expression);
          if (propName(holder) === "detail" && couldBeError(p, holder.expression)) { const r = reasonOf(p, node.right); sites.push({ where: where(p, node), label: "detail.reason =", ok: r.ok === true, ...(r.ok === true ? {} : { why: "detail.reason is set after the error is built: " + (r.bad ?? "a forwarded value") }) }); }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(p.sf);
  }
  // 2. Helpers and their calls, to a fixed point (a helper's call may forward to another helper). MR-355: through a named or
  // namespace import, a re-export (export { x } from, export * from) and a "#..." package import.
  const targetsOf = (fromName, spec) => {
    const out = [];
    const add = (name) => { const posix = path.posix.normalize(name); for (const c of [posix, posix.replace(/\.js$/, ".ts")]) if (byName.has(c)) { out.push(byName.get(c)); return; } };
    if (spec.startsWith(".")) add(path.posix.join(path.posix.dirname(fromName), spec));
    else if (spec.startsWith("#") && options.packageImports !== undefined) {
      const { root, imports: table } = options.packageImports;
      const walk = (v) => { if (typeof v === "string") { const rel = v.replace(/^\.\//, ""); add(root + rel); add(root + rel.replace(/^dist\//, "src/").replace(/\.d\.ts$/, ".ts")); } else if (v !== null && typeof v === "object") for (const x of Object.values(v)) walk(x); };
      walk(table?.[spec]);
    }
    return [...new Set(out)];
  };
  /** The "file#name" keys an exported name of a file can be: its own, and through its re-exports. */
  const exportKeys = (file, name, seen = new Set()) => {
    const key = file.name + "#" + name;
    if (seen.has(key)) return [];
    seen.add(key);
    const out = [key];
    for (const s of file.sf.statements) {
      if (!ts.isExportDeclaration(s)) continue;
      if (s.exportClause !== undefined && ts.isNamedExports(s.exportClause)) {
        for (const e of s.exportClause.elements) if (e.name.text === name) {
          const local = (e.propertyName ?? e.name).text;
          if (s.moduleSpecifier !== undefined) for (const t of targetsOf(file.name, s.moduleSpecifier.text)) out.push(...exportKeys(t, local, seen));
          else out.push(file.name + "#" + local);
        }
      } else if (s.exportClause === undefined && s.moduleSpecifier !== undefined) for (const t of targetsOf(file.name, s.moduleSpecifier.text)) out.push(...exportKeys(t, name, seen));
    }
    return out;
  };
  const importsOf = (p) => {
    const named = new Map(), spaces = new Map(); // local name -> keys; namespace name -> target files
    for (const s of p.sf.statements) {
      if (!ts.isImportDeclaration(s)) continue;
      const targets = targetsOf(p.name, s.moduleSpecifier.text), clause = s.importClause?.namedBindings;
      if (clause === undefined || targets.length === 0) continue;
      if (ts.isNamespaceImport(clause)) spaces.set(clause.name.text, targets);
      else for (const e of clause.elements) named.set(e.name.text, targets.flatMap((t) => exportKeys(t, (e.propertyName ?? e.name).text)));
    }
    return { named, spaces };
  };
  const done = new Set();
  for (let grew = true; grew;) {
    grew = false;
    for (const [key, h] of [...helpers]) {
      if (done.has(key)) continue;
      done.add(key); grew = true;
      let calls = 0;
      const check = (p, call) => {
        calls += 1;
        const code = h.codeIndex === undefined ? { values: new Set([CODE]) } : codeOf(p, call.arguments[h.codeIndex]);
        const arg = h.index >= 0 ? call.arguments[h.index] : undefined;
        const result = h.fixed !== undefined ? h.fixed : h.kind === "reason" ? (arg === undefined && h.optional ? { ok: true } : reasonOf(p, arg)) : detailOf(p, arg, h.optional);
        judge(p, call, code, result, h.name);
      };
      for (const p of parsed) {
        const { named, spaces } = p === h.file ? { named: new Map([[h.name, [key]]]), spaces: new Map() } : importsOf(p);
        const names = [...named].filter(([, keys]) => keys.includes(key)).map(([n]) => n);
        const nsNames = [...spaces].filter(([, targets]) => targets.some((t) => exportKeys(t, h.name).includes(key))).map(([n]) => n);
        if (names.length === 0 && nsNames.length === 0) continue;
        const visit = (node) => {
          if (ts.isIdentifier(node) && names.includes(node.text) && node.parent !== undefined) {
            const parent = node.parent;
            const declaring = (ts.isVariableDeclaration(parent) || ts.isFunctionDeclaration(parent) || ts.isParameter(parent)) && parent.name === node;
            const importing = ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent);
            const member = (ts.isPropertyAccessExpression(parent) || ts.isPropertyAssignment(parent)) && parent.name === node;
            if (ts.isCallExpression(parent) && parent.expression === node) check(p, parent);
            else if (!declaring && !importing && !member) sites.push({ where: where(p, node), label: h.name, ok: false, why: "the helper " + h.name + " is used as a value, so its calls cannot be checked" });
          }
          if (ts.isPropertyAccessExpression(node) && node.name.text === h.name && ts.isIdentifier(node.expression) && nsNames.includes(node.expression.text)) {
            if (ts.isCallExpression(node.parent) && node.parent.expression === node) check(p, node.parent);
            else sites.push({ where: where(p, node), label: h.name, ok: false, why: "the helper " + h.name + " is used as a value through a namespace import" });
          }
          if (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression) && nsNames.includes(node.expression.text)) {
            sites.push({ where: where(p, node), label: h.name, ok: false, why: "a namespace import is indexed, so a call of " + h.name + " cannot be checked" });
          }
          ts.forEachChild(node, visit);
        };
        visit(p.sf);
      }
      if (calls === 0) sites.push({ where: h.defined, label: h.name, ok: false, why: "the helper " + h.name + " forwards a parameter as INVALID_HISTORY's " + h.kind + " and no call of it was found" });
    }
  }
  return { sites, helpers: [...helpers.values()].map((h) => ({ name: h.name, file: h.file.name, param: h.index, kind: h.kind, ...(h.codeIndex === undefined ? {} : { codeParam: h.codeIndex }), defined: h.defined })) };
}

/** MR-355: Core's package.json "imports" ("#..." specifiers), so a helper imported through one is followed. */
const CORE_IMPORTS = { root: "packages/core/", imports: JSON.parse(fs.readFileSync(path.join(ROOT, "packages/core/package.json"), "utf8")).imports ?? {} };
function coreFiles() {
  const out = [];
  const walk = (dir) => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const p = path.join(dir, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith(".ts") && !p.endsWith(".d.ts")) out.push(p); } };
  walk(SRC);
  return out.map((name) => ({ name: path.relative(ROOT, name).split(path.sep).join("/"), text: fs.readFileSync(name, "utf8") }));
}
/** Sites waiting for a new code (MR-346: a site that fits no existing code is not given an invented one; the Coordinator rules
 * first). Each entry is a file and the exact source of the construction; an entry that does not name a flagged site fails the
 * test, so the list cannot go stale. Empty when none is waiting. */
const PENDING = [];
function pendingOf(all, files) {
  const text = new Map(files.map((f) => [f.name, f.text]));
  return PENDING.map((entry) => {
    const src = text.get(entry.file) ?? "";
    const at = src.indexOf(entry.source);
    const line = at < 0 ? -1 : src.slice(0, at).split("\n").length;
    return { entry, site: all.find((s) => s.where === entry.file + ":" + line && !s.ok) };
  });
}

test("MR-346 (M1): every INVALID_HISTORY Core builds carries a closed reason from the public set (AST scan)", () => {
  const files = coreFiles();
  const { sites, helpers } = scanInvalidHistory(files, INVALID_HISTORY_REASONS, { packageImports: CORE_IMPORTS });
  assert.ok(sites.length >= 90, "the scan finds Core's INVALID_HISTORY sites: " + sites.length);
  const pending = pendingOf(sites, files);
  assert.deepEqual(pending.filter((p) => p.site === undefined).map((p) => p.entry.file + " " + p.entry.source), [], "a pending entry that is not a flagged site (remove it)");
  const waived = new Set(pending.map((p) => p.site));
  const missing = sites.filter((s) => !s.ok && !waived.has(s));
  assert.deepEqual(missing.map((s) => s.where + " (" + s.label + "): " + s.why), [], "INVALID_HISTORY without a closed reason");
  // The helpers are found by the scan (their calls are the sites), not listed: these three at least.
  for (const name of ["invalid", "refuse", "fail"]) assert.ok(helpers.some((h) => h.name === name), "the scan finds the helper " + name + ": " + JSON.stringify(helpers));
});

test("MR-346 (M1): the reference reader's fail(code, ...) calls (continuity-directory.ts) give closed codes, also when not a literal", () => {
  const files = coreFiles().filter((f) => f.name.endsWith("/continuity-directory.ts") || f.name.endsWith("/history-reader-text.ts"));
  const { sites, helpers } = scanInvalidHistory(files, INVALID_HISTORY_REASONS, { packageImports: CORE_IMPORTS });
  assert.ok(helpers.some((h) => h.name === "fail" && h.kind === "reason" && h.param === 0), "fail forwards its first parameter as the reason: " + JSON.stringify(helpers));
  const calls = sites.filter((s) => s.label === "fail");
  assert.ok(calls.length >= 10, "the fail calls are found: " + calls.length);
  assert.deepEqual(calls.filter((s) => !s.ok).map((s) => s.where + ": " + s.why), [], "a fail call whose code is not closed");
  // Non-literal arguments are judged: a conditional passes only with every arm in the set; a variable never does.
  const probe = scanInvalidHistory([{ name: "probe/continuity-directory.ts", text: files.find((f) => f.name.endsWith("/continuity-directory.ts")).text +
    '\nexport const probe = (code: string) => { const x = code.trim(); fail(code === "A" ? "STORE_NOT_FOUND" : x, "m"); fail(x, "m"); fail(code === "A" ? "STORE_NOT_FOUND" : "NOT_A_CODE", "m"); };\n' }]);
  assert.equal(probe.sites.filter((s) => s.label === "fail" && !s.ok).length, 3, "three bad non-literal fail calls are flagged");
});

// The reviewer's seven shapes (REVIEW.md finding 1) and more, given to the same scanner: each bad one is flagged, each good one passes.
const FIXTURE_HEAD = 'import { EngineError } from "./errors.ts";\nimport { IronTrellisError, requireCondition } from "./input.ts";\nimport { closedReason } from "./history-reader-text.ts";\n';
const BAD = {
  "single-quoted site without a reason": "export function a() { throw new EngineError('INVALID_HISTORY', 'history file shrank during read'); }",
  "invalid(reason, { reason }): the message parameter as reason": 'const invalid = (reason: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", reason, detail);\nexport function b(reason: string) { throw invalid(reason, { reason }); }\nb("record 3: bad");',
  "a ternary with a code on one arm only": 'export function c(x: boolean, other: string) { throw new EngineError("INVALID_HISTORY", "m", { reason: x ? "HASH_CHAIN" : other }); }\nc(true, "free text");',
  "a code only inside a comment": 'export function d() { throw new EngineError("INVALID_HISTORY", "m", { position: 1 /* reason: "HASH_CHAIN" */ }); }',
  "{ reason: innerReason } unchecked": 'export function e(error: unknown) { const innerReason = (error as { reason?: string }).reason; throw new EngineError("INVALID_HISTORY", "m", { reason: innerReason }); }',
  "requireCondition(cond, \"INVALID_HISTORY\")": 'export function f(cond: boolean) { requireCondition(cond, "INVALID_HISTORY"); }',
  "an escaped message string": 'export function g() { throw new EngineError("INVALID_HISTORY", "a \\"quoted\\" ) reason: \\"HASH_CHAIN\\" {"); }',
  "an escaped code literal": "export function h() { throw new EngineError('INVALID\\u005FHISTORY', 'm'); }",
  "a reason outside the set": 'export function i() { throw new EngineError("INVALID_HISTORY", "m", { reason: "NOT_A_REASON" }); }',
  "IronTrellisError without detail": 'export function j() { throw new IronTrellisError("INVALID_HISTORY"); }',
  "a spread after the reason that may replace it": 'export function k(extra: object) { const more = extra; throw new EngineError("INVALID_HISTORY", "m", { reason: "HASH_CHAIN", ...more }); }',
  "a helper of a helper given a free text": 'const invalid = (m: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", m, detail);\nconst refuse = (q: number, m: string, closed?: string): never => { throw invalid(m, { position: q, reason: closed }); };\nexport const l = (t: string) => refuse(1, "x", t);',
  "a helper used as a value": 'const invalid = (m: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", m, detail);\nexport const m = ["a"].map(invalid);',
  "two helpers of one name that forward different arguments": 'const invalid = (m: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", m, detail);\nexport function p() { const invalid = (code: string, m: string): EngineError => new EngineError("INVALID_HISTORY", m, { reason: code }); return invalid("HASH_CHAIN", "m"); }\nexport const q = () => invalid("x", { reason: "FILE_SHRANK" });',
  "the code given to a call the scan does not know": 'const make = (c: string) => new EngineError(c as never, "m");\nexport const n = () => make("INVALID_HISTORY");',
};
const GOOD = {
  "a literal reason": 'export function a() { throw new EngineError("INVALID_HISTORY", "m", { position: 0, reason: "HASH_CHAIN" }); }',
  "a reason after a spread": 'const at0 = { position: 0 };\nexport function b() { throw new EngineError("INVALID_HISTORY", "m", { ...at0, reason: "BYTE_ORDER_MARK" }); }',
  "a ternary with codes on both arms": 'export function c(x: boolean) { throw new EngineError("INVALID_HISTORY", "m", { reason: x ? "HASH_CHAIN" : "RECORD_INTEGRITY" }); }',
  "closedReason of a passed-on value": 'export function d(error: unknown) { const inner = (error as { reason?: unknown }).reason; throw new EngineError("INVALID_HISTORY", "m", { reason: closedReason(inner) }); }',
  "a helper whose calls give literal reasons": 'const invalid = (m: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", m, detail);\nexport const e = () => invalid("x", { reason: "FILE_SHRANK" });',
  "requireCondition with a closed reason": 'export function f(cond: boolean) { requireCondition(cond, "INVALID_HISTORY", { reason: "STORE_INVARIANT" }); }',
  "IronTrellisError with a closed reason": 'export function g() { throw new IronTrellisError("INVALID_HISTORY", false, undefined, { reason: "HISTORY_REJECTED", code: "X" }); }',
  "a helper of a helper given closed codes": 'const invalid = (m: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", m, detail);\nconst refuse = (q: number, m: string, closed?: unknown): never => { throw invalid(m, { position: q, reason: closedReason(closed) }); };\nconst fail = (code: string, m: string): never => { throw invalid(m, { reason: code }); };\nexport const h = () => { refuse(1, "x"); fail("SEGMENT_CORRUPT", "m"); };',
};
test("MR-346 (M1): the scanner flags every bad shape and passes every good one (negative self-test)", () => {
  for (const [name, body] of Object.entries(BAD)) {
    const { sites } = scanInvalidHistory([{ name: "fixture/bad.ts", text: FIXTURE_HEAD + body + "\n" }]);
    assert.ok(sites.some((s) => !s.ok), "flagged: " + name + " " + JSON.stringify(sites));
  }
  for (const [name, body] of Object.entries(GOOD)) {
    const { sites } = scanInvalidHistory([{ name: "fixture/good.ts", text: FIXTURE_HEAD + body + "\n" }]);
    assert.ok(sites.length > 0, "found: " + name);
    assert.deepEqual(sites.filter((s) => !s.ok), [], "passes: " + name);
  }
  // closedReason passes only when it is Core's (imported from history-reader-text.ts).
  const own = scanInvalidHistory([{ name: "fixture/own.ts", text: 'const closedReason = (x: unknown) => x;\nexport const a = (y: string) => { throw new EngineError("INVALID_HISTORY", "m", { reason: closedReason(y) }); };\n' }]);
  assert.ok(own.sites.some((s) => !s.ok), "a local closedReason does not pass");
});

// MR-355 (N2): shapes the first AST guard could not see. Each mutant must be flagged; each good shape must pass. The fixtures carry
// their own errors.ts (EngineError with a string code), so the type checker sees what Core's would.
const STUB_ERRORS = 'export class EngineError extends Error {\n  readonly code: string; readonly detail: unknown;\n  constructor(code: string, message: string, detail?: unknown) { super(message); this.code = code; this.detail = detail; }\n}\n';
const STUB_FILES = [{ name: "fixture/errors.ts", text: STUB_ERRORS }];
const HEAD_N2 = 'import { EngineError } from "./errors.ts";\nimport { closedReason } from "./history-reader-text.ts";\n';
const HELPER_X = 'import { EngineError } from "./errors.ts";\nexport const invalid = (m: string, detail?: unknown): EngineError => new EngineError("INVALID_HISTORY", m, detail);\nexport const direct = () => invalid("x", { reason: "FILE_SHRANK" });\n';
const one = (body) => [...STUB_FILES, { name: "fixture/n2.ts", text: HEAD_N2 + body + "\n" }];
const FIXTURE_IMPORTS = { root: "fixture/", imports: { "#helpers": { types: "./dist/x.d.ts", default: "./dist/x.js" } } };
const BAD_N2 = {
  "1a. the code in a local const": one('const c = "INVALID_HISTORY";\nexport const a = () => new EngineError(c, "m");'),
  "1b. the code in a ternary": one('export const b = (x: boolean) => new EngineError(x ? "INVALID_HISTORY" : "READ_UNAVAILABLE", "m");'),
  "1c. the code from another value (could be INVALID_HISTORY)": one('export const c = (e: { code: string }) => new EngineError(e.code, "m");'),
  "1d. the code through a const of a const": one('const base = "INVALID_HISTORY";\nconst c = base;\nexport const d = () => new EngineError(c, "m", { position: 1 });'),
  "2a. Object.assign(err, { detail }) without a closed reason": one('export const e = () => { const err = new EngineError("INVALID_HISTORY", "m", { reason: "HASH_CHAIN" }); Object.assign(err, { detail: { position: 1 } }); return err; };'),
  "2b. Object.assign(err.detail, { reason }) with free text": one('export const f = (t: string) => { const err = new EngineError("INVALID_HISTORY", "m", { reason: "HASH_CHAIN" }); Object.assign(err.detail as object, { reason: t }); return err; };'),
  "2c. err.detail = ... after construction": one('export const g = () => { const err = new EngineError("INVALID_HISTORY", "m", { reason: "HASH_CHAIN" }); (err as { detail: unknown }).detail = { position: 1 }; return err; };'),
  "2d. err.detail.reason = ... after construction": one('export const h = (t: string) => { const err = new EngineError("INVALID_HISTORY", "m", { reason: "HASH_CHAIN" }); (err.detail as { reason: string }).reason = t; return err; };'),
  "2e. err.code = INVALID_HISTORY after construction": one('export const i = () => { const err = new EngineError("READ_UNAVAILABLE", "m"); (err as { code: string }).code = "INVALID_HISTORY"; return err; };'),
  "2f. Object.assign(new Error(), { code: INVALID_HISTORY })": one('export const j = () => Object.assign(new Error("m"), { code: "INVALID_HISTORY" });'),
};
const BAD_N2_MULTI = {
  "3a. a helper called through a namespace import": [...STUB_FILES, { name: "fixture/x.ts", text: HELPER_X }, { name: "fixture/y.ts", text: 'import * as h from "./x.ts";\nexport const k = () => h.invalid("m", { position: 1 });\n' }],
  "3b. a helper called through a re-export": [...STUB_FILES, { name: "fixture/x.ts", text: HELPER_X }, { name: "fixture/y.ts", text: 'export { invalid } from "./x.ts";\n' }, { name: "fixture/z.ts", text: 'import { invalid } from "./y.ts";\nexport const l = () => invalid("m", { position: 1 });\n' }],
  "3c. a helper called through a package import (#...)": [...STUB_FILES, { name: "fixture/src/x.ts", text: HELPER_X.replace('"./errors.ts"', '"../errors.ts"') }, { name: "fixture/src/z.ts", text: 'import { invalid } from "#helpers";\nexport const n = () => invalid("m", { position: 1 });\n' }],
};
const GOOD_N2 = {
  "a const code that is not INVALID_HISTORY": one('const c = "READ_UNAVAILABLE";\nexport const a = () => new EngineError(c, "m");'),
  "a ternary code with a closed reason": one('export const b = (x: boolean) => new EngineError(x ? "INVALID_HISTORY" : "READ_UNAVAILABLE", "m", { reason: "HASH_CHAIN" });'),
  "Object.assign(err.detail, { reason: closed })": one('export const c = () => { const err = new EngineError("INVALID_HISTORY", "m", { reason: "HASH_CHAIN" }); Object.assign(err.detail as object, { reason: "RECORD_INTEGRITY" }); return err; };'),
  "err.detail = { reason: closedReason(x) }": one('export const d = (x: unknown) => { const err = new EngineError("INVALID_HISTORY", "m", { reason: "HASH_CHAIN" }); (err as { detail: unknown }).detail = { reason: closedReason(x) }; return err; };'),
  "a namespace call with a closed reason": [...STUB_FILES, { name: "fixture/x.ts", text: HELPER_X }, { name: "fixture/y.ts", text: 'import * as h from "./x.ts";\nexport const k = () => h.invalid("m", { reason: "HASH_CHAIN" });\n' }],
};
test("MR-355 (N2): codes through a variable or ternary, Object.assign and later assignments, namespace, re-export and #imports are seen", () => {
  const unflagged = [];
  for (const [name, files] of [...Object.entries(BAD_N2), ...Object.entries(BAD_N2_MULTI)]) {
    const { sites } = scanInvalidHistory(files, INVALID_HISTORY_REASONS, { packageImports: FIXTURE_IMPORTS });
    if (!sites.some((s) => !s.ok)) unflagged.push(name + " " + JSON.stringify(sites));
  }
  assert.deepEqual(unflagged, [], "every N2 mutant is flagged");
  for (const [name, files] of Object.entries(GOOD_N2)) {
    const { sites } = scanInvalidHistory(files, INVALID_HISTORY_REASONS, { packageImports: FIXTURE_IMPORTS });
    assert.deepEqual(sites.filter((s) => !s.ok), [], "passes: " + name);
  }
});

test("MR-346 (L7): closedReason gives a code of the set as is and READER_FAILURE for anything else", () => {
  for (const code of INVALID_HISTORY_REASONS) assert.equal(closedReason(code), code);
  for (const other of [undefined, null, 3, "", "ERR_STRING_TOO_LONG", "hash_chain", "HASH_CHAIN ", {}]) assert.equal(closedReason(other), "READER_FAILURE");
});

// MR-430 L-8 (expectation flip): since MR-428 the store refuses a duplicate member as DUPLICATE_KEY, never UNPARSABLE, so the
// strict parser's DUPLICATE_KEY is no longer a parserCode the store passes on.
test("MR-346 (L6), MR-430 L-8: UNPARSABLE's meaning lists every parserCode the store passes on (the strict parser's codes but DUPLICATE_KEY), and only those", () => {
  const listed = INVALID_HISTORY_REASON_MEANINGS.UNPARSABLE.split(": ")[1].replace(/\.$/, "").split(/, | or /);
  assert.deepEqual(listed, STRICT_JSON_CODES.filter((code) => code !== "DUPLICATE_KEY"));
});

test("MR-342, MR-346 (L9): the refusal reference lists exactly the closed set, each code with its meaning, word for word", () => {
  const ref = fs.readFileSync(path.join(ROOT, "docs/reference/REFUSALS.md"), "utf8");
  const at = ref.indexOf("### What each `INVALID_HISTORY` subreason means");
  assert.ok(at >= 0, "the section is in docs/reference/REFUSALS.md (scripts/generate-refusals.mjs)");
  const section = ref.slice(at).split("\n### ")[0];
  const rows = section.split("\n").filter((l) => /^\| `[A-Z][A-Z0-9_]*` \|/.test(l)).map((l) => /^\| `([A-Z][A-Z0-9_]*)` \| (.*) \|$/.exec(l));
  assert.ok(rows.every((r) => r !== null), "every row is | code | meaning |");
  assert.deepEqual(rows.map((r) => r[1]), [...INVALID_HISTORY_REASONS], "the listed codes are the set, in its order");
  for (const r of rows) assert.equal(r[2], INVALID_HISTORY_REASON_MEANINGS[r[1]], "the meaning of " + r[1] + ", word for word");
  assert.equal(new Set(INVALID_HISTORY_REASONS).size, INVALID_HISTORY_REASONS.length);
});
