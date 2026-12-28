#!/usr/bin/env node
/**
 * f22 step 1 (LAYER-DESIGN-02 §8.1): the refusal-site scan, report mode.
 *
 * A TypeScript program per package (the package's own tsconfig.json, the repo's typescript) with the type checker, over
 * packages/{core,cli,mcp-gateway,hooks,witness,mcp-evidence}/src, and (MR-182) a second allowJs program over each package's
 * JavaScript sources under src (mcp-gateway's 18 .mjs files). It lists every refusal site:
 *  - every construction of an error class: any class whose base-type chain reaches the standard library's Error (found by
 *    the checker, so EngineError seen through core's .d.ts counts as well as a local class); plain "new Error" is its own
 *    kind and is counted per package (the ratchet of §8.1);
 *  - "Object.assign(new Error(...), {code})";
 *  - calls of local factories, found by symbol resolution, not by name: a function is a factory when it returns or throws
 *    an error it constructs and passes one of its own parameters as the code, reason or detail (data.ts fail, check,
 *    snapshot2 invalid, packed-namespace tampered, ...), or when it passes its parameter on to another factory as the code.
 *    A local function that merely shares a factory's name (snapshot-output.ts fail) is not one, because its symbol differs;
 *  - value-returned refusals: object literals with status: "REFUSED".
 * Each site is {package, file, line, kind, code|null, reason|null, computed, detailKind, ...}. A code that is not one string
 * literal is "computed"; where the checker gives it a union of string literals, those values are listed (codeValues).
 *
 *   node scripts/refusal-scan.mjs [--out <file>] [--root <repo>]            report: writes refusal-paths.json, exits 0
 *   node scripts/refusal-scan.mjs --check [--root <repo>]                   ENFORCING (f22 step 6): exits 1 on any finding
 *                                                                          (f25: and on a refusal output path with no writer)
 *   node scripts/refusal-scan.mjs --write-registry [--root <repo>]          rewrites scripts/refusal-registry.json from the tree
 *
 * f22 step 6 (LAYER-DESIGN-02 §8.1, MR-193): checkRegistry() compares a scan with scripts/refusal-registry.json, the closed
 * table of record. A finding, each with its file:line:
 *  - a (code, reason) pair that the registry does not list for that package, and a listed pair that the package no longer
 *    raises (compared by package, code and exact reason);
 *  - a computed code (a code that is not one literal) outside the registry's named rethrow list, or a listed entry whose
 *    count changed; each entry has a reason string;
 *  - a package whose plain "throw new Error" count is above its ratchet (the count may only fall), or below it (lower the
 *    ratchet to the new count, so it can never rise again);
 *  - MR-193: refusal text built from a caught error's own message (X.message, String(X), `${X}`, or X passed on) at a site
 *    whose text leaves the program (an authored class, a hook, witness or evidence error, or a status: "REFUSED" value),
 *    outside the registry's listed sites (each with a reason and a count). M5 (FABLE-REVIEW-01, MR-212): also X.stack,
 *    X.cause and X.cause.message, one local-variable hop (const m = e.message; then m in the text), and any read of an
 *    error's message or stack through an own-data helper (own(e, "message"), ownData(e, "message")) that is not only
 *    compared or tested (a "message-read" site: no refusal of its own, listed in the message-flow list).
 * --write-registry keeps every reason already written; a new entry gets the reason "TODO", which checkRegistry refuses.
 */
import { createRequire } from "node:module";
import { readFileSync, writeFileSync, readdirSync, existsSync } from "node:fs";
import { join, relative, dirname, sep } from "node:path";
export const REGISTRY_FILE = "scripts/refusal-registry.json";
/** Classes whose text the surfaces print (LAYER-DESIGN-02 §5: site-authored text); in hooks, witness and evidence every class is. */
const AUTHORED_TEXT_CLASSES = new Set(["GatewayError", "CliError", "UsageError", "InputError", "ConfigError", "DataError", "HttpError", "NoteError", "HookConfigError", "HookError", "PrivateFileError"]);
const AUTHORED_PACKAGES = new Set(["hooks", "witness", "mcp-evidence"]);
/** MR-193: names a caught error usually has (besides a catch-clause binding and a value the checker types as an error class). */
const CAUGHT_NAME = /^(e|err|error|cause|caught|inner|failure|thrown|closeError|secondary|primary)$/;
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";

export const PACKAGES = Object.freeze(["core", "cli", "mcp-gateway", "hooks", "witness", "mcp-evidence"]);
const BUILTIN_ERRORS = new Set(["Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError", "URIError", "AggregateError"]);
const PATHISH = /path|file|dir|target|history|storage|location|root|config/i;
const CODE_TOKEN = /^[A-Z][A-Z0-9_]{2,63}$/;

const posix = (p) => p.split(sep).join("/");

function loadTypeScript(root) {
  // The repo's typescript, as each package's devDependency installs it.
  for (const pkg of PACKAGES) {
    const manifest = join(root, "packages", pkg, "package.json");
    if (!existsSync(manifest)) continue;
    try { return createRequire(manifest)("typescript"); } catch { /* next */ }
  }
  throw new Error("typescript is not installed in any scanned package (run pnpm install first)");
}

/** Scan one repo tree; returns {sites, factories, counts, notes}. */
export function scanRefusals({ root = fileURLToPath(new URL("..", import.meta.url)), packages = PACKAGES } = {}) {
  const ts = loadTypeScript(root);
  const sites = [], factoriesOut = [], notes = [];
  for (const pkg of packages) {
    const pkgDir = join(root, "packages", pkg);
    const configPath = join(pkgDir, "tsconfig.json");
    const read = ts.readConfigFile(configPath, ts.sys.readFile);
    if (read.error) throw new Error(pkg + ": " + ts.flattenDiagnosticMessageText(read.error.messageText, "\n"));
    const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, pkgDir);
    // MR-182 (2): the JavaScript sources under src (mcp-gateway's 18 .mjs files) are scanned too, in a second program with
    // allowJs and the same checker rules (JSDoc and inferred types; a class's base-type chain still reaches the lib's Error).
    const jsSources = walkFiles(join(pkgDir, "src")).filter((f) => /\.(mjs|js|cjs)$/.test(f));
    const programs = [ts.createProgram({ rootNames: parsed.fileNames, options: { ...parsed.options, noEmit: true } })];
    if (jsSources.length > 0) programs.push(ts.createProgram({ rootNames: jsSources, options: { allowJs: true, checkJs: false, noEmit: true, skipLibCheck: true,
      target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, maxNodeModuleJsDepth: 0,
      allowImportingTsExtensions: true, types: ["node"], typeRoots: parsed.options.typeRoots } }));
    for (const [programIndex, program] of programs.entries()) {
    const checker = program.getTypeChecker();
    const srcDir = join(pkgDir, "src") + sep;
    const files = program.getSourceFiles().filter((f) => !f.isDeclarationFile && f.fileName.split("/").join(sep).startsWith(srcDir) &&
      (programIndex === 0 ? !/\.(mjs|js|cjs)$/.test(f.fileName) : /\.(mjs|js|cjs)$/.test(f.fileName)));
    const rel = (sf) => posix(relative(root, sf.fileName));
    const lineOf = (node) => node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).line + 1;
    const isLib = (decl) => program.isSourceFileDefaultLibrary(decl.getSourceFile()) || /[\\/]typescript[\\/]lib[\\/]lib\./.test(decl.getSourceFile().fileName);

    /** The error class a type is, or undefined: its own name and the name of the lib error at the root of its chain. */
    const errorInfoCache = new Map();
    function errorInfo(type) {
      if (type === undefined) return undefined;
      const sym = type.getSymbol?.() ?? type.symbol;
      if (sym === undefined) return undefined;
      if (errorInfoCache.has(sym)) return errorInfoCache.get(sym);
      errorInfoCache.set(sym, undefined);
      let result;
      const name = sym.getName();
      const decls = sym.getDeclarations() ?? [];
      if (BUILTIN_ERRORS.has(name) && decls.some(isLib)) result = { name, root: name, builtin: true };
      else {
        const target = type.target ?? type;
        if (target.isClassOrInterface?.()) {
          for (const base of checker.getBaseTypes(target)) {
            const b = errorInfo(base);
            if (b !== undefined) { result = { name, root: b.root, builtin: false }; break; }
          }
        }
      }
      if (result !== undefined) {
        const d = decls[0];
        result.declaredIn = d === undefined ? null : posix(relative(root, d.getSourceFile().fileName));
      }
      errorInfoCache.set(sym, result);
      return result;
    }
    const literalValues = (expr) => {
      if (expr === undefined) return undefined;
      const type = checker.getTypeAtLocation(expr);
      const parts = type.isUnion() ? type.types : [type];
      if (parts.length > 0 && parts.every((p) => p.isStringLiteral())) return [...new Set(parts.map((p) => p.value))].sort();
      return null;
    };
    const boolLiteral = (expr) => expr === undefined ? undefined : expr.kind === ts.SyntaxKind.TrueKeyword ? true : expr.kind === ts.SyntaxKind.FalseKeyword ? false : null;
    const textOf = (expr) => {
      if (expr === undefined) return { detailKind: "none", text: null, pathInterpolation: false };
      if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return { detailKind: "literal", text: expr.text, pathInterpolation: false };
      if (ts.isTemplateExpression(expr)) {
        let text = expr.head.text, pathy = false;
        for (const span of expr.templateSpans) {
          const src = span.expression.getText();
          if (PATHISH.test(src)) pathy = true;
          text += "{{" + src + "}}" + span.literal.text;
        }
        return { detailKind: "template", text, pathInterpolation: pathy };
      }
      if (ts.isObjectLiteralExpression(expr)) return { detailKind: "object", text: null, pathInterpolation: false };
      if (expr.kind === ts.SyntaxKind.UndefinedKeyword || (ts.isIdentifier(expr) && expr.text === "undefined")) return { detailKind: "none", text: null, pathInterpolation: false };
      return { detailKind: "computed", text: null, pathInterpolation: PATHISH.test(expr.getText()) };
    };
    const objectProps = (expr) => {
      const out = {};
      if (expr === undefined || !ts.isObjectLiteralExpression(expr)) return undefined;
      for (const p of expr.properties) {
        if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) out[p.name.text] = p.initializer;
        else if (ts.isShorthandPropertyAssignment(p)) out[p.name.text] = p.name;
      }
      return out;
    };
    /** MR-193: the snippets in `exprs` that put a caught error's own text into the refusal: X.message, String(X), `${X}`, or X itself. */
    const unwrap = (e) => { while (e !== undefined && (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || (ts.isTypeAssertionExpression && ts.isTypeAssertionExpression(e)))) e = e.expression; return e; };
    const caughtLike = (expr) => {
      const e = unwrap(expr);
      if (e === undefined || !ts.isIdentifier(e)) return false;
      const sym = checker.getSymbolAtLocation(e);
      const decl = sym?.valueDeclaration ?? sym?.getDeclarations()?.[0];
      if (decl !== undefined && ts.isVariableDeclaration(decl) && decl.parent !== undefined && ts.isCatchClause(decl.parent)) return true;
      let type;
      try { type = checker.getTypeAtLocation(e); } catch { return false; }
      // A string (a closed token such as causeToken()'s) is never a caught error object.
      if ((type.flags & ts.TypeFlags.StringLike) !== 0) return false;
      if (CAUGHT_NAME.test(e.text)) return true;
      try { return errorInfo(type) !== undefined; } catch { return false; }
    };
    /** M5 (FABLE-REVIEW-01): the initializer of the local variable an identifier names (const m = e.message), or undefined.
     * Only a variable declared with an initializer outside a catch clause; a property name is not a variable. */
    const hopInitializer = (id) => {
      const p = id.parent;
      if (p !== undefined && ((ts.isPropertyAccessExpression(p) && p.name === id) || (ts.isPropertyAssignment(p) && p.name === id))) return undefined;
      let sym;
      try { sym = p !== undefined && ts.isShorthandPropertyAssignment(p) && p.name === id ? checker.getShorthandAssignmentValueSymbol(p) : checker.getSymbolAtLocation(id); } catch { return undefined; }
      const decl = sym?.valueDeclaration;
      if (decl === undefined || !ts.isVariableDeclaration(decl) || decl.initializer === undefined || (decl.parent !== undefined && ts.isCatchClause(decl.parent))) return undefined;
      return decl.initializer;
    };
    /** `text`: the argument that is the refusal's text (only it is a flow when it is the caught error itself). `hop`: follow
     * one local variable (FABLE-REVIEW-01 M5): an identifier whose initializer is itself a flow is one ("m = e.message"). */
    const messageFlows = (exprs, text, hop = true) => {
      const found = [];
      const visit = (n, top) => {
        if (n === undefined) return;
        // M5: a caught error's cause's message, its cause, and its stack are its own text too.
        if (ts.isPropertyAccessExpression(n) && n.name.text === "message" && ts.isPropertyAccessExpression(unwrap(n.expression)) && unwrap(n.expression).name.text === "cause" && caughtLike(unwrap(n.expression).expression)) { found.push(n.getText()); return; }
        if (ts.isPropertyAccessExpression(n) && (n.name.text === "stack" || n.name.text === "cause") && caughtLike(n.expression)) { found.push(n.getText()); return; }
        if (ts.isPropertyAccessExpression(n) && n.name.text === "message" && caughtLike(n.expression)) { found.push(n.getText()); return; }
        if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "String" && n.arguments.length === 1 && caughtLike(n.arguments[0])) { found.push(n.getText()); return; }
        if (ts.isTemplateSpan(n) && caughtLike(n.expression)) { found.push("${" + n.expression.getText() + "}"); return; }
        if (top && n === text && caughtLike(n)) { found.push(n.getText()); return; }
        if (hop && ts.isIdentifier(n)) {
          const init = hopInitializer(n);
          if (init !== undefined) for (const flow of messageFlows([init], top && n === text ? init : undefined, false)) found.push(n.text + " = " + flow);
          return;
        }
        // A comparison only reads the message (error.message !== code): not a flow by itself.
        if (ts.isBinaryExpression(n) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(n.operatorToken.kind)) return;
        if (ts.isConditionalExpression(n)) { visit(n.whenTrue, false); visit(n.whenFalse, false); return; }
        // A function written inside the argument (a callback) is its own scope.
        if (ts.isFunctionLike(n)) return;
        ts.forEachChild(n, (c) => visit(c, false));
      };
      for (const e of exprs) visit(e, true);
      return [...new Set(found.map((t) => t.replace(/\s+/g, " ").slice(0, 120)))];
    };
    /** M5: a value that is only compared (===, !==), typed (typeof) or tested (X.test(v), X.has(v), X.includes(v)) is read, not printed. */
    const onlyTested = (node) => {
      let n = node;
      while (n.parent !== undefined && (ts.isParenthesizedExpression(n.parent) || ts.isAsExpression(n.parent) || ts.isNonNullExpression(n.parent))) n = n.parent;
      const p = n.parent;
      if (p === undefined) return false;
      if (ts.isTypeOfExpression(p)) return true;
      if (ts.isBinaryExpression(p) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(p.operatorToken.kind)) return true;
      return ts.isCallExpression(p) && p.arguments.includes(n) && ts.isPropertyAccessExpression(p.expression) && ["test", "has", "includes"].includes(p.expression.name.text);
    };
    const enclosingFunction = (node) => {
      for (let n = node.parent; n !== undefined; n = n.parent) if (ts.isFunctionLike(n) && n.body !== undefined) return n;
      return undefined;
    };
    const functionName = (fn) => {
      if (fn.name !== undefined && ts.isIdentifier(fn.name)) return fn.name.text;
      if (ts.isVariableDeclaration(fn.parent) && ts.isIdentifier(fn.parent.name)) return fn.parent.name.text;
      if (ts.isPropertyAssignment(fn.parent) && ts.isIdentifier(fn.parent.name)) return fn.parent.name.text;
      return null;
    };
    /** The index of fn's parameter that expr is (an identifier bound to it), or -1. */
    const paramIndex = (fn, expr) => {
      if (fn === undefined || expr === undefined || !ts.isIdentifier(expr)) return -1;
      const sym = checker.getSymbolAtLocation(expr);
      const decl = sym?.valueDeclaration;
      if (decl === undefined || !ts.isParameter(decl) || decl.parent !== fn) return -1;
      return fn.parameters.indexOf(decl);
    };
    const returned = (node, fn) => {
      let n = node;
      while (n.parent !== undefined && (ts.isParenthesizedExpression(n.parent) || ts.isAsExpression(n.parent) || ts.isSatisfiesExpression?.(n.parent))) n = n.parent;
      const p = n.parent;
      return p !== undefined && ((ts.isReturnStatement(p) && enclosingFunction(p) === fn) || (fn !== undefined && fn.body === n));
    };
    /** The argument for each named parameter of a resolved call or construction. */
    const argsByName = (call) => {
      const sig = checker.getResolvedSignature(call);
      const out = { params: [], byName: {}, paramTypes: {} };
      const decl = sig?.getDeclaration?.() ?? sig?.declaration;
      const params = sig?.getParameters() ?? [];
      params.forEach((p, i) => {
        const name = p.getName();
        out.params.push(name);
        const pd = p.valueDeclaration;
        out.paramTypes[name] = pd !== undefined && pd.type !== undefined ? pd.type.getText() : (pd !== undefined ? checker.typeToString(checker.getTypeOfSymbolAtLocation(p, pd)) : null);
        const arg = call.arguments?.[i];
        out.byName[name] = { index: i, arg, initializer: pd !== undefined && ts.isParameter(pd) ? pd.initializer : undefined };
      });
      out.declaration = decl;
      return out;
    };
    const codeFromClass = (type) => {
      const prop = type.getProperty?.("code");
      if (prop === undefined) return undefined;
      const decl = prop.valueDeclaration ?? prop.getDeclarations()?.[0];
      if (decl === undefined) return undefined;
      const t = checker.getTypeOfSymbolAtLocation(prop, decl);
      const parts = t.isUnion() ? t.types : [t];
      if (parts.every((p) => p.isStringLiteral())) return parts.map((p) => p.value).sort();
      // A class that assigns this.code = "LITERAL" in its constructor.
      const cls = type.symbol?.valueDeclaration;
      if (cls !== undefined && ts.isClassLike(cls)) {
        const values = new Set();
        const visit = (n) => {
          if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(n.left) && n.left.expression.kind === ts.SyntaxKind.ThisKeyword && n.left.name.text === "code" && ts.isStringLiteral(n.right)) values.add(n.right.text);
          ts.forEachChild(n, visit);
        };
        visit(cls);
        if (values.size > 0) return [...values].sort();
      }
      return undefined;
    };

    // Pass 1: constructions, Object.assign errors, REFUSED literals; and the factories.
    const factories = new Map(); // fn node -> {name, file, line, codeParam, reasonParam, detailParam, fixed: {...}}
    const calls = [];
    const constructions = [];
    for (const sf of files) {
      const visit = (node) => {
        if (ts.isNewExpression(node)) {
          const info = errorInfo(checker.getTypeAtLocation(node));
          if (info !== undefined) constructions.push({ node, info, sf });
        } else if (ts.isCallExpression(node)) {
          calls.push({ node, sf });
          // M5 (FABLE-REVIEW-01): an error's message or stack read through an own-data helper (own(e, "message"),
          // ownData(error, "message")), anywhere, unless it is only compared or tested: a site of its own, listed in the
          // registry's message-flow list with its reason (the INVALID_HISTORY rows print Core's plain reason this way).
          const callee = ts.isPropertyAccessExpression(node.expression) ? node.expression.name : node.expression;
          const key = node.arguments[1];
          if (ts.isIdentifier(callee) && /^own(Data)?$/.test(callee.text) && key !== undefined && ts.isStringLiteral(key) && (key.text === "message" || key.text === "stack") && !onlyTested(node)) {
            sites.push({ package: pkg, file: rel(sf), line: lineOf(node), kind: "message-read", class: null, factory: null, messageFlow: [node.getText().replace(/\s+/g, " ").slice(0, 120)], textLeaves: true,
              code: null, reason: null, computed: false, codeValues: null, codeExpr: null, detailKind: "none", text: null, pathInterpolation: false, mayHaveCommitted: null });
          }
        }
        else if (ts.isObjectLiteralExpression(node)) {
          const props = objectProps(node);
          const status = props?.status;
          if (status !== undefined && ts.isStringLiteral(status) && status.text === "REFUSED") {
            const codeExpr = props.reason ?? props.code;
            const values = literalValues(codeExpr);
            const detail = textOf(props.detail ?? props.message);
            const flows = messageFlows(Object.entries(props).filter(([k]) => !["status", "reason", "code"].includes(k)).map(([, v]) => v), props.detail ?? props.message);
            sites.push({ package: pkg, file: rel(sf), line: lineOf(node), kind: "refused-literal", class: null, factory: null, spread: node.properties.some((p) => ts.isSpreadAssignment(p)),
              messageFlow: flows.length === 0 ? null : flows,
              code: values?.length === 1 ? values[0] : null, reason: null, computed: !(values?.length === 1), codeValues: values ?? null,
              codeExpr: codeExpr === undefined ? null : codeExpr.getText().slice(0, 160), detailKind: detail.detailKind, text: detail.text,
              pathInterpolation: detail.pathInterpolation, mayHaveCommitted: null, keys: Object.keys(props) });
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
    }
    for (const c of constructions) {
      const { node, info, sf } = c;
      const a = argsByName(node);
      const fn = enclosingFunction(node);
      const pick = (...names) => { for (const n of names) if (a.byName[n] !== undefined) return a.byName[n]; return undefined; };
      const codeA = pick("code"), reasonA = pick("reason"), msgA = pick("detail", "message", "msg", "text");
      // EngineError/IronTrellisError: message is the text; detail (unknown) is an object that may carry reason.
      const textArg = a.byName.message !== undefined ? a.byName.message : (a.paramTypes.detail !== undefined && /string/.test(a.paramTypes.detail ?? "") ? a.byName.detail : msgA);
      const objArg = a.byName.detail !== undefined && textArg !== a.byName.detail ? a.byName.detail : (a.byName.context ?? undefined);
      const props = objectProps(objArg?.arg);
      const reasonExpr = reasonA?.arg ?? props?.reason;
      // A factory: a named function that passes its own parameter as the code, reason or text, or a small function with
      // parameters that returns the error it builds (historySizeError, tampered).
      const flowsFromParam = [codeA, reasonA, textArg].some((x) => x !== undefined && paramIndex(fn, x.arg) >= 0) || (props?.reason !== undefined && paramIndex(fn, props.reason) >= 0);
      const isFactory = fn !== undefined && functionName(fn) !== null && (flowsFromParam || (returned(node, fn) && fn.parameters.length > 0 && isSmall(fn)));
      let codeValues = codeA === undefined ? codeFromClass(checker.getTypeAtLocation(node)) ?? null : literalValues(codeA.arg ?? codeA.initializer);
      if (codeA !== undefined && codeA.arg === undefined && codeA.initializer === undefined) codeValues = null;
      const reasonValues = reasonExpr === undefined ? undefined : literalValues(reasonExpr);
      const detail = textOf(textArg?.arg);
      const assignParent = node.parent !== undefined && ts.isCallExpression(node.parent) && node.parent.arguments[0] === node && node.parent.expression.getText() === "Object.assign";
      let kind = info.builtin ? (info.name === "Error" ? "plain-error" : "builtin-error") : "error-class";
      let assignedCode, assignedReasons = null, assignHasCode = false;
      if (assignParent) {
        kind = "object-assign-error";
        const ap = objectProps(node.parent.arguments[1]);
        if (ap?.code !== undefined) { assignedCode = literalValues(ap.code); assignHasCode = true; }
        // f22 step 6 (MR-194): a closed reason assigned beside the message (core custody/vault-transit.ts) is registered too.
        if (ap?.reason !== undefined) assignedReasons = literalValues(ap.reason) ?? null;
      }
      const nonCodeArgs = (node.arguments ?? []).filter((x) => x !== codeA?.arg);
      const assignArgs = assignParent ? node.parent.arguments.slice(1) : [];
      const flows = messageFlows([...nonCodeArgs, ...assignArgs], textArg?.arg);
      const site = { package: pkg, file: rel(sf), line: lineOf(node), kind, class: info.name, classRoot: info.root, classDeclaredIn: info.declaredIn ?? null,
        messageFlow: flows.length === 0 ? null : flows, textLeaves: AUTHORED_TEXT_CLASSES.has(info.name) || AUTHORED_PACKAGES.has(pkg),
        assignedReasons,
        factory: null, code: null, reason: null, computed: false, codeValues: null, codeExpr: null, reasonValues: null,
        detailKind: detail.detailKind, text: detail.text, pathInterpolation: detail.pathInterpolation,
        mayHaveCommitted: boolLiteral(pick("mayHaveCommitted")?.arg) ?? (pick("mayHaveCommitted") === undefined ? null : false),
        ctorParams: a.params, ctorParamTypes: a.paramTypes, detailKeys: props === undefined ? null : Object.keys(props), inFactory: null,
        packedFile: a.byName.packedFile === undefined ? null : a.byName.packedFile.arg !== undefined };
      // An Object.assign that assigns no code keeps the constructor's own (Object.assign(new GatewayError("HOST_ALREADY_OWNED"), {hostOwned})).
      const cv = assignParent && assignHasCode ? assignedCode : codeValues;
      site.codeValues = cv ?? null;
      site.code = cv?.length === 1 ? cv[0] : null;
      site.codeSource = assignParent && assignHasCode ? "assigned" : codeA !== undefined ? "argument" : cv != null ? "class" : "none";
      site.computed = !(cv?.length === 1);
      // No code argument and no code property: the class itself is the only code (witness ConfigError), not a computed one.
      if (!(assignParent && assignHasCode) && codeA === undefined && cv == null) site.computed = false;
      // A computed assigned code; an Object.assign with no code at all (only a reason) has no code, like a plain Error.
      if (site.codeSource === "assigned" && cv == null) site.computed = true;
      // throw new Error("INVALID_INPUT"), require(ok, "CODE"): the message is a code token.
      if (site.code === null && !site.computed && detail.detailKind === "literal" && CODE_TOKEN.test(detail.text)) { site.code = detail.text; site.codeSource = "message"; }
      site.codeExpr = codeA?.arg !== undefined ? codeA.arg.getText().slice(0, 160) : null;
      site.reasonValues = reasonValues ?? null;
      site.reason = reasonValues?.length === 1 ? reasonValues[0] : null;
      site.reasonComputed = reasonExpr !== undefined && !(reasonValues?.length === 1);
      if (isFactory) {
        const entry = factories.get(fn) ?? { name: functionName(fn), file: rel(sf), line: lineOf(fn), codeParam: -1, reasonParam: -1, detailParam: -1, detailReasonParam: -1, fixedCode: null, cls: info.name, site };
        entry.codeParam = Math.max(entry.codeParam, codeA === undefined ? -1 : paramIndex(fn, codeA.arg));
        entry.reasonParam = Math.max(entry.reasonParam, reasonA === undefined ? -1 : paramIndex(fn, reasonA.arg), props?.reason === undefined ? -1 : paramIndex(fn, props.reason));
        entry.detailParam = Math.max(entry.detailParam, textArg === undefined ? -1 : paramIndex(fn, textArg.arg));
        entry.fileParam = Math.max(entry.fileParam ?? -1, a.byName.packedFile === undefined ? -1 : paramIndex(fn, a.byName.packedFile.arg));
        if (entry.codeParam < 0 && site.code !== null) entry.fixedCode = site.code;
        if (entry.reasonParam < 0 && site.reason !== null) entry.fixedReason = site.reason;
        factories.set(fn, entry);
        site.kind = "factory-body";
        site.inFactory = entry.name;
      }
      sites.push(site);
    }
    function isSmall(fn) { return fn.body !== undefined && fn.body.getText().length < 400; }

    // Pass 2: factory calls, to a fixed point (a function that passes its own parameter to a factory as the code is one too).
    const calleeFn = (call) => {
      let expr = call.expression;
      let sym = checker.getSymbolAtLocation(ts.isPropertyAccessExpression(expr) ? expr.name : expr);
      if (sym === undefined) return undefined;
      if (sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
      const d = sym.valueDeclaration ?? sym.getDeclarations()?.[0];
      if (d === undefined) return undefined;
      if (ts.isFunctionLike(d) && d.body !== undefined) return d;
      if (ts.isVariableDeclaration(d) && d.initializer !== undefined && (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer))) return d.initializer;
      return undefined;
    };
    let changed = true, rounds = 0;
    const done = new Set();
    while (changed && rounds++ < 10) {
      changed = false;
      for (const c of calls) {
        if (done.has(c.node)) continue;
        const fn = calleeFn(c.node);
        const f = fn === undefined ? undefined : factories.get(fn);
        if (f === undefined) continue;
        done.add(c.node);
        const caller = enclosingFunction(c.node);
        const arg = (i) => i < 0 ? undefined : c.node.arguments[i];
        const codeArg = arg(f.codeParam), reasonArg = arg(f.reasonParam), detailArg = arg(f.detailParam);
        const codeInit = f.codeParam >= 0 && codeArg === undefined ? fn.parameters[f.codeParam]?.initializer : undefined;
        let codeValues = f.codeParam < 0 ? (f.fixedCode === null ? null : [f.fixedCode]) : literalValues(codeArg ?? codeInit);
        const reasonValues = reasonArg === undefined ? (f.fixedReason !== undefined ? [f.fixedReason] : undefined) : literalValues(reasonArg);
        const detail = textOf(detailArg);
        let codeSource = f.codeParam >= 0 ? "argument" : f.fixedCode !== null ? "factory" : "none";
        if (codeValues == null && f.codeParam < 0 && detail.detailKind === "literal" && CODE_TOKEN.test(detail.text)) { codeValues = [detail.text]; codeSource = "message"; }
        const noCode = codeValues == null && f.codeParam < 0 && f.site.codeSource !== "argument" && f.site.codeSource !== "assigned";
        const callFlows = messageFlows(c.node.arguments.filter((x) => x !== codeArg), detailArg);
        const site = { package: pkg, file: rel(c.sf), line: lineOf(c.node), kind: "factory-call", codeSource, class: f.cls, classRoot: null, classDeclaredIn: f.site.classDeclaredIn,
          messageFlow: callFlows.length === 0 ? null : callFlows, textLeaves: AUTHORED_TEXT_CLASSES.has(f.cls) || AUTHORED_PACKAGES.has(pkg),
          factory: f.name, factoryAt: f.file + ":" + f.line, code: codeValues?.length === 1 ? codeValues[0] : null, reason: reasonValues?.length === 1 ? reasonValues[0] : null,
          computed: !(codeValues?.length === 1) && !noCode, codeValues: codeValues ?? null, codeExpr: codeArg === undefined ? (codeInit === undefined ? null : "(default) " + codeInit.getText()) : codeArg.getText().slice(0, 160),
          reasonValues: reasonValues ?? null, reasonComputed: reasonArg !== undefined && !(reasonValues?.length === 1),
          detailKind: detail.detailKind, text: detail.text, pathInterpolation: detail.pathInterpolation, mayHaveCommitted: f.site.mayHaveCommitted,
          ctorParams: f.site.ctorParams, ctorParamTypes: f.site.ctorParamTypes, detailKeys: f.site.detailKeys, inFactory: null,
          packedFile: (f.fileParam ?? -1) >= 0 ? arg(f.fileParam) !== undefined : f.site.packedFile };
        // Passing its own parameter on as the code (or reason) makes the caller a factory too (check -> fail).
        const pc = caller === undefined ? -1 : paramIndex(caller, codeArg);
        const pr = caller === undefined ? -1 : paramIndex(caller, reasonArg);
        const pd = caller === undefined ? -1 : paramIndex(caller, detailArg);
        if (caller !== undefined && functionName(caller) !== null && (pc >= 0 || pr >= 0 || pd >= 0) && !factories.has(caller)) {
          factories.set(caller, { name: functionName(caller), file: rel(c.sf), line: lineOf(caller), codeParam: pc, reasonParam: pr, detailParam: pd, fixedCode: pc < 0 ? site.code : null, fixedReason: pr < 0 && site.reason !== null ? site.reason : undefined, cls: f.cls, site });
          site.kind = "factory-body"; site.inFactory = functionName(caller);
          changed = true;
        }
        sites.push(site);
      }
    }
    for (const f of factories.values()) factoriesOut.push({ package: pkg, name: f.name, at: f.file + ":" + f.line, class: f.cls, codeParam: f.codeParam, reasonParam: f.reasonParam, detailParam: f.detailParam, fixedCode: f.fixedCode });
    if (programIndex === 1) notes.push(pkg + ": " + jsSources.length + " JavaScript source file(s) scanned in a second (allowJs) program: " + jsSources.map((f) => posix(relative(root, f))).join(", "));
    }
  }
  sites.sort((x, y) => x.file < y.file ? -1 : x.file > y.file ? 1 : x.line - y.line);
  return { sites, factories: factoriesOut, counts: countSites(sites), notes };
}

function walkFiles(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walkFiles(p)); else out.push(p);
  }
  return out;
}

export function countSites(sites) {
  const byPackage = {}, byKind = {};
  let computed = 0, computedWithValues = 0, pathInterpolation = 0, refusalSites = 0;
  for (const s of sites) {
    byKind[s.kind] = (byKind[s.kind] ?? 0) + 1;
    const p = (byPackage[s.package] ??= {});
    p[s.kind] = (p[s.kind] ?? 0) + 1;
    if (s.kind === "factory-body" || s.kind === "message-read") continue;
    refusalSites++;
    if (s.computed) { computed++; if (s.codeValues !== null && s.codeValues.length > 1) computedWithValues++; }
    if (s.pathInterpolation) pathInterpolation++;
  }
  const distinct = new Set(sites.filter((s) => s.kind !== "factory-body" && s.code !== null).map((s) => s.code + "{" + (s.reason ?? "") + "}"));
  return { sites: sites.length, refusalSites, byKind, byPackage, computed, computedWithValues, pathInterpolation, distinctCodeReasonPairs: distinct.size,
    distinctCodes: new Set(sites.filter((s) => s.code !== null).map((s) => s.code)).size,
    plainErrorByPackage: Object.fromEntries(Object.entries(byPackage).map(([k, v]) => [k, v["plain-error"] ?? 0])) };
}

/** The registry keys of one scan (f22 step 6): pairs, computed codes, MR-193 message flows and the plain-error counts. */
export function registryView(sites) {
  const pairs = {}, computed = {}, messageFlow = {}, plainErrors = {}, at = { pairs: {}, computed: {}, messageFlow: {} };
  const where = (s) => s.file + ":" + s.line;
  const note = (bucket, key, s) => { (at[bucket][key] ??= []).push(where(s)); };
  for (const p of PACKAGES) plainErrors[p] = 0;
  for (const s of sites) {
    // MR-193: a factory's own body builds its text too (cosign.ts deadlineFirst): its message flows count; its code does not.
    if (s.kind === "factory-body") {
      if (Array.isArray(s.messageFlow) && s.textLeaves === true) for (const flow of s.messageFlow) { const key = s.file + "#" + flow; messageFlow[key] = (messageFlow[key] ?? 0) + 1; note("messageFlow", key, s); }
      continue;
    }
    if (s.kind === "plain-error") plainErrors[s.package] = (plainErrors[s.package] ?? 0) + 1;
    const codes = s.code !== null ? [s.code] : s.computed && Array.isArray(s.codeValues) && s.codeValues.length > 0 ? s.codeValues : [];
    if (s.computed && codes.length === 0) {
      const key = s.file + "#" + (s.codeExpr ?? "(" + s.kind + " " + (s.class ?? "") + ")");
      computed[key] = (computed[key] ?? 0) + 1; note("computed", key, s);
    }
    // An error with no code but a closed assigned reason is registered under its class: "(Error)".
    if (codes.length === 0 && Array.isArray(s.assignedReasons)) for (const reason of s.assignedReasons) {
      const set = ((pairs[s.package] ??= {})["(" + s.class + ")"] ??= new Set());
      set.add(reason); note("pairs", s.package + " (" + s.class + "){" + reason + "}", s);
    }
    const reasons = s.reason !== null ? [s.reason] : Array.isArray(s.reasonValues) && s.reasonValues.length > 0 ? s.reasonValues : [s.reasonComputed ? "(computed)" : ""];
    for (const code of codes) for (const reason of reasons) {
      const set = ((pairs[s.package] ??= {})[code] ??= new Set());
      set.add(reason); note("pairs", s.package + " " + code + "{" + reason + "}", s);
    }
    if (Array.isArray(s.messageFlow) && (s.textLeaves === true || s.kind === "refused-literal")) for (const flow of s.messageFlow) {
      const key = s.file + "#" + flow;
      messageFlow[key] = (messageFlow[key] ?? 0) + 1; note("messageFlow", key, s);
    }
  }
  const sortedPairs = Object.fromEntries(Object.keys(pairs).sort().map((p) => [p, Object.fromEntries(Object.keys(pairs[p]).sort().map((c) => [c, [...pairs[p][c]].sort()]))]));
  return { pairs: sortedPairs, computed, messageFlow, plainErrors, at };
}

/** Findings of a scan against the registry (empty: the scan passes). Each finding names its file:line. */
export function checkRegistry(sites, registry) {
  const view = registryView(sites), findings = [];
  for (const [pkg, codes] of Object.entries(view.pairs)) for (const [code, reasons] of Object.entries(codes)) for (const reason of reasons) {
    if (registry.pairs?.[pkg]?.[code]?.includes(reason) === true) continue;
    const known = registry.pairs?.[pkg]?.[code] !== undefined;
    for (const w of view.at.pairs[pkg + " " + code + "{" + reason + "}"]) findings.push(w + ": " + (known ? "new reason " + JSON.stringify(reason) + " on " + code : "new refusal code " + code + (reason === "" ? "" : "{" + reason + "}")) + " (" + pkg + ") is not in " + REGISTRY_FILE + ": give it a row in its surface's table and add the pair");
  }
  // The other way round: every row still has a source in its own package, with exactly its reason.
  for (const [pkg, codes] of Object.entries(registry.pairs ?? {})) for (const [code, reasons] of Object.entries(codes)) for (const reason of reasons) {
    if (view.pairs[pkg]?.[code]?.includes(reason) === true) continue;
    findings.push(REGISTRY_FILE + ": no source raises " + code + (reason === "" ? "" : "{" + reason + "}") + " (" + pkg + ") any more: remove it, and see whether its surface's table still needs its row (then regenerate docs/reference/REFUSALS.md)");
  }
  for (const [key, count] of Object.entries(view.computed)) {
    const entry = registry.computed?.[key];
    if (entry === undefined) { for (const w of view.at.computed[key]) findings.push(w + ": computed code " + JSON.stringify(key.split("#").slice(1).join("#")) + " is outside the named rethrow list"); continue; }
    if (entry.count !== count) findings.push(view.at.computed[key][0] + ": computed code " + JSON.stringify(key) + " has " + count + " site(s), the rethrow list asserts " + entry.count);
  }
  for (const [key, entry] of Object.entries(registry.computed ?? {})) {
    if (view.computed[key] === undefined) findings.push(REGISTRY_FILE + ": computed entry " + JSON.stringify(key) + " no longer exists in the tree (asserted " + entry.count + "): remove it");
    if (typeof entry.reason !== "string" || entry.reason.trim() === "" || entry.reason === "TODO") findings.push(REGISTRY_FILE + ": computed entry " + JSON.stringify(key) + " has no reason");
  }
  for (const [pkg, count] of Object.entries(view.plainErrors)) {
    const limit = registry.plainErrors?.[pkg];
    if (limit === undefined || count > limit) findings.push("packages/" + pkg + "/src: " + count + " plain \"throw new Error\" site(s), the ratchet allows " + (limit ?? 0) + " (the count may only fall)");
    else if (count < limit) findings.push("packages/" + pkg + "/src: " + count + " plain \"throw new Error\" site(s), below the ratchet " + limit + ": lower plainErrors." + pkg + " in " + REGISTRY_FILE + " to " + count);
  }
  for (const [key, count] of Object.entries(view.messageFlow)) {
    const entry = registry.messageFlow?.[key];
    if (entry === undefined) { for (const w of view.at.messageFlow[key]) findings.push(w + ": refusal text built from a caught error's message (" + key.split("#").slice(1).join("#") + ") (MR-193): give it a row or closed fields, or list it with a reason"); continue; }
    if (entry.count !== count) findings.push(view.at.messageFlow[key][0] + ": message flow " + JSON.stringify(key) + " has " + count + " site(s), the list asserts " + entry.count);
  }
  for (const [key, entry] of Object.entries(registry.messageFlow ?? {})) {
    if (view.messageFlow[key] === undefined) findings.push(REGISTRY_FILE + ": message-flow entry " + JSON.stringify(key) + " no longer exists in the tree (asserted " + entry.count + "): remove it");
    if (typeof entry.reason !== "string" || entry.reason.trim() === "" || entry.reason === "TODO") findings.push(REGISTRY_FILE + ": message-flow entry " + JSON.stringify(key) + " has no reason");
  }
  return findings;
}

/** A registry for this scan, keeping the reasons (and the reason strings) the old registry already gives. */
export function buildRegistry(sites, old = {}) {
  const view = registryView(sites);
  const keep = (bucket, counts) => Object.fromEntries(Object.keys(counts).sort().map((k) => [k, { count: counts[k], reason: old[bucket]?.[k]?.reason ?? "TODO" }]));
  return { about: old.about ?? "f22 step 6 (LAYER-DESIGN-02 §8.1, MR-193): the closed refusal table of record. checked by scripts/refusal-scan.test.mjs; regenerate with node scripts/refusal-scan.mjs --write-registry, then review the diff.",
    pairs: view.pairs, computed: keep("computed", view.computed), messageFlow: keep("messageFlow", view.messageFlow), plainErrors: view.plainErrors };
}
export const readRegistry = (root) => JSON.parse(readFileSync(join(root, REGISTRY_FILE), "utf8"));

/**
 * f25 (SPEC-F25-02 section 6 P2, test 15): a refusal output path that reaches no operator-record writer fails the scan with
 * its file and line. A light pass (the syntax tree only, no checker) over each package's src:
 *  - the writers: Core's recordRefusal imported from @ramex-labs/irontrellis/internal-operator, and, file by file, every
 *    function that calls a writer (to a fixed point within its file); a writer a module exports counts in a module of the
 *    package that imports it by name (recordOpsRefusal, recordClientResult, ...), so a wrapper is followed, never a name alone;
 *  - an output function: a function named write...Refusal or write...Error, or one F25_SEND_POINTS names for the package
 *    (writeCliError, writeOpsRefusal, ...): its body must call a writer. A send point the table names that the package no
 *    longer has is a finding too, so a rename cannot drop it silently;
 *  - an MCP tool-call handler (setRequestHandler("tools/call", ...)): the handler hands every tool result to the client, so it
 *    must call a writer;
 *  - a status: "REFUSED" object written to an output (an argument of a call to write, end, err, out, stderr, stdout, send or
 *    sendJson, directly or through JSON.stringify): the function around the call must call a writer.
 * The witness service's and the gateway's HTTP transport refusals are counted (P7), not written: tests 28 and 27 hold those.
 */
export const F25_WRITERS = Object.freeze(["recordRefusal"]);
/** Writers reached through a module loaded on demand (the CLI loads its refusal writer lazily, M6): a call by one of these
 * names counts as a writer call, and the package must export a writer of that name, or the rule fails. */
export const F25_LAZY_WRITERS = Object.freeze({ cli: ["persistCliRefusal"] });
export const F25_RECORDS_MODULE = /(^|\/)internal-operator$/;
export const F25_SEND_POINTS = Object.freeze({ cli: ["writeCliError"], "mcp-gateway": ["writeOpsRefusal", "writeGatewayStartRefusal"], witness: ["writeWitnessError"], "mcp-evidence": ["writeEvidenceStartRefusal"] });
/** Files that are no IronTrellis surface, each with its reason: the rule does not read them. */
export const F25_NOT_A_SURFACE = Object.freeze({
  "packages/mcp-gateway/src/demo-upstream.ts": "the demo case's synthetic upstream MCP server (no IronTrellis imports): it is the tool the gateway calls, not a surface that refuses an operator or an agent",
});
/** Refusal outputs that write no operator record on purpose, each named by its file AND function, with the ruling: the rule does not
 * require a writer in that function (its own output-function and REFUSED-output checks). Any other function, in that file or
 * elsewhere, is checked as before. A named file or function that no longer exists is a finding, so a rename cannot drop it. */
export const F25_NO_RECORD = Object.freeze({
  "packages/mcp-gateway/src/ops-refusal-output.ts": Object.freeze({
    writeOpsStartRefusal: "MR-513, Astra's P5 review finding 2 (20261210T093011Z): a refusal at start, before the command has read or written anything; the operator-record writer itself writes, so a start refused for --lite-mode on Node 22 writes no record (the home stays byte-identical)",
  }),
});
const F25_OUTPUT_NAME = /^write\w*(Refusal|Error)$/;
const F25_SINK = new Set(["write", "end", "err", "out", "stderr", "stdout", "send", "sendJson"]);
export function scanF25Writers({ root = fileURLToPath(new URL("..", import.meta.url)), packages = PACKAGES, ts = undefined } = {}) {
  ts ??= (() => { try { return loadTypeScript(root); } catch { return loadTypeScript(fileURLToPath(new URL("..", import.meta.url))); } })();
  const findings = [];
  for (const pkg of packages) {
    const srcDir = join(root, "packages", pkg, "src");
    const paths = walkFiles(srcDir).filter((f) => /\.(ts|mts|mjs|js|cjs)$/.test(f) && !/\.d\.(ts|mts)$/.test(f) && !/(\.test\.|-test[.-])/.test(relative(srcDir, f))
      && !Object.hasOwn(F25_NOT_A_SURFACE, posix(relative(root, f))));
    const nameOf = (node) => node.name !== undefined && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) ? node.name.text : undefined;
    const isFn = (n) => n !== undefined && (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n));
    const calleeName = (call) => { const c = call.expression; return ts.isPropertyAccessExpression(c) ? c.name.text : ts.isIdentifier(c) ? c.text : undefined; };
    const refusedLiteral = (node) => {
      let found = false;
      const visit = (n) => { if (found) return; if (ts.isObjectLiteralExpression(n) && n.properties.some((p) => ts.isPropertyAssignment(p) && nameOf(p) === "status" && ts.isStringLiteralLike(p.initializer) && p.initializer.text === "REFUSED")) { found = true; return; } if (!isFn(n)) ts.forEachChild(n, visit); };
      visit(node);
      return found;
    };
    const files = paths.map((file) => {
      const kind = /\.(mjs|js|cjs)$/.test(file) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
      const sf = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, kind);
      const where = (node) => posix(relative(root, file)) + ":" + (sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1);
      const imports = [], fns = [], handlers = [], sinks = [], exported = new Set();
      const visit = (node) => {
        if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && node.importClause?.namedBindings !== undefined && ts.isNamedImports(node.importClause.namedBindings)) {
          for (const el of node.importClause.namedBindings.elements) imports.push({ local: el.name.text, imported: (el.propertyName ?? el.name).text, from: node.moduleSpecifier.text });
        }
        if (ts.isExportDeclaration(node) && node.exportClause !== undefined && ts.isNamedExports(node.exportClause)) for (const el of node.exportClause.elements) exported.add((el.propertyName ?? el.name).text);
        const isExported = (n) => (ts.getCombinedModifierFlags?.(n) ?? 0) & ts.ModifierFlags.Export;
        if (ts.isFunctionDeclaration(node) && node.name !== undefined) { fns.push({ name: node.name.text, node, where: where(node) }); if (isExported(node)) exported.add(node.name.text); }
        else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && isFn(node.initializer)) { fns.push({ name: node.name.text, node: node.initializer, where: where(node) }); if (isExported(node)) exported.add(node.name.text); }
        else if ((ts.isMethodDeclaration(node) || ts.isPropertyAssignment(node)) && nameOf(node) !== undefined && (ts.isMethodDeclaration(node) || isFn(node.initializer))) fns.push({ name: nameOf(node), node: ts.isMethodDeclaration(node) ? node : node.initializer, where: where(node) });
        if (ts.isCallExpression(node)) {
          const last = calleeName(node);
          if (last === "setRequestHandler" && node.arguments.length >= 2 && ts.isStringLiteralLike(node.arguments[0]) && node.arguments[0].text === "tools/call") handlers.push({ node: node.arguments[1], where: where(node) });
          if (last !== undefined && F25_SINK.has(last) && node.arguments.some(refusedLiteral)) {
            let outer = node.parent;
            while (outer !== undefined && !isFn(outer)) outer = outer.parent;
            sinks.push({ node: outer ?? sf, where: where(node) });
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
      return { file, imports, fns, handlers, sinks, exported, writers: new Set(), exportedWriters: new Set() };
    });
    const byPath = new Map(files.map((f) => [f.file, f]));
    const moduleOf = (from, file) => {
      if (!from.startsWith(".")) return undefined;
      const base = join(dirname(file), from).replace(/\.(ts|mts|js|mjs|cjs)$/, "");
      for (const ext of [".ts", ".mts", ".mjs", ".js", ".cjs"]) if (byPath.has(base + ext)) return byPath.get(base + ext);
      return undefined;
    };
    const lazy = new Set(F25_LAZY_WRITERS[pkg] ?? []);
    const calls = (node, writers) => {
      let found = false;
      const visit = (n) => { if (found) return; if (ts.isCallExpression(n)) { const last = calleeName(n); if (last !== undefined && (writers.has(last) || lazy.has(last))) { found = true; return; } } ts.forEachChild(n, visit); };
      visit(node);
      return found;
    };
    // The writers of each file, to a fixed point over the package's imports.
    for (let grew = true; grew;) {
      grew = false;
      for (const f of files) {
        for (const imp of f.imports) {
          const isWriter = F25_RECORDS_MODULE.test(imp.from) ? F25_WRITERS.includes(imp.imported) : moduleOf(imp.from, f.file)?.exportedWriters.has(imp.imported) === true;
          if (isWriter && !f.writers.has(imp.local)) { f.writers.add(imp.local); grew = true; }
        }
        for (const fn of f.fns) if (!f.writers.has(fn.name) && calls(fn.node, f.writers)) { f.writers.add(fn.name); grew = true; }
        for (const name of f.writers) if (f.exported.has(name) && !f.exportedWriters.has(name)) { f.exportedWriters.add(name); grew = true; }
      }
    }
    for (const name of lazy) if (!files.some((f) => f.exportedWriters.has(name))) findings.push("packages/" + pkg + "/src: the lazily loaded writer " + name + " (F25_LAZY_WRITERS) is not an exported writer of the package");
    const listed = new Set(F25_SEND_POINTS[pkg] ?? []);
    for (const name of listed) if (!files.some((f) => f.fns.some((fn) => fn.name === name))) findings.push("packages/" + pkg + "/src: the refusal send point " + name + " (F25_SEND_POINTS) is not in the package: name its new place in scripts/refusal-scan.mjs");
    // F25_NO_RECORD: the named functions of this package's files, each checked to exist.
    const noRecord = new Set();
    for (const [rel, names] of Object.entries(F25_NO_RECORD)) {
      if (!rel.startsWith("packages/" + pkg + "/src/")) continue;
      const f = files.find((x) => posix(relative(root, x.file)) === rel);
      if (f === undefined) { findings.push(rel + ": the file F25_NO_RECORD names is not in the package: name its new place in scripts/refusal-scan.mjs"); continue; }
      for (const name of Object.keys(names)) {
        const fn = f.fns.find((x) => x.name === name);
        if (fn === undefined) findings.push(rel + ": the function " + name + " F25_NO_RECORD names is not in the file: name its new place in scripts/refusal-scan.mjs");
        else noRecord.add(fn.node);
      }
    }
    for (const f of files) {
      for (const fn of f.fns) if (!noRecord.has(fn.node) && (F25_OUTPUT_NAME.test(fn.name) || listed.has(fn.name)) && !calls(fn.node, f.writers)) findings.push(fn.where + ": refusal output " + fn.name + " reaches no operator-record writer (f25 P2): call recordRefusal (or a wrapper of it) after the refusal is written");
      for (const h of f.handlers) if (!calls(h.node, f.writers)) findings.push(h.where + ": MCP tools/call handler reaches no operator-record writer (f25 P2): record a refused result where it is handed to the client");
      for (const s of f.sinks) if (!noRecord.has(s.node) && !calls(s.node, f.writers)) findings.push(s.where + ": a status \"REFUSED\" object is written to an output on a path that reaches no operator-record writer (f25 P2)");
    }
  }
  return findings;
}

const isMain = process.argv[1] !== undefined && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  const args = process.argv.slice(2);
  const value = (flag) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  const root = value("--root") ?? fileURLToPath(new URL("..", import.meta.url));
  const out = value("--out") ?? join(tmpdir(), "refusal-paths.json");
  const started = Date.now();
  const result = scanRefusals({ root });
  if (args.includes("--write-registry")) {
    const old = existsSync(join(root, REGISTRY_FILE)) ? readRegistry(root) : {};
    writeFileSync(join(root, REGISTRY_FILE), JSON.stringify(buildRegistry(result.sites, old), null, 1) + "\n");
    process.stdout.write("wrote " + REGISTRY_FILE + "\n");
    process.exit(0);
  }
  if (args.includes("--check")) {
    // f25 (test 15): the refusal output paths must reach the operator-record writer, besides the registry's findings.
    const findings = [...checkRegistry(result.sites, readRegistry(root)), ...scanF25Writers({ root })];
    for (const f of findings) process.stderr.write(f + "\n");
    process.stdout.write(JSON.stringify({ mode: "check", findings: findings.length, ms: Date.now() - started }) + "\n");
    process.exit(findings.length === 0 ? 0 : 1);
  }
  writeFileSync(out, JSON.stringify({ generatedBy: "scripts/refusal-scan.mjs", mode: "report", packages: PACKAGES, counts: result.counts, notes: result.notes, factories: result.factories, sites: result.sites }, null, 1) + "\n");
  process.stdout.write(JSON.stringify({ out, ms: Date.now() - started, ...result.counts, notes: result.notes }, null, 2) + "\n");
}
