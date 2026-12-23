// TEST ONLY (MR-586 addendum 19, S6). What the coverage row of spawn-guard.test.mjs reads: every spelling by which a test file or
// support module could reach the process-starting modules without going through support/spawn-guard.mjs. processForms(source)
// returns the rule ids that fire on a source text (an empty list for a clean file). The patterns are assembled from pieces so
// that this file does not trip its own scan; the row scans it like any other file.
const w = (flags, ...pieces) => new RegExp(pieces.join(""), flags);
const MODULE = "child" + "_" + "process";
const BS = "[\\\\]", Q = "[\"'\\x60]";

/** The source with the usual ways of building a name from pieces undone: escapes, quote-plus-quote joins, a concat call, an array joined, a template substitution of a string. */
export function normalized(source) {
  let s = String(source);
  s = s.replace(w("gi", BS, "u\\{([0-9a-f]+)\\}"), (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(w("gi", BS, "u([0-9a-f]{4})"), (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(w("gi", BS, "x([0-9a-f]{2})"), (_, h) => String.fromCharCode(parseInt(h, 16)));
  for (let turn = 0; turn < 8; turn += 1) {
    const before = s;
    s = s.replace(w("g", Q, "\\s*\\+\\s*", Q), "")
      .replace(w("g", Q, "\\s*\\.concat\\(\\s*", Q), "")
      .replace(w("g", "\\$\\{\\s*(", Q, ")([^\"'\\x60$]*)\\1\\s*\\}"), "$2")
      .replace(w("g", "\\[\\s*((?:", Q, "[^\"'\\x60]*", Q, "\\s*,?\\s*)+)\\]\\s*\\.join\\(\\s*(", Q, ")([^\"'\\x60]*)\\2\\s*\\)"),
        (_, list, _q, sep) => "\"" + [...list.matchAll(w("g", Q, "([^\"'\\x60]*)", Q))].map((m) => m[1]).join(sep) + "\"");
    if (s === before) break;
  }
  return s;
}

const NOT_A_PLAIN_STRING = "(?!\\\\?" + Q + "[^\"'\\x60$\\\\]*\\\\?" + Q + "\\s*[,)])";
/** [id, pattern, whether it reads the normalized text]. */
const RULES = [
  ["names-the-module", w("", "\\b", MODULE, "\\b"), true],
  ["names-the-module-as-written", w("", "\\b", MODULE, "\\b"), false],
  ["dynamic-import-not-a-plain-string", w("", "\\bimport\\s*\\(\\s*", NOT_A_PLAIN_STRING), true],
  ["dynamic-require-not-a-plain-string", w("", "\\brequire\\s*\\(\\s*", NOT_A_PLAIN_STRING), true],
  ["makes-a-require", w("", "\\bcreate", "Require\\b"), true],
  ["module-loader-internals", w("", "\\b(?:module|Module|mainModule)\\s*\\.\\s*(?:require|_load|createRequire|constructor)\\b|\\.mainModule\\b|\\b_load\\s*\\("), true],
  ["builtin-by-name-at-run-time", w("", "\\bget", "BuiltinModule\\b"), true],
  ["internal-binding", w("", "\\bprocess\\s*\\.\\s*binding\\b|\\binternal", "Binding\\b|\\bspawn", "_sync\\b|\\bprocess", "_wrap\\b|\\bdl", "open\\b"), true],
  ["code-from-text", w("", "\\bev", "al\\s*\\(|\\bnew\\s+Func", "tion\\b|(?<![\\w.])Func", "tion\\s*\\(|", Q, "(?:node:)?v", "m", Q, "|\\brunIn(?:This|New)?Context\\b|\\bcompileFunc", "tion\\b"), true],
  ["worker-or-cluster", w("", Q, "(?:node:)?(?:worker", "_threads|clus", "ter)", Q, "|\\bnew\\s+Wor", "ker\\s*\\(|\\bev", "al\\s*:\\s*true"), true],
  ["name-built-from-codes", w("", "\\bfrom(?:Char", "Code|Code", "Point)\\b|\\bat", "ob\\s*\\(|\\.reverse\\s*\\(\\s*\\)\\s*\\.join"), true],
  ["python-or-shell-start", /\bsubprocess\b|\bos\.(?:system|exec[lv]p?e?|posix_spawn|popen)\b|\bpty\.(?:fork|spawn)\b/, false],
];
/** The ids of the rules that fire on this source. */
export function processForms(source) {
  const raw = String(source), flat = normalized(raw), out = [];
  for (const [id, pattern, onNormalized] of RULES) if (pattern.test(onNormalized ? flat : raw)) out.push(id);
  return out;
}
/** Where each relative specifier of a file lands, as a path from the test folder with forward slashes (importer: its path from the same folder). */
export function resolveSpecifiers(source, importer) {
  const parts = importer.split("/").slice(0, -1);
  return relativeSpecifiers(source).map((spec) => {
    const out = [...parts];
    for (const part of spec.split("/")) { if (part === "..") out.pop(); else if (part !== ".") out.push(part); }
    return out.join("/");
  });
}
/** The relative module specifiers a file names (static import, re-export, import or require of a plain string): ./x and ../x only. */
export function relativeSpecifiers(source) {
  return [...String(source).matchAll(w("g", "(?:\\bfrom\\s*|\\bimport\\s*\\(?\\s*|\\brequire\\s*\\(\\s*)(", Q, ")(\\.{1,2}\\/[^\"'\\x60]+)\\1"))].map((m) => m[2]);
}
