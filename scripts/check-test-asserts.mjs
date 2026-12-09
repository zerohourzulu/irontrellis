#!/usr/bin/env node
// MR-302 (3): every assert.rejects / assert.throws in the test trees names what it expects (a predicate, class, RegExp or object
// as its second argument). A bare call passes on ANY error, so an earlier, unrelated refusal can satisfy it silently (found:
// two-phase-rotation's post-replacement test passed on Windows on the helper's HELPER_NOT_APPROVED). Exit 1 lists each bare call.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const roots = process.argv.slice(2).length ? process.argv.slice(2) : ['packages', 'scripts', 'conformance', 'integrations'];
const files = [];
// packages/reference-0.3 is frozen material (verify-freeze.mjs: Continuity v0.3.0-preview.10.2): never edited, so not scanned.
const FROZEN = path.join(root, 'packages', 'reference-0.3');
const walk = (d) => { if (d === FROZEN) return; for (const e of fs.readdirSync(d, { withFileTypes: true })) { if (e.name === 'node_modules' || e.name === 'dist' || e.name.startsWith('.')) continue; const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (/\.(m?js|ts|mts|cjs)$/.test(e.name)) files.push(p); } };
for (const r of roots) { const p = path.resolve(root, r); if (!fs.existsSync(p)) continue; if (fs.statSync(p).isDirectory()) walk(p); else files.push(p); }
// The top-level argument texts of the call that starts at index i (just after its "(").
function argTexts(src, i) {
  const out = []; let depth = 0, q = null, start = i;
  for (; i < src.length; i++) {
    const c = src[i];
    if (q) { if (c === '\\') { i++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; continue; }
    if (c === '/' && src[i + 1] === '/') { const e = src.indexOf('\n', i); i = e < 0 ? src.length : e; continue; }
    if (c === '/' && src[i + 1] === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? src.length : e + 1; continue; }
    if (c === '(' || c === '[' || c === '{') { depth++; continue; }
    if (c === ')' || c === ']' || c === '}') { if (depth === 0) { const last = src.slice(start, i).trim(); if (last !== '') out.push(last); return out; } depth--; continue; }
    if (c === ',' && depth === 0) { out.push(src.slice(start, i).trim()); start = i + 1; }
  }
  return out;
}
// MR-308 (audit M9): the expectation must be a predicate, class, RegExp or object. undefined/null, or a string (Node reads a
// string second argument as the failure message, not as an expectation), accepts ANY error.
const noExpectation = (a) => a === undefined || /^(undefined|null|void\s+0)$/.test(a) || /^['"`]/.test(a);
function args(src, i) {
  let depth = 0, n = 0, any = false, q = null;
  for (; i < src.length; i++) {
    const c = src[i];
    if (q) { if (c === '\\') { i++; continue; } if (c === q) q = null; else if (q === '`' && c === '$' && src[i + 1] === '{') { /* template: skip to matching brace */ let d = 1; i += 2; for (; i < src.length && d > 0; i++) { if (src[i] === '{') d++; else if (src[i] === '}') d--; } i--; } continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; any = true; continue; }
    if (c === '/' && src[i + 1] === '/') { const e = src.indexOf('\n', i); i = e < 0 ? src.length : e; continue; }
    if (c === '/' && src[i + 1] === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? src.length : e + 1; continue; }
    if (c === '(' || c === '[' || c === '{') { depth++; any = true; continue; }
    if (c === ')' || c === ']' || c === '}') { if (depth === 0) return any ? n + 1 : n; depth--; continue; }
    if (c === ',' && depth === 0) { n++; any = false; continue; }
    if (!/\s/.test(c)) any = true;
  }
  return -1;
}
const bad = [];
for (const f of files) {
  const src = fs.readFileSync(f, 'utf8');
  if (f.endsWith(path.join('scripts', 'check-test-asserts.mjs'))) continue;
  const re = /\b(?:assert(?:\.strict)?|t\.assert|strict)\.(rejects|throws)\s*\(/g; let m;
  while ((m = re.exec(src))) {
    const a = argTexts(src, m.index + m[0].length);
    if (a.length >= 1 && noExpectation(a[1])) bad.push(path.relative(root, f) + ':' + (src.slice(0, m.index).split('\n').length) + ' assert.' + m[1] + ' with no expected error (' + (a[1] === undefined ? 'none' : a[1].slice(0, 20)) + ')');
  }
}

// MR-302 (3), second rule: a fault or cut seam armed in a test is cleared even when the test fails or is refused early. Each call
// that arms one (setRotationFaultForTests, setStoreCutHookForTests, setMigrationCutHookForTests with a value) must sit inside a try
// whose finally clears the same seam, or the file must clear it in an after/afterEach/t.after hook. Otherwise a refusal before the
// fault fires leaves it armed for the next test (found: f5-q-rotation-memo on Windows).
const SEAMS = ['setRotationFaultForTests', 'setStoreCutHookForTests', 'setMigrationCutHookForTests'];
function blockEnd(src, open) { let d = 0; for (let i = open; i < src.length; i++) { if (src[i] === '{') d++; else if (src[i] === '}') { d--; if (d === 0) return i; } } return -1; }
function guardedByFinally(src, at, seam) {
  const reset = new RegExp(seam + '\\s*\\(\\s*(undefined|null)?\\s*\\)');
  const tryRe = /\btry\s*\{/g; let m;
  while ((m = tryRe.exec(src))) {
    const open = m.index + m[0].length - 1, close = blockEnd(src, open);
    if (close < 0 || !(open < at && at < close)) continue;
    const rest = src.slice(close + 1);
    const fin = /^\s*(catch\s*(\([^)]*\))?\s*\{[\s\S]*?\}\s*)?finally\s*\{/.exec(rest);
    if (!fin) continue;
    const fo = close + 1 + fin.index + fin[0].length - 1, fc = blockEnd(src, fo);
    if (reset.test(src.slice(fo, fc))) return true;
  }
  return false;
}
for (const f of files) {
  // Workers and preloads arm a cut for their whole (short) process on purpose; the rule is for the test files themselves.
  if (!/\.test\.m?[jt]s$/.test(f)) continue;
  const src = fs.readFileSync(f, 'utf8');
  for (const seam of SEAMS) {
    // MR-308 (audit M10): a file-wide hook is a TOP-LEVEL after/afterEach (column 0); a t.after belongs to its own test only.
    const reset = '(?:[\\w$.]*\\.)?' + seam + '\\s*\\(\\s*(undefined|null)?\\s*\\)';
    const fileHook = new RegExp('^(?:[\\w$]+\\.)?(after|afterEach)\\s*\\([^\\n]*?=>[\\s\\S]{0,400}?' + reset, 'm').test(src);
    const testOf = (at) => { const re2 = /^(?:test|it)(?:\.\w+)?\s*\(/gm; let t2, found; while ((t2 = re2.exec(src))) { const open = t2.index + t2[0].length - 1; let d = 0, e = -1; for (let i = open; i < src.length; i++) { if (src[i] === '(') d++; else if (src[i] === ')') { d--; if (d === 0) { e = i; break; } } } if (t2.index < at && at < e) found = [t2.index, e]; } return found; };
    const tAfterGuards = (at) => { const span = testOf(at); if (!span) return false; return new RegExp('t\\.after\\s*\\([\\s\\S]{0,200}?' + reset).test(src.slice(span[0], span[1])); };
    const re = new RegExp('\\b' + seam + '\\s*\\(', 'g'); let m;
    while ((m = re.exec(src))) {
      const a0 = m.index + m[0].length, argText = src.slice(a0, src.indexOf(')', a0)).trim();
      if (argText === '' || argText === 'undefined' || argText === 'null') continue;
      if (/^import|export/.test(src.slice(src.lastIndexOf('\n', m.index) + 1, m.index).trim())) continue;
      const line = src.slice(0, m.index).split('\n').length;
      if (/^\s*(import|export)\b/.test(src.split('\n')[line - 1])) continue;
      // A cut armed inside a child-process script the test writes and kills is exempt, when the line before says so.
      if (/check-test-asserts: armed in a child process/.test(src.split('\n')[line - 2] ?? '')) continue;
      if (!fileHook && !guardedByFinally(src, m.index, seam) && !tAfterGuards(m.index)) bad.push(path.relative(root, f) + ':' + line + ' ' + seam + ' armed with no finally/after clear');
    }
  }
}

if (bad.length) { console.error(bad.join('\n')); console.error(bad.length + ' finding(s): give each bare assert.rejects/assert.throws the error it expects, and clear each armed fault in a finally or after hook.'); process.exit(1); }
console.log('check-test-asserts: ok (' + files.length + ' files)');
