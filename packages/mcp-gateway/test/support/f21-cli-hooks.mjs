// f21 (SPEC-F21-02 section 8): loaded with node --import into one built ops command by the Windows tests (C, D, E, runner H)
// and R13. It reaches only test seams and wrappers, by environment variable:
//  IT_F21_MUTANT         source mutants of the built files (core/test/support/win32-mutants.mjs), applied as the modules load;
//  F21_BODY_BUDGET_ZERO  the held facts' body budget at zero, so every record body goes through the work file (as the MEM52
//                        m26-command-hooks.mjs did);
//  F21_FSYNC_LOG         a file: every fs.fsyncSync is logged as "dir" or "file" (the descriptor's fstat);
//  F21_FSYNC_FAIL        "dir" or "file": the first fsyncSync of that kind throws EPERM (synthetic); with F21_FSYNC_FAIL_SITE,
//                        only one called from a stack that names that text (for example "anchored-walk.js", the walk's syncHeld);
//  F21_OPEN_LOG          a file: every path fs.openSync is called with.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {registerHooks, syncBuiltinESMExports} from 'node:module';
import {applyMutants} from '../../../core/test/support/win32-mutants.mjs';

const {IT_F21_MUTANT: mutant, F21_BODY_BUDGET_ZERO: zero, F21_FSYNC_LOG: fsyncLog, F21_FSYNC_FAIL: fsyncFail, F21_OPEN_LOG: openLog} = process.env;
if (mutant) {
  const m = applyMutants(mutant.split(','));
  process.on('exit', () => { if (process.env.F21_MUTANT_LOG) fs.writeFileSync(process.env.F21_MUTANT_LOG, JSON.stringify({applied: [...m.applied].sort(), expected: m.expected.sort()})); });
}
if (zero === '1') {
  const facts = new URL('../../dist/held-core-facts.js', import.meta.url).href;
  registerHooks({load(url, context, next) {
    const loaded = next(url, context);
    if (url !== facts) return loaded;
    const source = Buffer.from(loaded.source).toString(), site = /bodyBudgetBytes:\s*options\.bodyBudgetBytes\s*\?\?\s*THREE_COMMAND_BODY_BUDGET_BYTES/g;
    assert.equal([...source.matchAll(site)].length, 1, 'the held-facts store options');
    return {...loaded, source: source.replace(site, 'bodyBudgetBytes: 0')};
  }});
}
if (fsyncLog || fsyncFail) {
  const real = fs.fsyncSync;
  let failed = false;
  fs.fsyncSync = function (fd) {
    const kind = fs.fstatSync(fd).isDirectory() ? 'dir' : 'file';
    if (fsyncLog) fs.appendFileSync(fsyncLog, kind + '\n');
    const site = process.env.F21_FSYNC_FAIL_SITE;
    if (fsyncFail === kind && !failed && (site === undefined || String(new Error().stack).includes(site))) { failed = true; throw Object.assign(new Error('EPERM: operation not permitted, fsync (synthetic)'), {code: 'EPERM', syscall: 'fsync'}); }
    return real.apply(this, arguments);
  };
}
if (openLog) {
  const real = fs.openSync;
  fs.openSync = function (p) { fs.appendFileSync(openLog, String(p) + '\n'); return real.apply(this, arguments); };
}
if (fsyncLog || fsyncFail || openLog) syncBuiltinESMExports();
