// f21 test 23: openInspectScratch() in a fresh process (so a mutant of the built inspect-owned.js can be loaded first).
import fs from 'node:fs';
import path from 'node:path';
import {applyMutants} from '../../../core/test/support/win32-mutants.mjs';
const m = process.env.IT_F21_MUTANT ? applyMutants(process.env.IT_F21_MUTANT.split(',')) : undefined;
const [mode, scratchDir] = process.argv.slice(2);
const dist = process.env.IT_F21_REPO ? path.join(process.env.IT_F21_REPO, 'packages/mcp-gateway/dist/inspect-owned.js') : new URL('../../dist/inspect-owned.js', import.meta.url);
const {openInspectScratch} = await import(typeof dist === 'string' ? 'file:///' + dist.replaceAll('\\', '/') : dist.href);
const {aclOf} = await import('../../../core/test/support/win32-acl.mjs');
const out = {};
const err = (e) => ({code: e?.code, detail: e?.detail, message: e?.message});
let work;
try { work = openInspectScratch(); } catch (e) { out.openError = err(e); }
if (work) {
  out.path = work.path; out.name = path.basename(work.path); out.under = path.dirname(work.path);
  out.acl = aclOf(work.path, scratchDir);
  if (mode === 'junction') {
    const target = path.join(scratchDir, 'target');
    fs.mkdirSync(target);
    fs.rmdirSync(work.path);
    fs.symlinkSync(target, work.path, 'junction');
    out.target = target;
  }
  try { work.close(); out.closed = true; } catch (e) { out.closeError = err(e); }
  try { work.close(); out.secondClose = 'silent'; } catch (e) { out.secondClose = err(e); }
  out.existsAfter = (() => { try { fs.lstatSync(work.path); return true; } catch { return false; } })();
  if (mode === 'junction') { out.targetExists = fs.existsSync(out.target); fs.unlinkSync(work.path); }
  else if (out.existsAfter) { try { fs.rmdirSync(work.path); } catch { /* reported */ } }
}
console.log(JSON.stringify({...out, mutants: m ? {applied: [...m.applied], expected: m.expected} : undefined}));
