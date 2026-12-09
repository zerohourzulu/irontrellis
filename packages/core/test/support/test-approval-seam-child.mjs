// Child of windows-test-approval-seam.test.mjs: where #test-seams resolves in THIS process, what its TEST_ENV gives for the
// test-approval variable, and on Windows what the real gate (from the module named in argv[2]) does with a fresh history.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const seams = await import('#test-seams');
const out = {
  resolved: import.meta.resolve('#test-seams'),
  envValue: typeof seams.TEST_ENV?.envValue === 'function' ? seams.TEST_ENV.envValue('IRONTRELLIS_TEST_WINDOWS_HELPER_APPROVED') ?? null : null,
};
if (process.platform === 'win32') {
  const wr = await import(process.argv[2]);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'it-seam-contrast-'));
  try {
    const hist = path.join(dir, 'history.jsonl');
    fs.writeFileSync(hist, 'x\n');
    try { await wr.windowsRotationGate(hist, {noPrompt: true}); out.gate = 'PASSED'; } catch (e) { out.gate = e.detail?.token ?? e.code ?? String(e); out.message = e.message; }
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
}
process.stdout.write(JSON.stringify(out) + '\n');
