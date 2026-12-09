// Writes Continuity 0.3.0-preview.10.2 directory stores (continuity-directory-history/1) with the frozen reference
// writer itself (packages/reference-0.3): the fixture's portable file, then that release's own migration of it into a
// directory store, which replaces the file with a continuity-migrated-file/1 marker. It produced
// corpus/continuity-0.3.0-preview.10.2/.
//
//   cd packages/reference-0.3 && node --experimental-strip-types conformance/history-corpus/generate/continuity-0.3-directory.mjs <output dir>
//   (run from packages/reference-0.3 so the fixture's viem resolves; the path to this script may be absolute)
import * as fs from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const REF = resolve(fileURLToPath(new URL('.', import.meta.url)), '../../../packages/reference-0.3');
const { fixture } = await import(REF + '/tests/core-0.3/fixtures/history-fixture.mjs');
const hs = await import(REF + '/packages/core-0.3/src/history-store/index.ts');
const out = process.argv[2];
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });
for (const policy of ['SIMULATED', 'E6']) {
  const f = await fixture(undefined, { policy });
  const dir = join(out, policy.toLowerCase());
  fs.mkdirSync(dir);
  // The pre-migration Continuity file, kept as written.
  fs.copyFileSync(f.config.historyFile, join(dir, 'portable.jsonl'));
  const source = join(dir, 'history.jsonl');
  fs.copyFileSync(f.config.historyFile, source);
  const artifact = join(dir, 'receipt.bin');
  fs.writeFileSync(artifact, 'retained artifact bytes');
  const input = { sourceFile: source, targetDirectory: join(dir, 'store'), planFile: join(dir, 'plan.json'), expectedHead: f.handle.head,
    configurationFiles: [join(dir, 'core-binding.json')], artifactFiles: [artifact], quiesced: true };
  hs.prepareMigration(input);
  hs.stageMigration(input.planFile, { quiesced: true });
  const active = hs.activateMigration(input.planFile, { quiesced: true });
  console.log(policy, 'events', active.history.eventCount, 'head', active.history.head.position, hs.inspectMigration(input.planFile).dispatchReady);
  f.cleanup();
}
