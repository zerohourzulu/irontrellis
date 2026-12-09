// Fail-closed regression (Coordinator, 11 Nov 2026, after delivery 03's question on the packed count): a call whose record
// is packed and whose loose originals are gone, with packed/ unreadable (mode 000), is never treated as unpacked. Status
// answers OUTCOME_UNKNOWN with STORAGE_UNAVAILABLE, a repeated run is refused, and the upstream is not called again; on a
// legacy and on a format-2 gateway alike. Why: a caught count error only lowers the listing bound (gateway.ts, the packed
// count), and the listing's own read error is rethrown (record-lookup.ts load), so the dispatch guard and Core's locked
// inspection both refuse. Skipped as root (root ignores the mode).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setup } from './fixtures.mjs';
import { readGatewayConfig } from '../dist/config.js';
import { createGateway } from '../dist/gateway.js';
import { packCase } from '../dist/operations.js';
import { tracked } from './support/tmp.mjs';
const WIN_SKIP_MODES = process.platform === "win32" && "asserts POSIX mode bits; on Windows the ACL decides access (docs/PLATFORMS.md section 3)";

const title = { title: 'Investigate incident 42' };
const asRoot = typeof process.getuid === 'function' && process.getuid() === 0;

test('an unreadable packed/ (mode 000) with the originals gone: status STORAGE_UNAVAILABLE, the repeat refused, no new upstream call; legacy and format-2', { skip: asRoot ? 'root ignores the directory mode' : WIN_SKIP_MODES }, async (t) => {
  const r = realpathSync(tracked(mkdtempSync(join(tmpdir(), 'packed-unreadable-'))));
  t.after(() => rmSync(r, { recursive: true, force: true, maxRetries: 10 }));
  const f = await setup(join(r, 'case')), config = readGatewayConfig(f.configFile), packed = join(config.storage, 'packed');
  const first = await createGateway({ ...f.config, local: f.local });
  assert.equal((await first.run('create_incident_ticket', title)).status, 'RESPONSE_RETAINED');
  await first.close();
  assert.equal((await packCase(f.configFile)).committed.length, 1);
  const stem = readdirSync(config.storage).find((n) => /^[0-9a-f]{64}\.attempt\.json$/.test(n)).slice(0, 64);
  for (const n of readdirSync(config.storage)) if (n.startsWith(`${stem}.`)) unlinkSync(join(config.storage, n));
  const calls = () => (existsSync(join(r, 'case', 'tickets.calls.jsonl')) ? readFileSync(join(r, 'case', 'tickets.calls.jsonl'), 'utf8').trim().split('\n').length : 0);
  const before = calls();
  chmodSync(packed, 0);
  try {
    for (const [label, extra] of [['legacy', {}], ['format-2', { storageId: config.storageId, storageSlot: config.storageSlot }]]) {
      const g = await createGateway({ ...f.config, local: f.local, ...extra });
      try {
        const status = g.status('create_incident_ticket');
        assert.deepEqual([status.status, status.reason], ['OUTCOME_UNKNOWN', 'STORAGE_UNAVAILABLE'], `${label}: ${JSON.stringify(status)}`);
        const repeat = await g.run('create_incident_ticket', title);
        assert.equal(repeat.status, 'REFUSED', `${label}: ${JSON.stringify(repeat)}`);
      } finally { await g.close(); }
    }
  } finally { chmodSync(packed, 0o700); }
  assert.equal(calls(), before, 'no new upstream call');
  f.owner.close();
});
