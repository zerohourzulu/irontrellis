import './named-work-file.mjs';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { spawnSyncBounded } from './bounded-child.mjs'; // MR-475 addendum: bounded, the hang named
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { registerHooks } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';

const [mode, layout, root] = process.argv.slice(2);
const target = new URL('../../src/s1/work-file.ts', import.meta.url).href;
if (mode === 'live-h10') {
  // Unmodified blob from H10 b68970f0. Keep its URL so its relative imports
  // resolve normally, including in source-only checkouts without git history.
  const source = gunzipSync(fs.readFileSync(new URL('./work-file-h10/work-file.ts.gz', import.meta.url)));
  assert.equal(createHash('sha256').update(source).digest('hex'), 'c189ca8e9ed6a2be08040b9512b942bea4da67d093b77567c858cb5468c2bc95');
  registerHooks({ load(url, context, next) {
    const result = next(url, context);
    return url === target ? { ...result, source } : result;
  } });
}
const { WorkFile } = await import(target);
const pending = mode.startsWith('live-');
let witnessed = false;
const file = new WorkFile({ tempParent: layout === 'explicit' ? root : undefined, fault(op, context) {
  if (op !== 'unlink') return;
  if (mode === 'kill') process.kill(process.pid, 'SIGKILL');
  if (!pending) return;
  const rows = fs.readdirSync(root, {recursive: true});
  const leaf = rows.find(n => path.basename(n) === 'body');
  const pathname = path.join(root, leaf);
  const fd = fs.fstatSync(context.fd, {bigint: true});
  if (mode === 'live-h10') {
    assert.match(leaf, layout === 'explicit' ? /^mem01-record-work-[A-Za-z0-9]{6}\/body$/ :
      /^mem01-record-parent-[A-Za-z0-9]{6}\/mem01-record-work-[A-Za-z0-9]{6}\/body$/);
    fs.utimesSync(pathname, 1, 1);
  }
  const snapshot = () => rows.map(n => {
    const s = fs.lstatSync(path.join(root,n), {bigint:true});
    return [s.dev,s.ino,s.uid,s.mode,s.size,s.nlink];
  });
  const before = snapshot();
  assert.equal(fs.lstatSync(pathname, {bigint:true}).ino, fd.ino);
  const child = spawnSyncBounded(process.execPath, [fileURLToPath(import.meta.url), 'next', layout, root], {encoding:'utf8',timeout:30000});
  assert.equal(child.status, 0, child.stderr);
  assert.deepEqual(snapshot(), before);
  assert.equal(fs.lstatSync(pathname, {bigint:true}).dev, fd.dev);
  console.log(JSON.stringify({creator: mode, layout, inode:String(fd.ino), openLinks:String(fd.nlink), sameNamedInode:true, recoveryRead:child.stdout.trim()}));
  witnessed = true;
} });
const pressure = [];
try {
  if (mode === 'four-spare') {
    assert.throws(() => {
      while (pressure.length < 128) pressure.push(fs.openSync('/dev/null', 'r'));
    }, {code:'EMFILE'});
    for (let i = 0; i < 4; i++) fs.closeSync(pressure.pop());
  }
  const bytes = Buffer.from('spill completed');
  file.append(bytes);
  assert.deepEqual(file.read(0, bytes.length), bytes);
  assert.equal(witnessed, pending);
  console.log('spill completed');
} finally { for (const fd of pressure) fs.closeSync(fd); file.close(); }
