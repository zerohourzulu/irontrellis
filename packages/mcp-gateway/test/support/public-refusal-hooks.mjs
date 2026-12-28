// public-refusal-hooks.mjs (test-only; loaded with node --import into ONE built ops command by public-refusals-cli.test.mjs,
// FIX-PUBLIC-REFUSALS-01). It reaches two product seams the MEM52 runs used, and nothing else:
//  - the work file's fault hook (held facts' storeOptions.fault, called by Core's work file before each create, write, read,
//    unlink and close; MEM52 w5 m26-command-hooks.mjs), with no body budget so every record body goes through the work file;
//  - a rewrite of the history's first line (same length, keys reversed) right after the snapshot's record copy (MEM52 w5
//    m25-fault.mjs "after-copy").
// PUBLIC_REFUSAL_FAULT: "<stage>-<token>" (create, write, read, unlink, close; a token, or short/cut/flip) or "post-copy".
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {registerHooks, syncBuiltinESMExports} from 'node:module';
import os from 'node:os';
import cp from 'node:child_process';

const {PUBLIC_REFUSAL_FAULT: fault, PUBLIC_REFUSAL_MARK: mark, PUBLIC_REFUSAL_TARGET: target, PUBLIC_REFUSAL_HISTORY: history} = process.env;
assert.ok(typeof fault === 'string' && typeof mark === 'string' && path.isAbsolute(mark));
const arm = () => fs.writeFileSync(mark, fault, {flag: 'wx', mode: 0o600});
const dist = new URL('../../dist/', import.meta.url).href;
if (fault === 'post-copy') {
  assert.ok(typeof history === 'string' && path.isAbsolute(history));
  globalThis.__publicRefusalPostCopy = () => {
    if (fs.existsSync(mark)) return;
    arm();
    const before = fs.readFileSync(history), lines = before.toString().split('\n');
    lines[0] = JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(lines[0])).reverse()));
    const after = Buffer.from(lines.join('\n'));
    assert.equal(after.length, before.length);
    assert.notDeepEqual(after, before);
    fs.writeFileSync(history, after);
    fs.utimesSync(history, 1000000000, 1000000000);
  };
  registerHooks({load(url, context, next) {
    const loaded = next(url, context);
    if (url !== dist + 'operations-snapshot.js') return loaded;
    const source = Buffer.from(loaded.source).toString(), site = /const copyCollectionEntries\s*=/g;
    assert.equal([...source.matchAll(site)].length, 1, 'the record-copy site');
    return {...loaded, source: source.replace(site, 'globalThis.__publicRefusalPostCopy(); const copyCollectionEntries =')};
  }});
} else if (fault === 'record-batch') {
  // P13 (MR-117): verify's per-item record read (snapshot2.ts readPackedItemView) gets a copy of the batch the facts owner issued.
  // A copy was not issued, so readPackedItemView refuses with "record-read batch does not match the verified history".
  globalThis.__publicRefusalBatch = (batch) => { if (!fs.existsSync(mark)) arm(); return {...batch}; };
  registerHooks({load(url, context, next) {
    const loaded = next(url, context);
    if (url !== dist + 'snapshot2.js') return loaded;
    const source = Buffer.from(loaded.source).toString(), site = /facts\.recordReads\(\[selector\]\)/g;
    assert.equal([...source.matchAll(site)].length, 1, 'the record-read site');
    return {...loaded, source: source.replace(site, 'globalThis.__publicRefusalBatch(facts.recordReads([selector]))')};
  }});
} else {
  if (process.env.PUBLIC_REFUSAL_SYSTEMROOT) process.env.SystemRoot = process.env.PUBLIC_REFUSAL_SYSTEMROOT;
  if (process.env.PUBLIC_REFUSAL_RELEASE) { os.release = () => process.env.PUBLIC_REFUSAL_RELEASE; syncBuiltinESMExports(); }
  const [stage, token] = fault.split('-');
  let hit = false;
  globalThis.__publicRefusalWork = {
    wrote() {},
    fault(operation, context) {
      if (hit || operation !== stage) return;
      // A close fault on the snapshot's work file only after the snapshot file exists (the late close the AT-M26 table names).
      if (stage === 'close' && (context.fd === undefined || (target && !fs.existsSync(path.join(target, 'snapshot.jsonl'))))) return;
      hit = true; arm();
      // f21 test 26 (Windows): "link" gives the body a second name (test 4's cause, ENOTSUP or ENOSYS); "hold" keeps its folder
      // as another process's current folder for PUBLIC_REFUSAL_HOLD_MS (test 33's cause, EBUSY).
      if (token === 'link' || token === 'hold') {
        const temp = process.env.TEMP, name = fs.readdirSync(temp, {recursive: true}).map(String).find((n) => n.endsWith('body'));
        assert.ok(name, 'a named body under TEMP at the unlink hook');
        if (token === 'link') { fs.linkSync(path.join(temp, name), process.env.PUBLIC_REFUSAL_LINK); return; }
        const ready = mark + '.ready';
        cp.spawn(process.execPath, ['-e', "require('fs').writeFileSync(process.argv[1], ''); setTimeout(() => {}, " + Number(process.env.PUBLIC_REFUSAL_HOLD_MS) + ')', ready], {cwd: path.dirname(path.join(temp, name)), stdio: 'ignore', detached: false}).unref();
        while (!fs.existsSync(ready)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
        return;
      }
      if (token === 'short') return {maximumBytes: context.length - 1};
      if (token === 'cut') { fs.ftruncateSync(context.fd, context.offset); return; }
      if (token === 'flip') {
        const byte = Buffer.alloc(1);
        assert.equal(fs.readSync(context.fd, byte, 0, 1, context.offset), 1);
        byte[0] ^= 1;
        assert.equal(fs.writeSync(context.fd, byte, 0, 1, context.offset), 1);
        return;
      }
      throw Object.assign(new Error('synthetic storage error under ' + process.env.TMPDIR), {code: token});
    },
  };
  registerHooks({load(url, context, next) {
    const loaded = next(url, context);
    if (url !== dist + 'held-core-facts.js') return loaded;
    const source = Buffer.from(loaded.source).toString(), site = /bodyBudgetBytes:\s*options\.bodyBudgetBytes\s*\?\?\s*THREE_COMMAND_BODY_BUDGET_BYTES/g;
    assert.equal([...source.matchAll(site)].length, 1, 'the held-facts store options');
    return {...loaded, source: source.replace(site, 'bodyBudgetBytes: 0, ...globalThis.__publicRefusalWork')};
  }});
}
