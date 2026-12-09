// Test-only filesystem hooks on the actual Node syscalls in the collector.
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {recoverWorkFiles} from '../../src/s1/work-file-recovery.ts';

export function withHooks(object, hooks, run) {
  const originals = {};
  for (const [name, observe] of Object.entries(hooks)) {
    originals[name] = object[name];
    object[name] = (...args) => observe(originals[name], ...args);
  }
  syncBuiltinESMExports();
  try { return run(); }
  finally { Object.assign(object, originals); syncBuiltinESMExports(); }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [root, boundary, gate] = process.argv.slice(2);
  const hooks = {};
  const counts = {claims:0, originalUnlinks:0, claimUnlinks:0, collisions:0, collisionInode:null};
  function waitFor(file) {
    const until = Date.now() + 15000;
    const sleep = new Int32Array(new SharedArrayBuffer(4));
    while (!fs.existsSync(path.join(gate,file))) {
      if (Date.now() >= until) throw Error('collector barrier timed out');
      Atomics.wait(sleep,0,0,5);
    }
  }
  for (const op of ['mkdirSync','linkSync','unlinkSync','rmdirSync','renameSync']) {
    hooks[op] = (call, name, ...args) => {
      const leaf = path.basename(op === 'linkSync' ? args[0] : name);
      const competing = (boundary === 'race mkdir' && op === 'mkdirSync' && leaf === 'c') ||
        (boundary === 'race link' && op === 'linkSync' && leaf === 'b');
      let result;
      if (competing) {
        fs.writeFileSync(path.join(gate, String(process.pid)), '');
        waitFor('go');
        const destination = op === 'mkdirSync' ? name : args[0];
        try { result = call(name, ...args); }
        catch (error) {
          if (error.code === 'EEXIST') {
            counts.collisions++;
            counts.collisionInode = String(fs.lstatSync(destination,{bigint:true}).ino);
            fs.writeFileSync(path.join(gate,'collision'), '');
          }
          throw error;
        }
        // Keep the winning name pinned in the namespace until the loser
        // has observed the real kernel EEXIST and identified its inode.
        waitFor('collision');
        counts.collisionInode = String(fs.lstatSync(destination,{bigint:true}).ino);
      } else result = call(name, ...args);
      if (op === 'linkSync' && leaf === 'b') counts.claims++;
      if (op === 'unlinkSync' && leaf === 'body') counts.originalUnlinks++;
      if (op === 'unlinkSync' && leaf === 'b') counts.claimUnlinks++;
      const stage = op + ' ' + leaf.replace(/^\.mem01-claim-.+$/, 'legacy').replace(/^(R|W)[0-9a-z]+-.+$/, '$1');
      if (stage === boundary) process.kill(process.pid, 'SIGKILL');
      return result;
    };
  }
  withHooks(fs, hooks, () => recoverWorkFiles(root, {}));
  console.log(JSON.stringify(counts));
}
