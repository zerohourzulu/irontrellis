// Test support (Builder, 27 Nov 2026; the writer-lock waits): another live process "holds" a history's writer lock. A Node
// child (process.execPath) is the holder; the lock file names it, on this host and in this PID namespace (Linux:
// /proc/self/ns/pid; macOS and Windows: "none:<platform>"), so the store finds it neither vanished nor stale. release() is
// idempotent and removes only this holder's own lock file (a successor's lock at the same path is left alone); a scheduled
// release is cancelled by an earlier one; teardown releases what is held and awaits the child's exit.
import { spawn } from 'node:child_process';
import { hostname } from 'node:os';
import { readFileSync, readlinkSync, unlinkSync, writeFileSync } from 'node:fs';

export async function writerLockHolder(t) {
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1 << 30)'], { stdio: 'ignore' });
  await new Promise((resolve, reject) => { child.once('spawn', resolve); child.once('error', reject); });
  const exited = new Promise((resolve) => { child.once('exit', resolve); });
  const held = new Map();
  const lockOf = (historyFile) => historyFile + '.writer-lock';
  const release = (historyFile) => {
    const holding = held.get(historyFile);
    if (holding === undefined) return false;
    held.delete(historyFile);
    clearTimeout(holding.timer);
    let current;
    try { current = readFileSync(lockOf(historyFile), 'utf8'); }
    catch (error) { if (error?.code === 'ENOENT') return false; throw error; }
    if (current !== holding.content) return false;
    unlinkSync(lockOf(historyFile));
    return true;
  };
  t.after(async () => { for (const historyFile of [...held.keys()]) release(historyFile); child.kill(); await exited; });
  return Object.freeze({
    pid: child.pid,
    hold(historyFile) {
      const content = JSON.stringify({ pid: child.pid, hostname: hostname(), createdAt: 100,
        pidNamespace: process.platform === 'linux' ? readlinkSync('/proc/self/ns/pid') : 'none:' + process.platform });
      writeFileSync(lockOf(historyFile), content, { mode: 0o600, flag: 'wx' });
      held.set(historyFile, { content, timer: undefined });
    },
    /** Release `ms` from now (a timer the caller does not wait for); a later call or release() replaces it. */
    releaseAfter(historyFile, ms) {
      const holding = held.get(historyFile);
      if (holding === undefined) throw new Error('writerLockHolder: not holding ' + historyFile);
      clearTimeout(holding.timer);
      holding.timer = setTimeout(() => release(historyFile), ms);
    },
    isHolding(historyFile) { return held.has(historyFile); },
    release,
  });
}
