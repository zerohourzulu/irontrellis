// f21: read a Windows ACL as SIDs and rights, the way the tests check section 3A (no node:test import: workers load it too).
import cp from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

export const sys32 = (n) => path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', n);
/** The ACL of target as {sid: rights}, read with icacls /save into a note outside the target (SDDL aliases resolved). */
export function aclOf(target, scratch) {
  const note = path.join(scratch, 'acl-' + process.pid + '-' + Math.random().toString(36).slice(2));
  const r = cp.spawnSync(sys32('icacls.exe'), [target, '/save', note], {encoding: 'latin1', env: {SystemRoot: process.env.SystemRoot ?? 'C:\\Windows'}});
  if (r.status !== 0) return {error: 'icacls exit ' + r.status};
  const text = fs.readFileSync(note).toString('utf16le'); fs.unlinkSync(note);
  const sddl = text.split(/\r?\n/)[1] ?? '';
  const alias = {OW: 'S-1-3-4', SY: 'S-1-5-18', BA: 'S-1-5-32-544', WD: 'S-1-1-0', BU: 'S-1-5-32-545', AU: 'S-1-5-11'};
  const aces = [...sddl.matchAll(/\(([^()]*)\)/g)].map((m) => { const p = m[1].split(';'); return {type: p[0], flags: p[1], rights: p[2], sid: alias[p[5]] ?? p[5]}; });
  return {sddl, protected: /^D:[A-Z]*P/.test(sddl), aces};
}

/** Runs the real icacls.exe; throws with its output on a non-zero exit. */
export function icacls(argv) {
  const r = cp.spawnSync(sys32('icacls.exe'), argv, {encoding: 'latin1'});
  if (r.status !== 0) throw new Error('icacls ' + argv.join(' ') + ' exited ' + r.status + ': ' + r.stdout + r.stderr);
  return r.stdout;
}
/** This account's SID (whoami.exe /user /fo csv /nh). */
export function mySid() {
  const r = cp.spawnSync(sys32('whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {encoding: 'latin1'});
  return r.stdout.split(',').map((f) => f.trim().replace(/^"(.*)"$/, '$1')).find((f) => /^S-1-[0-9-]+$/.test(f));
}
/** {sid: rights} of the allow entries, for comparing an ACL with the four entries of section 3A whatever the flags. */
export const rightsBySid = (acl) => Object.fromEntries((acl.aces ?? []).filter((x) => x.type === 'A').map((x) => [x.sid, x.rights]));
