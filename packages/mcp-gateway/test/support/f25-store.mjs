// f25 tests (MR-301 (4)/(5)): the operator-record store a test reads, and on Windows the store each test owns.
// Linux and macOS: the product makes and writes <IRONTRELLIS_HOME>/operator-records/uid-<n>.jsonl itself; nothing is prepared.
// Windows: the product never writes there by design (core/src/operator-records.ts appendOperatorLine routes win32 to
// appendWindows). appendWindows appends only to the <SID>.jsonl file named by the full brief's facts in the account's cache
// (operator-state.json "windows": {sid, name?, folder, file, ino, dev}, the shape cli/src/briefing-commands.ts windowsFactsOf
// keeps), opened without creating and checked on the open descriptor to be that same file (a regular file, one link, the same
// ino and dev); with no facts it writes nothing (STORE_NOT_WRITABLE, counted in notRecorded). So on Windows each test makes its
// own record folder and <SID>.jsonl inside its temporary IRONTRELLIS_HOME (never %ProgramData%, never the registry) and seeds the
// cache with those facts exactly as the full brief would, then reads the lines back from that file.
import {spawnSync} from 'node:child_process';
import {existsSync, mkdirSync, readFileSync, statSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';

export const WIN = process.platform === 'win32';
/** core/src/operator-records.ts OPERATOR_STATE_VERSION: readCache treats a cache of any other version as empty. */
const OPERATOR_STATE_VERSION = 'irontrellis-operator-state/1';

let account;
/** Windows: this process's account SID and name, from whoami.exe /user (the System32 program, as the product's f21 read). */
export function windowsAccount() {
  if (account !== undefined) return account;
  const root = process.env.SystemRoot ?? process.env.SYSTEMROOT ?? 'C:\\Windows';
  const r = spawnSync(join(root, 'System32', 'whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {encoding: 'utf8', windowsHide: true, timeout: 15_000});
  if (r.error !== undefined || r.status !== 0) throw new Error('whoami.exe /user failed: ' + (r.error?.message ?? r.stderr));
  const fields = r.stdout.trim().split(/\r?\n/)[0].split(',').map((f) => f.trim().replace(/^"(.*)"$/, '$1'));
  const sids = fields.filter((f) => /^S-1-[0-9-]+$/.test(f));
  if (sids.length !== 1) throw new Error('whoami.exe /user gave no single SID: ' + JSON.stringify(r.stdout));
  account = Object.freeze({sid: sids[0], name: fields[0] ?? ''});
  return account;
}

/** Windows: the test's own stand-in for %ProgramData%\\IronTrellis\\operator-records, inside its IRONTRELLIS_HOME. */
export const windowsRecordFolder = (home) => join(home, 'win-operator-records');

/** The file this account's lines go to under 'home': uid-<n>.jsonl (POSIX), or the test-owned <SID>.jsonl (Windows). */
export function storeFileOf(home) {
  if (WIN) return join(windowsRecordFolder(home), windowsAccount().sid + '.jsonl');
  return join(home, 'operator-records', 'uid-' + (process.getuid?.() ?? 0) + '.jsonl');
}

/** The lines of this account's store under 'home' (none when the file does not exist). */
export function storeLinesOf(home) {
  const file = storeFileOf(home);
  return existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter((l) => l.trim() !== '').map((l) => JSON.parse(l)) : [];
}

/**
 * Makes 'home' (an existing, empty IRONTRELLIS_HOME) own its store. POSIX: nothing (the product makes its folder). Windows: the
 * record folder, an empty <SID>.jsonl, and operator-state.json holding the facts the full brief records (sid, name, folder,
 * file, and the file's ino and dev from a bigint stat, as windows-rotation.ts windowsBriefingRead captures them). Returns 'home'.
 */
export function ownStore(home) {
  if (!WIN) return home;
  const {sid, name} = windowsAccount();
  const folder = windowsRecordFolder(home), file = join(folder, sid + '.jsonl');
  mkdirSync(folder, {recursive: true});
  writeFileSync(file, '', {flag: 'wx'});
  const st = statSync(file, {bigint: true});
  const windows = {sid, ...(name === '' ? {} : {name}), folder, file, ino: st.ino.toString(), dev: st.dev.toString()};
  const cache = {version: OPERATOR_STATE_VERSION, histories: {}, parents: [], refusals: {}, acks: {}, windows};
  writeFileSync(join(home, 'operator-state.json'), JSON.stringify(cache), {mode: 0o600, flag: 'wx'});
  return home;
}
