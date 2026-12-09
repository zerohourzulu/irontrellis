// f21 (SPEC-F21-02 section 8): the source mutants of the Windows work-file tests, applied in a worker process through a module
// load hook (as packages/mcp-gateway/test/support/public-refusal-hooks.mjs does). Each entry rewrites one exact fragment of one
// module and must match exactly once; a worker reports which entries were applied, so a contrast can never pass vacuously.
// Fragments are written for both the TypeScript sources (Core tests) and, where a CLI test needs it, the built JavaScript.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';

const S1 = '/packages/core/src/s1/work-file.ts', MEM = '/packages/core/src/mem-internal/work-file.ts';
const REC = '/packages/core/src/s1/work-file-recovery.ts', PLAT = '/packages/core/src/platform.ts';
const FACTS = '/packages/core/src/history-facts.ts';
const INSPECT_DIST = '/packages/mcp-gateway/dist/inspect-owned.js', WALK_DIST = '/packages/mcp-gateway/dist/anchored-walk.js';
const ERROR_DIST = '/packages/mcp-gateway/dist/snapshot-public-error.js';

export const MUTANTS = {
  // Tests 1, 2, 9b: the name removal, the no-name check and the folder removals do not happen before the first write.
  'skip-name-removal': [
    [S1, "unlinkAttempted = true; const body = filename; removeWithRetrySync(() => fs.unlinkSync(body)); filename = undefined;", "this.#fd = fd;this.#accountingIdentity=fileIdentity; return fd;"],
    [MEM, "unlinkAttempted = true;\n                const body = filename;\n                removeWithRetrySync(() => fs.unlinkSync(body));", "this.#fd = fd;\n                return fd;"],
  ],
  // Test 1 second mutant: the no-sharing flag on the creating open (probe P3: the name removal then fails EBUSY).
  'exlock-create': [
    [S1, "fs.constants.O_EXCL | WINDOWS_O_TEMPORARY;", "fs.constants.O_EXCL | WINDOWS_O_TEMPORARY | 0x10000000;"],
    [MEM, "fs.constants.O_EXCL | WINDOWS_O_TEMPORARY, 0o600", "fs.constants.O_EXCL | WINDOWS_O_TEMPORARY | 0x10000000, 0o600"],
  ],
  // Tests 3, 31, 5: section 3A skipped (no folder is restricted, no caller's parent is read back).
  'skip-3a': [
    [REC, "if (windowsFileRules()) { if (deferCheck) setWindowsFolderPrivate(made, scratch); else makeWindowsFolderPrivate(made, scratch); }", ""],
    [S1, "if (windows) verifyWorkRun(parent, directory, ownedParent !== undefined, scratch);", ""],
    [MEM, "if (windows)\n                verifyWorkRun(parent, directory, ownedParent !== undefined);", ""],
  ],
  // Tests 4, 5: the zero-links check removed.
  'no-zero-links': [
    [S1, "if (!now.isFile() || now.dev !== s.dev || now.ino !== s.ino || now.nlink !== 0n) throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', windowsBuildTooOld() ? 'ENOSYS' : 'ENOTSUP');", "void now;"],
    [MEM, "if (!now.isFile() || now.dev !== s.dev || now.ino !== s.ino || now.nlink !== 0n)\n                    throw", "if (false)\n                    throw"],
  ],
  // Test 5: the removal of the run folder (on FAT the name stays, so the folder removal alone would stop the open).
  'no-run-rmdir': [
    [S1, "directoryRemoveAttempted = true; const run = directory; removeWithRetrySync(() => fs.rmdirSync(run)); directory = undefined;", "directory = undefined;"],
  ],
  // Tests 6, 9a: delete-on-close dropped from the body open.
  'no-delete-on-close': [
    [S1, "fs.constants.O_EXCL | WINDOWS_O_TEMPORARY;", "fs.constants.O_EXCL;"],
    [MEM, "fs.constants.O_EXCL | WINDOWS_O_TEMPORARY, 0o600", "fs.constants.O_EXCL, 0o600"],
  ],
  // Test 6: the cleanup's unlink of a still-named body removed.
  'no-cleanup-unlink': [
    [S1, "sameName(filename, fileIdentity, false); fs.unlinkSync(filename!);", "sameName(filename, fileIdentity, false);"],
  ],
  // Test 7: the short-read comparison removed.
  'no-short-read-check': [
    [S1, "if (n !== length) throw new RecordStoreError('WORK_FILE_MISMATCH');\n      return bytes;", "return bytes;"],
  ],
  // Test 20: newWorkParent starts from os.tmpdir() as given, not from its final path.
  'tmpdir-as-given': [
    [REC, "const root = windowsFileRules() ? fs.realpathSync.native(tmpdir()) : fs.realpathSync(tmpdir());", "const root = windowsFileRules() ? tmpdir() : fs.realpathSync(tmpdir());"],
  ],
  // Test 21: the visible-link and final-path tests dropped from the Windows parent rule.
  'no-parent-link-checks': [
    [S1, "if (!s.isDirectory() || s.isSymbolicLink() || !windowsFinalPathIs(parent, path.resolve(parent))) throw", "if (false) throw"],
    // MR-212 L7: and the parent's identity re-check after the create (it would stop the mutant first).
    [S1, "sameName(parent, parentIdentity, true); sameName(directory, directoryIdentity, true); sameName(filename, s, false);", "sameName(directory, directoryIdentity, true); sameName(filename, s, false);"],
  ],
  // Test 22: the parent rule skipped for a caller's parent (the lstat included, so the code goes on to make a run folder).
  'skip-caller-rule': [
    [S1, "if (this.#parent !== undefined) this.#checkParent(this.#parent);\n      recoverWorkFiles", "recoverWorkFiles"],
    [S1, "parentIdentity = this.#checkParent(parent);", "parentIdentity = this.#parent !== undefined ? (undefined as any) : this.#checkParent(parent);"],
  ],
  // Test 32: the verify step accepts anything.
  'verify-accepts-anything': [
    [PLAT, "if (!(parentMade ? exactlyPrivate(parentAcl, sid) : onlyPrivateNames(parentAcl, sid))) throw", "if (false) throw"],
    [PLAT, "if (!exactlyPrivate(runAcl, sid)) throw", "if (false) throw"],
  ],
  // MR-192 (a): the F parent's ACL notes are held but never handed to the owner's ledger.
  'facts-notes-uncharged': [
    [FACTS, "{workParent:parent,...(heldNotes.length===0?{}:{heldNotes})}", "{workParent:parent}"],
  ],
  // Test 33: one attempt only.
  'one-attempt': [
    [PLAT, "try { return retryTransientSync(attempt, options).attempts; }", "try { attempt(); return 1; }"],
  ],
  // Test 34: the zero-links check replaced by a test of the release number.
  'release-instead-of-links': [
    [S1, "if (!now.isFile() || now.dev !== s.dev || now.ino !== s.ino || now.nlink !== 0n) throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', windowsBuildTooOld() ? 'ENOSYS' : 'ENOTSUP');", "if (windowsBuildTooOld()) throw new RecordStoreError('WORK_SPACE_UNAVAILABLE', 'ENOSYS');"],
  ],
  // Test 38: the programs named without a path.
  'bare-program-names': [
    [PLAT, 'return { file: win32Path.join(root, "System32", name), root };', 'return { file: name, root };'],
  ],
  // Test 30: the tag longer than 16 - pid.length characters.
  'long-tag': [
    [REC, "if (scope === 'win') return 'win';", "if (scope === 'win') return 'winwinwinwinwinwin';"],
  ],
  // R9: the no-sharing flag leaks onto the POSIX named body open.
  'posix-exlock': [
    [S1, "fd = fs.openSync(filename, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);", "fd = fs.openSync(filename, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW | 0x10000000, 0o600);"],
  ],
  // R9 (macOS): 0x40 added to the POSIX named body open without the platform test (on Linux 0x40 is O_CREAT, already set).
  'posix-0x40': [
    [S1, "fd = fs.openSync(filename, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);", "fd = fs.openSync(filename, fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW | 0x40, 0o600);"],
  ],
  // R10: a POSIX route that accepts the win tag.
  'posix-accepts-win': [
    [REC, "if (pid <= 0x7fffffff && name.slice(0, -6) === tagged(kind, encoded, tag)) return pid;", "if (pid <= 0x7fffffff && (name.slice(0, -6) === tagged(kind, encoded, tag) || name.slice(0, -6) === tagged(kind, encoded, 'win'))) return pid;"],
  ],
  // R14: a build that retries on every platform.
  'retry-everywhere': [
    [S1, "unlinkAttempted = true; fs.unlinkSync(filename); filename = undefined;", "unlinkAttempted = true; { const f = filename; removeWithRetrySync(() => fs.unlinkSync(f), {platform: 'win32'}); } filename = undefined;"],
  ],
  // Tests 10, 11 (runner H): the leaf check on read skipped.
  'no-leaf-check': [
    ['/packages/core/src/s1/compact-record-store.ts', "function verifiedHashes(ledger: OwnerMemoryLedger | undefined, row: Buffer, key: Hash, outer: Hash, body: Hash): boolean {\n", "function verifiedHashes(ledger: OwnerMemoryLedger | undefined, row: Buffer, key: Hash, outer: Hash, body: Hash): boolean {\n  if (row !== undefined) return true;\n"],
    ['/packages/core/src/s1/compact-record-store.ts', "if(!leafBytes(kind,keyBuffer!,bodyBuffer!).equals(expected!))throw", "if(false)throw"],
  ],
  // Test 15: namespace() without its win32 line.
  'namespace-no-win': [
    [REC, "if (windowsFileRules()) return 'win';", ""],
  ],
  // Test 16 (b), 36 hidden link: the folder, visible-link, device and final-path tests of an entry dropped.
  'pass-no-folder-checks': [
    [REC, "if (!stat || !stat.isDirectory() || stat.isSymbolicLink() || stat.dev !== rootStat.dev || !windowsFinalPathIs(path)) return undefined;", "if (!stat) return undefined;"],
    [REC, "return now !== undefined && now.isDirectory() === entry.stat.isDirectory() && !now.isSymbolicLink() && now.dev === entry.stat.dev", "return now !== undefined && now.isDirectory() === entry.stat.isDirectory() && now.dev === entry.stat.dev"],
    // MR-212 L1: the final path asked again before each removal goes too (it would stop the mutant first).
    [REC, "const still = (entry: WinEntry): boolean => sameAs(entry) && windowsFinalPathIs(entry.path);", "const still = (entry: WinEntry): boolean => sameAs(entry);"],
  ],
  // Test 36: only the final-path test of an entry dropped.
  'pass-no-final-path': [
    [REC, "stat.dev !== rootStat.dev || !windowsFinalPathIs(path)) return undefined;", "stat.dev !== rootStat.dev) return undefined;"],
    // MR-212 L1: and the final path asked again before each removal.
    [REC, "const still = (entry: WinEntry): boolean => sameAs(entry) && windowsFinalPathIs(entry.path);", "const still = (entry: WinEntry): boolean => sameAs(entry);"],
  ],
  // Test 16 (f), 36: the size rule dropped at the look and at the check.
  'pass-no-size': [
    [REC, "(name === 'body' ? s.size === 0n : s.size <= BigInt(WINDOWS_ACL_NOTE_MAX_BYTES))", "true"],
  ],
  // Test 16 (e): the link-count test dropped at the look and at the check.
  'pass-no-links': [
    [REC, "s.isFile() && !s.isSymbolicLink() && s.nlink === 1n && s.dev === run.stat.dev", "s.isFile() && !s.isSymbolicLink() && s.dev === run.stat.dev"],
  ],
  // Test 16 (g): the liveness test dropped.
  'pass-no-liveness': [
    [REC, "      if (!gone(pid)) continue;\n      try {\n        const top = folder(root, name);", "      try {\n        const top = folder(root, name);"],
    [REC, "const current = (): boolean => gone(pid) && still(rootEntry) && still(top);", "const current = (): boolean => still(rootEntry) && still(top);"],
  ],
  // Test 16 (h): the no-sharing flag dropped from the claim.
  'pass-no-exlock': [
    [REC, "fs.openSync(path, fs.constants.O_RDWR | (fs.constants.O_NONBLOCK ?? 0) | WINDOWS_O_EXLOCK)", "fs.openSync(path, fs.constants.O_RDWR | (fs.constants.O_NONBLOCK ?? 0))"],
  ],
  // Test 17: the work-shaped budget raised to 128.
  'pass-budget-128': [
    [REC, "let remaining = 64, readable = WINDOWS_PASS_NAMES_READ;", "let remaining = 128, readable = WINDOWS_PASS_NAMES_READ;"],
  ],
  // Test 18: the pass rethrows EPERM (as an error without a code, which the pass's outer guard rethrows too).
  'pass-rethrow-eperm': [
    [REC, "        if (code === 'ERR_ACCESS_DENIED') continue;\n        if (!code || code.startsWith('ERR_')) throw error;\n      }\n    }\n  } finally { stream.closeSync(); }", "        if (code === 'ERR_ACCESS_DENIED') continue;\n        if (code === 'EPERM') throw new Error('mutant: EPERM rethrown');\n        if (!code || code.startsWith('ERR_')) throw error;\n      }\n    }\n  } finally { stream.closeSync(); }"],
  ],
  // Test 19: the pass rethrows EBUSY and ENOENT.
  'pass-rethrow-busy-enoent': [
    [REC, "        if (code === 'ERR_ACCESS_DENIED') continue;\n        if (!code || code.startsWith('ERR_')) throw error;\n      }\n    }\n  } finally { stream.closeSync(); }", "        if (code === 'ERR_ACCESS_DENIED') continue;\n        if (code === 'EBUSY' || code === 'ENOENT') throw new Error('mutant: ' + code + ' rethrown');\n        if (!code || code.startsWith('ERR_')) throw error;\n      }\n    }\n  } finally { stream.closeSync(); }"],
  ],
  // Test 35: the check after the claim removed, and the second look with it (it would stop the mutant first).
  'pass-no-claim-check': [
    [REC, "if (!fits(claimed) || claimed.ino !== look.ino) return false;\n    const again = fs.lstatSync(path, optionalStat);\n    if (!again || !fits(again) || again.ino !== look.ino || !current()) return false;", "void claimed;"],
  ],
  // Test 23: process.getuid() left in inspect's removeOwned (built JavaScript).
  'inspect-getuid': [
    [INSPECT_DIST, "now.ino !== identity.ino || !windowsFinalPathIs(path))", "now.ino !== identity.ino || now.uid !== BigInt(process.getuid()) || !windowsFinalPathIs(path))"],
  ],
  // Test 25 staged mutants (built JavaScript). (i) only the root-path fix: the ancestor rule as before.
  'walk-old-ancestor-rule': [
    [WALK_DIST, "if (proc() || windowsFileRules())\n        return true;", "if (proc())\n        return true;"],
  ],
  // (ii) only the ancestor-rule fix: ancestors built from a lone separator, as before.
  'walk-old-root': [
    [WALK_DIST, "const absolute = resolve(path), top = windowsFileRules() ? parse(absolute).root : sep;\n    const parts = absolute.slice(windowsFileRules() ? top.length : 0)", "const absolute = resolve(path), top = sep;\n    const parts = absolute.slice(0)"],
  ],
  // (iii) both fixes, the visible-link test dropped (with the ancestor identity check and the final-path check, which would stop it first).
  'walk-no-link-test': [
    [WALK_DIST, "if (!s.isDirectory() || s.isSymbolicLink())\n        return false;\n    // f21", "if (false)\n        return false;\n    // f21"],
    [WALK_DIST, "if (f.dev !== s.dev || f.ino !== s.ino) {\n                closeSync(fd);\n                throw changed(current);\n            }", ""],
    [WALK_DIST, "const assertFinalPath = (path) => { if (windowsFileRules() && !windowsFinalPathIs(path))\n    throw finalPathRefusal(path); };", "const assertFinalPath = (path) => { };"],
  ],
  // (iv) the final-path check dropped.
  'walk-no-final-path': [
    [WALK_DIST, "const assertFinalPath = (path) => { if (windowsFileRules() && !windowsFinalPathIs(path))\n    throw finalPathRefusal(path); };", "const assertFinalPath = (path) => { };"],
  ],
  // Test 37 mutant a: the Windows skip of the folder flush removed.
  'walk-flush-folders': [
    [WALK_DIST, "{ if (windowsFileRules())\n    return; fsyncSync(dir.fd); }", "{ fsyncSync(dir.fd); }"],
  ],
  // Test 37 mutant b / R13: syncHeld catches EPERM instead of skipping by platform.
  'walk-flush-catch-eperm': [
    [WALK_DIST, "{ if (windowsFileRules())\n    return; fsyncSync(dir.fd); }", "{ try { fsyncSync(dir.fd); } catch (e) { if (e?.code !== 'EPERM') throw e; } }"],
  ],
  // MR-351 row 52: the MEM work file's own steps, one at a time (the shared steps above carry a MEM entry too).
  // Its read-back of the run and parent before the body is created (section 3A's check; newRun only sets the ACL).
  'mem-skip-verify': [
    [MEM, "if (windows)\n                verifyWorkRun(parent, directory, ownedParent !== undefined);", ""],
  ],
  // Its removal of the run folder once the body has no name.
  'mem-no-run-rmdir': [
    [MEM, "directoryRemoveAttempted = true;\n                const run = directory;\n                removeWithRetrySync(() => fs.rmdirSync(run));\n                directory = undefined;", "directory = undefined;"],
  ],
  // Its failure cleanup's unlink of a body that still has its name.
  'mem-no-cleanup-unlink': [
    [MEM, "                    sameName(filename, fileIdentity, false);\n                    fs.unlinkSync(filename!);", "                    sameName(filename, fileIdentity, false);"],
  ],
  // Test 26: the work-refusal mapping removed from publicRefusalDiagnostic.
  'no-work-mapping': [
    [ERROR_DIST, "const work = findWorkRefusal(primary);", "const work = undefined;"],
  ],
};

/** Installs the named mutants and returns the applied entry keys ("name#index") and the expected ones: every entry whose
 * module was loaded (an entry for a module this run never loads, the other WorkFile class for example, is not expected). */
export function applyMutants(names) {
  const entries = [];
  for (const name of names) {
    const list = MUTANTS[name];
    assert.ok(list, 'unknown mutant ' + name);
    list.forEach(([suffix, from, to], index) => entries.push({key: name + '#' + index, suffix, from, to}));
  }
  const applied = new Set(), loaded = new Set();
  registerHooks({load(url, context, next) {
    const loaded_ = next(url, context);
    const loadedModule = loaded_;
    const normal = decodeURIComponent(url).replaceAll('\\', '/');
    const mine = entries.filter((e) => normal.endsWith(e.suffix));
    for (const e of mine) loaded.add(e.key);
    const loadedResult = loadedModule;
    if (mine.length === 0) return loadedResult;
    let source = Buffer.from(loadedResult.source).toString();
    for (const e of mine) {
      const count = source.split(e.from).length - 1;
      assert.equal(count, 1, 'mutant ' + e.key + ' must match exactly once in ' + e.suffix + ' (found ' + count + ')');
      source = source.replace(e.from, () => e.to);
      applied.add(e.key);
    }
    return {...loadedResult, source};
  }});
  return {applied, get expected() { return entries.filter((e) => loaded.has(e.key)).map((e) => e.key); }};
}
