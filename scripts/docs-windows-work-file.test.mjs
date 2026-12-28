// f21 test 29 (SPEC-F21-02 section 7.5), test file G, any platform: the operator documents say what the code does.
//   node scripts/with-test-seams.mjs --test scripts/docs-windows-work-file.test.mjs
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';

const repo = fileURLToPath(new URL('../', import.meta.url));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');
// MR-198 (integration with f22): the work-file and flush paragraphs were shortened word for word in OPERATOR.md and
// OPERATIONS.md so docs/*.md stays within check-coherence's 36,000-word budget with f22's docs; same facts, same order.
const WORK = "**Work files on Windows.** `snapshot`, `verify` and `inspect` keep part of their working data in a temporary file under `TEMP` (or `TMP`, if `TEMP` is not set; `TMPDIR` is not read on Windows). The command makes a new folder there, named like `W2f4-winAb12Cd`, and before putting anything in it restricts it to you, administrators and the system. It uses Windows' `icacls.exe` and checks the result; if that fails, the command stops. It then creates the file and removes its name and the folder before writing any data. So the file is private in two ways: no other account can reach it while it has a name, and it has no name while it holds data. A command that is stopped or killed leaves no data behind. At most it leaves an empty folder of that shape, or one holding a small file named `acl` or an empty file named `body`; the next of these commands removes them if they are among the first 4,096 names it reads in `TEMP`; otherwise it says what to do. You may delete such a folder yourself while none is running. That cleanup removes only folders and files of this exact shape whose process has ended and that hold no data; it cannot tell which account made them, and it trusts other programs running under your own account. `TEMP` must be on an NTFS disk on the same computer, on Windows 10 version 1709 or later or Windows Server 2019 or later; otherwise the command stops with `WORK_SPACE_UNAVAILABLE` and says what to change. If Windows still reports the new file busy after the retries, the command stops; run it again. Do not point `TEMP` at a folder where other accounts can delete or rename things, such as one shared with full control for everyone. Administrators and the system can always read your files.";
const WALK = 'On Windows the walk refuses a symbolic link or a junction anywhere above or inside the case, and a case reached through a mapped drive or a short (8.3) name, and reports `"walk": "windows-ancestry"`. It does not check modes or owners there, because Windows has none that Node can read: the folders\' access control lists decide who else can write them.';
const FLUSH = 'On Windows `snapshot` flushes each file it writes but not the folders, which Windows cannot flush; NTFS journals folder changes. If Windows itself crashes as a snapshot finishes, run `verify` on it before relying on it; `verify` refuses a snapshot with a missing file.';
const G3 = /^[WREIF][1-9a-z][0-9a-z]{0,5}-win[A-Za-z0-9]{6}$/;
const OPERATOR_DOCS = ['packages/mcp-gateway/docs/OPERATIONS.md', 'docs/OPERATOR.md', 'docs/PLATFORMS.md', 'docs/reference/operator-integrations-platforms.md', 'README.md', 'packages/mcp-gateway/README.md'];

test('f21 test 29: the operator documents say what the code does', () => {
  const operations = read('packages/mcp-gateway/docs/OPERATIONS.md'), operator = read('docs/OPERATOR.md'), platforms = read('docs/PLATFORMS.md');
  for (const [name, text] of [['OPERATIONS.md', operations], ['OPERATOR.md', operator]]) assert.ok(text.includes(WORK), name + ': the work-file paragraph, word for word');
  assert.ok(operations.includes(WALK), 'OPERATIONS.md: the walk sentences');
  for (const [name, text] of [['OPERATIONS.md', operations], ['OPERATOR.md', operator]]) assert.ok(text.includes(FLUSH), name + ': the flush sentences');
  assert.ok(platforms.includes('`snapshot`, `verify` and `inspect` need Windows 10 version 1709 or later, or Windows Server 2019 or later, and `TEMP` on an NTFS disk.'), 'PLATFORMS section 1: the minimum version');
  assert.ok(platforms.includes("| A command's work file (`snapshot`, `verify`, `inspect`) | Mode 0600 in a 0700 folder of this user; no name while it holds data | In a folder IronTrellis restricts to you, administrators and the system with `icacls.exe`, and checks; no name while it holds data |"), 'PLATFORMS section 3: the work-file row');
  assert.ok(platforms.includes("| Flushing a snapshot's folders to disk | Done | Not done; NTFS journals folder changes |"), 'PLATFORMS section 3: the flush row');
  const changelog = read('CHANGELOG.md'), known = read('docs/records/KNOWN-ISSUES-r4.md');
  assert.ok(changelog.includes('private temporary files under `TMPDIR` (`TEMP` on Windows)') && changelog.includes('set `TMPDIR` (`TEMP` on Windows) to a private directory on another disk'), 'CHANGELOG line 133');
  assert.ok(changelog.includes('- **`snapshot`, `verify` and `inspect` now run on Windows.** Before this release they stopped on Windows before reading the case.'), 'CHANGELOG: the new entry');
  assert.ok(known.includes('private temporary files under `TMPDIR` (`TEMP` on Windows)'), 'KNOWN-ISSUES-r4 work-file note');
  for (const doc of OPERATOR_DOCS) {
    if (!fs.existsSync(path.join(repo, doc))) continue;
    const text = read(doc);
    assert.doesNotMatch(text, /[WREIF][0-9a-z]+-unknown[A-Za-z0-9]{6}/, doc + ': no "-unknown" folder shape');
    assert.doesNotMatch(text, /work file (may|can) (stay|remain)[^.]*Windows|Windows[^.]*work file (may|can) (stay|remain)/i, doc + ': no "a work file may stay on Windows"');
  }
  // The example and five real names from newWorkParent('work') with the platform standing in as win32 (the privacy step
  // standing in as done) all match the G3 pattern. The names come from core's worker (core/test/support/win32-work-worker.mjs).
  assert.match('W2f4-winAb12Cd', G3);
  const worker = path.join(repo, 'packages/core/test/support/win32-work-worker.mjs');
  const env = { ...process.env, IRONTRELLIS_TEST_RUN: "with-test-seams-v1" };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, ['--conditions=irontrellis-test', worker, 'names', JSON.stringify({kinds: ['work', 'work', 'work', 'work', 'work']})], {encoding: 'utf8', env});
  const names = JSON.parse(r.stdout.trim().split('\n').at(-1)).names;
  assert.equal(names.length, 5, r.stderr);
  for (const n of names) { assert.match(n.parent, G3); assert.match(n.run, G3); }
});
