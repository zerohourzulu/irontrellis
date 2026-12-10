// f24 (SPEC-F24-06 section 4): the source mutants of the Windows rotation publication tests, applied in a worker through a
// module load hook (as support/win32-mutants.mjs does for f21). Each entry rewrites one exact fragment of one module and must
// match exactly once; the worker reports which entries were applied, so a contrast can never pass vacuously. Fragments of the
// helper text are written as they appear inside its JSON string literal in platform.ts.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';

const WR = '/packages/core/src/windows-rotation.ts', STORE = '/packages/core/src/store.ts', PLAT = '/packages/core/src/platform.ts', OWNER = '/packages/core/src/owner.ts';
const CLI_CMDS = '/packages/cli/src/commands.ts';

export const MUTANTS = {
  // Tests 2, 3: the base's plain rename at the publication.
  'plain-rename': [[STORE, 'if (windows === undefined) replaceFileSync(stage, path);', 'if (true) replaceFileSync(stage, path);']],
  // Tests 5, 8: class 22 is not retried.
  'busy-not-transient': [[WR, 'if (result.end.klass !== 22) return result;', 'return result;']],
  // Test 6: the armed copy is discarded with the refusal.
  'discard-on-refusal': [[WR, 'if (busy || end.klass === 22) throw rotationBlocked("EBUSY", "publication", path, systemError);', 'if (busy || end.klass === 22) { fs.unlinkSync(armedName); throw rotationBlocked("EBUSY", "publication", path, systemError); }']],
  // Test 7: one attempt only.
  'no-retry': [[WR, '}, { platform: "win32", ...(seams.sleep === undefined ? {} : { sleep: seams.sleep }) });', '}, { platform: "linux" });']],
  // Test 8: an open failure of the armed copy is always class 21.
  'armed-open-is-21': [[PLAT, "if($ha -eq $null){ $e=$global:err; if(Busy $e){ Q 22 $e }; Q 21 $e }", "if($ha -eq $null){ $e=$global:err; Q 21 $e }"]],
  // Tests 9, 10: no preparation check.
  'no-preflight': [[STORE, 'if (windowsRotationRules()) windows = beginWindowsPreparation(', 'if (false) windows = beginWindowsPreparation(']],
  // Test 11, 39 (no-recheck): no check at publication.
  'no-second-check': [[STORE, '      windows?.check();\n', '\n']],
  // Test 12: the program by its bare name, the parent's environment passed through, no private TEMP.
  // MR-228(2), erratum E2: the bare program name with the child's working folder where a powershell.exe was planted (libuv on
  // Windows searches the working folder before PATH).
  'bare-name-planted-cwd': [[PLAT, 'return { file, root, cwd: win32Path.join(root, "System32") };', 'return { file: "powershell.exe", root, cwd: process.env.IT_F24_PLANT_CWD ?? win32Path.join(root, "System32") };']],
  'bare-name': [[PLAT, 'return { file, root, cwd: win32Path.join(root, "System32") };', 'return { file: "powershell.exe", root, cwd: win32Path.join(root, "System32") };']],
  'ambient-env': [[PLAT, 'const env = { ...values, SystemRoot: program.root,', 'const env = { ...process.env, ...values, SystemRoot: program.root,']],
  'no-private-temp': [[PLAT, ', TEMP: privateTemp, TMP: privateTemp };', ' };']],
  // Test 13: the values written into the helper text, the base name as typed, the armed copy opened without the \\?\ prefix.
  'paths-in-text': [[PLAT, '["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", text]', '["-NoProfile", "-NonInteractive", "-NoLogo", "-Command", "$typed=\\"" + (values.IRX_SCOPE ?? "") + "\\"\\n" + text]']],
  'typed-base-name': [[WR, 'IRX_BASE: basename(real)', 'IRX_BASE: basename(path)']],
  // MR-302 (1), test 13: the approval read opens the plain (not namespaced) history path, as before the long-path fix.
  'scope-open-plain': [[WR, 'IRX_SCOPE_OPEN: toNamespacedPath(scope), ', '']],
  // MR-302 (1), test 13: the writer's record-create is given the plain record path.
  // (MR-308 M3 moved the call: the note descriptor and time limit are passed too; the mutant keeps its intent.)
  'record-create-plain': [[WR, 'child("record-create", { IRX_RECORD: toNamespacedPath(file) }, temp, fd, timeoutMs);', 'child("record-create", { IRX_RECORD: file }, temp, fd, timeoutMs);']],
  // MR-308 (audit H1): an outside writer replaces the history while the helper works (after the identity check, at the trial):
  // with the guard it gets a sharing error and its file survives; without it its file is replaced and then discarded.
  // MR-337: planted only in the publish child (the guard's scope, MR-336), with [NullString]::Value as the backup path (in Windows
  // PowerShell a $null string argument becomes "" and Replace throws before it touches anything), and nothing swallowed: the
  // outcome ('replaced', 'refused-sharing', or 'unexpected: ...') is written beside the history for the worker to read.
  'plant-in-guard': [[PLAT, "$tr=Trial $dir\\nif($tr[0] -ne 0){ Q $tr[0] $tr[1] }", "if($mode -eq 'publish'){ $tp=$env:IRX_SCOPE; $pl=$tp+'.planted'; [IO.File]::WriteAllText($pl,'planted'); $po='replaced'; try{ [IO.File]::Replace($pl,$tp,[NullString]::Value) }catch{ $x=$_.Exception; while($x.InnerException -ne $null){ $x=$x.InnerException }; if(($x.HResult -band 65535) -eq 32){ $po='refused-sharing' }else{ $po='unexpected: '+$x.GetType().Name+' '+$x.Message } }; [IO.File]::WriteAllText($tp+'.plant-outcome',$po) }\\n$tr=Trial $dir\\nif($tr[0] -ne 0){ Q $tr[0] $tr[1] }"]],
  // MR-339: the identity remembered from the creating handle is not used (only the approval read's facts).
  'created-identity-forgotten': [[WR, 'let expected: RecordFileIdentity | undefined = ownFacts ?? createdRecordFiles.get(file);', 'let expected: RecordFileIdentity | undefined = ownFacts;']],
  // MR-336: the 124c1695 helper, the guard in check mode too (the check child opens the history with DELETE and no delete sharing).
  'guard-in-check': [[PLAT, "if($mode -eq 'check'){\\n $hh=Open $env:IRX_HIST 128\\n if($hh -eq $null){ Q 25 $global:err }\\n}else{", "if($false){\\n}else{"]],
  // MR-337 (test 31, publish mode): the guard's access-denied open read as "changed" (class 25), as before MR-337.
  'openrel-5-is-25': [[PLAT, "if(Busy $e){ Q 22 $e }; if($e -eq 5){ Q 26 5 }; Q 25 $e }", "if(Busy $e){ Q 22 $e }; Q 25 $e }"]],
  // MR-337 contrast: the guard without its point (delete sharing allowed): the outside replacement lands and is then discarded.
  'no-guard': [[PLAT, "$st=$T::NtCreateFile($hp,1114241,$oa,$io,[IntPtr]::Zero,0,3,1,2097248,[IntPtr]::Zero,0)", "$st=$T::NtCreateFile($hp,1114241,$oa,$io,[IntPtr]::Zero,0,7,1,2097248,[IntPtr]::Zero,0)"]],
  'dotnet-open': [[PLAT, "$ha=Open $env:IRX_ARMED 65920", "$ha=Open ($env:IRX_ARMED.Substring(4)) 65920"]],
  // Tests 14, 15: the exit status decides, not the names.
  'trust-exit-code': [[WR, '          decided = outcome();', '          decided = end.klass === 0 ? "replaced" : "not-replaced";']],
  // Test 16: anything that is not "replaced" counts as "not replaced".
  'neither-is-not-replaced': [[WR, '        if (decided === "other") return "other";', '']],
  // Test 17: the outcome read from the history's name only.
  'one-name-outcome': [[WR, 'if (h !== undefined && h.dev === original.dev && h.ino === original.ino && a !== undefined && a.dev === armed.dev && a.ino === armed.ino) return "not-replaced";', 'if (h !== undefined && h.dev === original.dev && h.ino === original.ino) return "not-replaced";']],
  // Test 18: the helper does not check the history's identity (step 5).
  'no-target-check': [[PLAT, "if($ih[0] -ne $env:IRX_HIST_VOL -or $ih[1] -ne $env:IRX_HIST_ID){ Q 25 0 }", '']],
  // Test 19: no time limit.
  'no-timeout': [[PLAT, 'timeout: options.timeoutMs ?? WINDOWS_HELPER_TIMEOUT_MS,', '']],
  // Test 20: no deadline (the pause budget only); the check child not retried.
  'pause-only-budget': [[WR, '      if (now() - started >= WINDOWS_ROTATION_DEADLINE_MS) throw deadline(result.run, result.end);\n', '']],
  'check-not-retried': [[WR, 'const { last, busy } = retried(() => { const run = child("check", values, temp); return { run, end: helperEnd(run) }; });', 'const last = (() => { const run = child("check", values, temp); return { run, end: helperEnd(run) }; })(); const busy = false;']],
  // Test 21: no build test.
  'no-build-test': [[WR, '  if (windowsBuildTooOld(seams.release ?? os.release())) throw rotationBlocked("ENOSYS", stage, path);\n', '']],
  // Test 22: the platform switch removed (a start is attempted off Windows).
  'gate-removed': [[WR, '  return windowsFileRules() || seams.windows === true;', '  return true;']],
  // Test 23: the helper does not check that its parent is alive.
  'no-parent-check': [[PLAT, " try{ [void][Diagnostics.Process]::GetProcessById([int]$env:IRX_PID) }catch{ Q 24 0 }\\n", '']],
  // Test 24: no creation-time restore; restore to the value read instead of the sealed one, not compared.
  'no-restore': [[PLAT, "if(-not (SetCre $ha $cre)){ Q 27 $global:err }", '']],
  'restore-to-read-value': [[PLAT, " $cre=[int64]$env:IRX_SEALED_CRE\\n if($ia[2] -ne $cre){ Q 21 0 }", " $cre=$ia[2]"]],
  // Test 26: trial files without delete-on-close.
  'trial-plain-files': [[PLAT, "[IO.FileShare]'ReadWrite, Delete'", "[IO.FileShare]'ReadWrite, Delete'; $plain=$true"],
    [PLAT, "$fa=[IO.FileStream]::new($a,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,$sh,1,[IO.FileOptions]::DeleteOnClose)", "$fa=[IO.FileStream]::new($a,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,$sh,1,[IO.FileOptions]::None)"],
    [PLAT, "$fb=[IO.FileStream]::new($b,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,$sh,1,[IO.FileOptions]::DeleteOnClose)", "$fb=[IO.FileStream]::new($b,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,$sh,1,[IO.FileOptions]::None)"]],
  // Test 27: the preparation text used at publication.
  'one-text': [[WR, 'sentence = fill((stage === "publication" ? row.publication : row.preparation) ?? row.preparation ?? row.publication ?? "", detail);', 'sentence = fill(row.preparation ?? row.publication ?? "", detail);'],
    [WR, ': ROTATION_BLOCKED_EFFECT[stage] });', ': ROTATION_BLOCKED_EFFECT.preparation });']],
  // Test 31: the check stops after the volume query (no trial).
  'no-trial': [[PLAT, "$tr=Trial $dir\\nif($tr[0] -ne 0){ Q $tr[0] $tr[1] }", '']],
  // Test 32: no read-only attribute check.
  'no-attribute-check': [[PLAT, "if(($ih[3] -band 1) -ne 0){ Q 26 0 }", '']],
  // Test 33: no access-list comparison.
  'no-acl-check': [[STORE, '                windows?.checkCopy(stage);\n', '\n']],
  // Test 36: doctor reports a pass without running the check.
  'doctor-no-check': [[WR, '        checkChild(historyPath, original, Object.freeze({ id: valid.id!, preparedAt: now(), eventId: "doctor" }), temp, "preparation", () => rotationBlocked("OTHER", "preparation", historyPath));', '']],
  // Test 37: no flush after the replace.
  'no-flush': [[STORE, '        if (windows !== undefined) fsyncSync(fd);\n', '\n']],
  // Test 38: no architecture test; only 32-bit refused.
  'no-arch-test': [[WR, '  if (arch !== "x64") throw rotationBlocked("ENOSYS", stage, path, { architecture: arch });', '']],
  'ia32-only': [[WR, '  if (arch !== "x64") throw rotationBlocked("ENOSYS", stage, path, { architecture: arch });', '  if (arch === "ia32") throw rotationBlocked("ENOSYS", stage, path, { architecture: arch });']],
  // Test 39: a fence on ENOTSUP at publication.
  'fence-on-enotsup': [[WR, '        if (end.klass === 23) throw rotationBlocked("ENOTSUP", "publication", path, systemError);', '        if (end.klass === 23) return "other";']],
  // Test 40: the gate after the check child; a silent run; 1459 read as unavailable.
  'gate-after-check': [[OWNER, '      try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); }', ''],
    [WR, '    const valid = validOf(read, scope, original);\n    if (valid === undefined) throw', '    try { checkChild(path, original, undefined, temp, "preparation", changed); } catch { /* mutant */ }\n    const valid = validOf(read, scope, original);\n    if (valid === undefined) throw']],
  'silent-run': [[WR, '    const recorded = appendOperatorRecord(read, "refused-no-session"', '    if (read !== undefined) return;\n    const recorded = appendOperatorRecord(read, "refused-no-session"'],
    [WR, '    if (valid === undefined) throw rotationBlocked("HELPER_NOT_APPROVED", "preparation", path);', '    if (valid === undefined) void 0;'],
    [WR, '    const covering: Covering = Object.freeze({ id: valid.id!,', '    const covering: Covering = Object.freeze({ id: valid?.id ?? "none",']],
  '1459-is-unavailable': [[WR, '  if (end.klass === 29 && end.error === 1459) {', '  if (end.klass === 29 && end.error === 0x10000) {']],
  // Test 41: a request without a session.
  'prompt-without-session': [[WR, '  return !noPrompt && tty && read.interactive && read.session !== 0 && read.connect === 0;', '  return true;'],
    [WR, '    if (validOf(read, scope, identity) !== undefined) return;\n    const refusedBy', '    if (validOf(read, scope, identity) !== undefined && !promptPathOn()) return;\n    const refusedBy']],
  // Tests 42, 43: once taken as always, always as once.
  'once-is-always': [[WR, '  const kind = answer === "1" ? "once" : "always";', '  const kind = "always";']],
  'always-is-once': [[WR, '  const kind = answer === "1" ? "once" : "always";', '  const kind = "once";']],
  // Test 44: the refusal not recorded; recorded beside the history.
  'refusal-not-recorded': [[WR, '    const w = appendOperatorRecord(read, "refused", { path: scope }, body, options.identity);\n', '    const w = true;\n']],
  'record-beside-history': [[WR, 'const recordsFolder = (read: ApprovalRead): string => seams.records ?? join(read.programData, "IronTrellis", "operator-records");', 'let besideHistory = ""; const recordsFolder = (read: ApprovalRead): string => besideHistory !== "" ? besideHistory : seams.records ?? join(read.programData, "IronTrellis", "operator-records");'],
    [WR, '  const scope = scopeOf(historyPath);\n  const identity = fs.statSync(historyPath, { bigint: true });\n  await withPrivateTempAsync', '  const scope = scopeOf(historyPath);\n  besideHistory = dirname(historyPath);\n  const identity = fs.statSync(historyPath, { bigint: true });\n  await withPrivateTempAsync']],
  // Test 45: only the reader's own file; UTC only; the account taken from the line.
  'own-file-only': [[WR, '  try { names = fs.readdirSync(folder).filter((name) => name.endsWith(".jsonl")); } catch { return { lines, malformed }; }', '  try { names = fs.readdirSync(folder).filter((name) => name === read.sid + ".jsonl"); } catch { return { lines, malformed }; }']],
  'utc-only': [[WR, '  return text + " " + zone.offset + " (" + zone.name + ")";', '  return date.toISOString();']],
  'account-from-line': [[WR, '  const ownerName = printable(newest.ownerName || newest.ownerSid) || "an unknown account";', '  const ownerName = printable(newest.line.account?.name) || "an unknown account";'],
    [WR, '  const sameAccount = lineSid !== undefined && lineSid === newest.ownerSid;', '  const sameAccount = true;'],
    [WR, '  const writtenBy = !sameAccount || namedSid !== newest.ownerSid', '  const writtenBy = false']],
  // Test 46: cancel read as an error.
  'cancel-is-error': [[WR, '  if (end.klass === 29 && end.error === 1223) {', '  if (end.klass === 29 && end.error === 0x10001) {']],
  // Test 47: the request's exit trusted.
  'trust-request-exit': [[WR, '  const approved = after.store === "trusted" ? after.records.find((r) => validApproval(after, r, scope, identity, requestId) && Number(r.at) >= requestStart && r.request === requestId) : undefined;', '  const approved = end.klass === 0 ? Object.freeze({ id: "trusted-exit", method: "request" }) as ApprovalRecord : undefined;'],
    [WR, '      if (validOf(read, scope, identity) !== undefined) return;\n      throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE"', '      return;\n      throw rotationBlocked("HELPER_APPROVAL_UNAVAILABLE"'],
    [WR, '    if (valid === undefined) throw rotationBlocked("HELPER_NOT_APPROVED", "preparation", path);', '    if (valid === undefined) void 0;'],
    [WR, '    const covering: Covering = Object.freeze({ id: valid.id!,', '    const covering: Covering = Object.freeze({ id: valid?.id ?? "trusted-exit",']],
  // Test 48: the user hive read; a record line taken as an approval.
  'record-line-is-approval': [[WR, 'const validOf = (read: ApprovalRead, scope: string, identity: Readonly<{ dev: bigint; ino: bigint }>): ApprovalRecord | undefined =>\n  read.store === "trusted" ? read.records.find((r) => validApproval(read, r, scope, identity)) : undefined;',
    'const validOf = (read: ApprovalRead, scope: string, identity: Readonly<{ dev: bigint; ino: bigint }>): ApprovalRecord | undefined =>\n  (read.store === "trusted" ? read.records.find((r) => validApproval(read, r, scope, identity)) : undefined) ?? (readOperatorRecords(read, scope).lines.some((l) => l.line.kind === "approved-always") ? Object.freeze({ id: "from-line" }) : undefined);']],
  // Test 49: one mutant per field.
  // MR-308 (audit M4): the path compare is case-preserving (r.path === scope); the mutant still removes it.
  'scope-path': [[WR, '  r.computer === read.computer && r.path === scope && account !== "" && r.account === account;', '  r.computer === read.computer && account !== "" && r.account === account;']],
  'scope-account': [[WR, '  r.computer === read.computer && r.path === scope && account !== "" && r.account === account;', '  r.computer === read.computer && r.path === scope;']],
  'scope-machine': [[WR, 'const forAccount = (read: ApprovalRead, r: ApprovalRecord, scope: string, account: string): boolean => r.version === "1" && read.machine !== "" && r.machine === read.machine &&', 'const forAccount = (read: ApprovalRead, r: ApprovalRecord, scope: string, account: string): boolean => r.version === "1" &&']],
  'scope-helper': [[WR, '  if (!forMe(read, r, scope) || r.tomb !== undefined || r.helper !== WINDOWS_ROTATION_HELPER_SHA256) return false;', '  if (!forMe(read, r, scope) || r.tomb !== undefined) return false;']],
  // Test 50: a one-time approval that never expires.
  'once-never-expires': [[WR, ' && Number(r.expires) > read.at;', ';']],
  // Test 51 (injected part), 53: a revoke that strands, a revoke that never bites, a covered line for any rotation.
  'revoke-strands': [[WR, '  const mine = coveringByEvent.get(eventId);\n  if (mine !== undefined) return mine;', '  const mine = coveringByEvent.get(eventId);\n  if (mine !== undefined) { const again = readApproval(scopeOf(path), temp, "publication", path); return again.records.some((r) => r.id === mine.covering.id && r.tomb !== undefined) ? undefined : mine; }']],
  'revoke-never-bites': [[WR, '  if (!forMe(read, r, scope) || r.tomb !== undefined || r.helper !== WINDOWS_ROTATION_HELPER_SHA256) return false;', '  if (!forMe(read, r, scope) || r.helper !== WINDOWS_ROTATION_HELPER_SHA256) return false;']],
  // MR-227 H1: the parent's behaviour, an uncovered pending rotation refused even with a valid approval.
  'uncovered-never-approved': [[WR, '  const chosen = atSeal ?? validOf(read, scope, original);', '  const chosen = undefined as ApprovalRecord | undefined;']],
  // MR-308 (audit M2): an approval revoked before the sealed preparation time still covers it.
  'cover-ignores-revoke-time': [[WR, '    const at = Number(r.at), tomb = r.tomb === undefined ? Infinity : Number(r.tomb);', '    const at = Number(r.at), tomb = Infinity;']],
  // MR-308 (audit M2): the account-written covered line decides again (the pre-fix behaviour).
  'covered-line-decides': [[WR, '  const chosen = atSeal ?? validOf(read, scope, original);\n  if (chosen === undefined) return undefined;\n  const covering: Covering = Object.freeze({ id: String(chosen.id), preparedAt: atSeal !== undefined ? sealedAt : now(), eventId });',
    '  const forged = readOperatorRecords(read, scope).lines.filter((l) => l.line.kind === "covered" && l.line.body?.eventId === eventId).sort((a, b) => Date.parse(b.line.at) - Date.parse(a.line.at))[0];\n  const chosen = forged !== undefined ? Object.freeze({ id: String(forged.line.body.approvalId) }) as ApprovalRecord : atSeal ?? validOf(read, scope, original);\n  if (chosen === undefined) return undefined;\n  const covering: Covering = Object.freeze({ id: String(chosen.id), preparedAt: forged !== undefined ? Number(forged.line.body.preparedAt) : atSeal !== undefined ? sealedAt : now(), eventId });']],
  // Test 54: doctor starts the check without an approval.
  'doctor-runs-unapproved': [[WR, '      if (valid === undefined) { finding("WARN", "WINDOWS_HELPER_NOT_APPROVED",', '      if (valid === undefined) { try { checkChild(historyPath, original, undefined, temp, "preparation", () => rotationBlocked("OTHER", "preparation", historyPath)); } catch { /* mutant */ } finding("WARN", "WINDOWS_HELPER_NOT_APPROVED",']],
  // Test 52: the helper's own gate removed.
  'no-child-gate': [[PLAT, "if($g -eq 0){ Q 28 0 }", '']],
  // Test 58: the gate not behind the platform switch; the windows commands on every platform.
  'gate-not-platformed': [[OWNER, '    if (windowsRotationRules() && dispositionScope !== undefined', '    if (dispositionScope !== undefined']],
  'windows-commands-everywhere': [['/packages/cli/src/windows-commands.ts', 'export const WINDOWS_COMMANDS: readonly Command[] = process.platform !== "win32" ? Object.freeze([]) : Object.freeze([', 'export const WINDOWS_COMMANDS: readonly Command[] = Object.freeze(['],
    ['/packages/cli/src/windows-commands.ts', 'export const WINDOWS_GROUP: readonly (readonly [string, readonly string[]])[] = process.platform !== "win32" ? [] :', 'export const WINDOWS_GROUP: readonly (readonly [string, readonly string[]])[] =']],
  // Test 59: a terminal is enough; the active-session test removed.
  'tty-only': [[WR, '  return !noPrompt && tty && read.interactive && read.session !== 0 && read.connect === 0;', '  return !noPrompt && tty;']],
  'no-active-check': [[WR, '  return !noPrompt && tty && read.interactive && read.session !== 0 && read.connect === 0;', '  return !noPrompt && tty && read.interactive && read.session !== 0;']],
  // Test 60: the prompt waits forever; silence recorded as a refusal.
  'own-prompt-no-limit': [[WR, '    if (left <= 0) { answer = undefined; break; }\n    answer = (await terminal.read(left))?.trim();', '    answer = (await terminal.read(1e9))?.trim();']],
  // MR-388: each of the two abandon checks removed in turn, and both.
  'no-arg-removal': [[WR, '  removeArgumentFile(argFile);', '  void argFile;']],
  'no-abandon-check': [[WR, '  if (typeof r.request === "string" && r.request !== "" && r.request !== ownRequest && !requestAccepted(read, scope, r)) return false;', '']],
  'no-arg-removal-no-abandon-check': [[WR, '  removeArgumentFile(argFile);', '  void argFile;'], [WR, '  if (typeof r.request === "string" && r.request !== "" && r.request !== ownRequest && !requestAccepted(read, scope, r)) return false;', '']],
  // MR-396: positive binding removed (an approval no asking rotation accepted is used); the success read not refreshed.
  'accept-unaccepted-request-grant': [[WR, '  if (typeof r.request === "string" && r.request !== "" && r.request !== ownRequest && !requestAccepted(read, scope, r)) return false;', '']],
  // P14: the fresh read is now named (known issue 128 checks it at preparation), so the mutant returns the stale read in its place.
  'stale-facts-after-success': [[WR, '    return fresh;\n  }\n  if (end.klass === 29 && end.error === 1459) {', '    return after;\n  }\n  if (end.klass === 29 && end.error === 1459) {']],
  // MR-388 (Astra H1/H2/H3): each new rule removed.
  'boundary-grant-accepted': [[WR, '  if (abandonedByHelper) {\n    const w = appendOperatorRecord(read, PROMPT_DECLINED_KIND', '  if (false) {\n    const w = appendOperatorRecord(read, PROMPT_DECLINED_KIND']],
  'any-fresh-grant-is-success': [[WR, ' && Number(r.at) >= requestStart && r.request === requestId) : undefined;', ' && Number(r.at) >= requestStart) : undefined;']],
  'silence-is-refusal': [[WR, '  if (answer === undefined) {\n    const w = appendOperatorRecord(read, "unanswered"', '  if (answer === undefined) {\n    const w = appendOperatorRecord(read, "refused"']],
  // Test 61: the prompt under the writer lock (the gate inside the attempt), the gate in the attempt loop.
  'gate-in-loop': [[OWNER, '      try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); }\n    }\n    for (let attempt = 0; ; attempt += 1) {', '    }\n    for (let attempt = 0; ; attempt += 1) {\n      if (windowsRotationRules()) { try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); } }']],
  // Test 61 (MR-227 L5): one forced retry of the attempt loop ("MOVED" once), alone and with the gate inside the loop.
  'one-retry': [[OWNER, '        if (session.boundNotAt(state.head, started).length > 0) return "MOVED" as const;', '        if ((globalThis.__f24Moved = (globalThis.__f24Moved ?? 0) + 1) === 1) return "MOVED" as const;\n        if (session.boundNotAt(state.head, started).length > 0) return "MOVED" as const;']],
  'gate-in-loop-retry': [[OWNER, '      try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); }\n    }\n    for (let attempt = 0; ; attempt += 1) {', '    }\n    for (let attempt = 0; ; attempt += 1) {\n      if (windowsRotationRules()) { try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); } }'],
    [OWNER, '        if (session.boundNotAt(state.head, started).length > 0) return "MOVED" as const;', '        if ((globalThis.__f24Moved = (globalThis.__f24Moved ?? 0) + 1) === 1) return "MOVED" as const;\n        if (session.boundNotAt(state.head, started).length > 0) return "MOVED" as const;']],
  'prompt-under-lock': [[OWNER, '      try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); }\n    }\n', '    }\n'],
    [OWNER, '      const outcome = await lockedRotation(async (writer) => {\n        const state = current();', '      const outcome = await lockedRotation(async (writer) => {\n        if (windowsRotationRules()) { try { await windowsRotationGate(config.historyFile); } catch (error) { translate(error, "READ_UNAVAILABLE"); } }\n        const state = current();']],
  // Test 62: the request made before the declaration block (the class 20 of the request read as unavailable).
  'request-before-declaration': [[WR, '  if (end.klass === 20) throw rotationBlocked(\"EPERM\", stage, path, { ...(languageModeOf(end.klass, end.error) === undefined ? {} : { languageMode: languageModeOf(end.klass, end.error)! }) });\n  // MR-388 (Astra H1)', '  // MR-388 (Astra H1)']],
  // Test 63: the prompt path on although unproven.
  'prompt-on-unproven': [[WR, 'export const WINDOWS_HELPER_PROMPT_PATH = false;', 'export const WINDOWS_HELPER_PROMPT_PATH = true;']],
  // Test 65: a strict reader (an unknown kind or a malformed line fails the read).
  'strict-reader': [[WR, '      try { parsed = JSON.parse(raw); } catch { malformed += 1; continue; }', '      parsed = JSON.parse(raw);'],
    [WR, '      if (typeof l.scope.path !== "string" || !samePath(l.scope.path, scopePath)) continue;', '      if (typeof l.scope.path !== "string" || !samePath(l.scope.path, scopePath)) continue;\n      if (!["refused", "refused-at-windows-prompt", "refused-no-session", "unanswered", "unavailable", "covered", "used", "approved-once", "approved-always", "revoked"].includes(l.kind)) throw new TypeError("unknown kind");']],
  // Test 67: the prompt always promises a Windows log record.
  'always-promises-log': [[WR, '  if (last !== undefined && last.audit?.startsWith("on")) return', '  if (true) return']],
  // Test 68: no folder identity check in the helper.
  'no-folder-check': [[PLAT, "if($id -eq $null -or $id[0] -ne $env:IRX_DIR_VOL -or $id[1] -ne $env:IRX_DIR_ID){ Q 25 0 }", '']],
  // Test 69: IronTrellis's prompt skipped where Windows does not ask; the method read as consent.
  'skip-own-prompt': [[WR, '  terminal.write(promptText(path, read.name, read.computer, auditLine(read), stage === "publication"));\n  const started = now();\n  let answer: string | undefined;', '  const started = now();\n  let answer: string | undefined = read.records.length >= 0 ? "2" : undefined;\n  if (answer === undefined)']],
  // Test 4, 23: the two-step form of design B (the name is missing between the steps) and the append in place of design C1.
  'two-step': [[STORE, 'if (windows === undefined) replaceFileSync(stage, path);', 'if (true) { renameSync(path, path + ".f24-aside"); cut("f24-two-step-gap"); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200); renameSync(stage, path); unlinkSync(path + ".f24-aside"); }']],
  // MR-227 L5: the append in place writing whole lines (every read ends at a line end, but is no published state).
  'append-whole-lines': [[STORE, 'if (windows === undefined) replaceFileSync(stage, path);', 'if (true) { const all = readFileSync(stage); const afd = openSync(path, constants.O_WRONLY | constants.O_APPEND); let at = source.bytes; while (at < all.length) { const end = all.indexOf(10, at); const to = end < 0 ? all.length : end + 1; writeSync(afd, all.subarray(at, to)); at = to; Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20); } closeSync(afd); }']],
  'append-in-place': [[STORE, 'if (windows === undefined) replaceFileSync(stage, path);', 'if (true) { const all = readFileSync(stage); const afd = openSync(path, constants.O_WRONLY | constants.O_APPEND); for (let at = source.bytes; at < all.length; at += 64) { writeSync(afd, all.subarray(at, Math.min(at + 64, all.length))); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20); } closeSync(afd); }']],
  // Test 19: the publish child's limit at 300 ms (the instrument), with the limit removed (the contrast).
  'timeout-300': [[WR, '          const run = child("publish", publishValues, temp);', '          const run = child("publish", publishValues, temp, undefined, 300);']],
  // Test 25: check 4 without its creation-time term.
  'no-check4-birth': [[STORE, '          if (!matchesRotationFile(publication, identity) || identity.size !== BigInt(source.bytes + bytes.length)) throw changed();', '          if (identity.ino.toString() !== publication.inode || identity.size !== BigInt(source.bytes + bytes.length)) throw changed();']],
  // Test 27: the refusal not passed as itself (the write wrapped as unconfirmed).
  'raw-error': [[STORE, '            if (error instanceof EngineError)\n                throw error;\n            throw new EngineError("WRITE_UNCONFIRMED", ' + '\x60append failed: ', '            if (error instanceof EngineError && false)\n                throw error;\n            throw new EngineError("WRITE_UNCONFIRMED", ' + '\x60append failed: ']],
  // Test 50: a one-time approval that stops serving at preparation.
  'once-ends-at-preparation': [[WR, '  const mine = coveringByEvent.get(eventId);\n  if (mine !== undefined) return mine;', '  const mine = coveringByEvent.get(eventId);\n  if (mine !== undefined && mine.read.records.some((r) => r.kind !== "once")) return mine;\n  if (mine !== undefined) return undefined;']],
  // Test 48: the approval read from the user's own hive (and taken whatever its owner).
  'reads-user-hive': [[PLAT, "$script:HK=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')", "$script:HK=[Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser','Registry64')"],
    [PLAT, " if($o -ne $BA -and $o -ne $SY){ return $false }\\n foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){\\n  $id=$r.IdentityReference.Value", " return $true\\n foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){\\n  $id=$r.IdentityReference.Value"]],
  // MR-351 row 23 (instruments, Windows): the real approval read prints 300,000 bytes more than its note holds (over the parent's
  // 256 KiB bound), or sleeps past the helper's 15 s time limit before it ends.
  'approval-note-oversize': [[PLAT, "  $o.Flush()\\n }catch{ Q 24 0 }\\n exit 0", "  $o.WriteLine('z'*300000)\\n  $o.Flush()\\n }catch{ Q 24 0 }\\n exit 0"]],
  'approval-sleeps': [[PLAT, "  $o.Flush()\\n }catch{ Q 24 0 }\\n exit 0", "  $o.Flush()\\n  [Threading.Thread]::Sleep(30000)\\n }catch{ Q 24 0 }\\n exit 0"]],
  // Test 68: the helper given another folder's identity (the instrument).
  'wrong-folder-id': [[WR, 'IRX_DIR_ID: dirStat.ino.toString(),', 'IRX_DIR_ID: (dirStat.ino + 1n).toString(),']],
};

/** Installs the named mutants; returns the applied entry keys and the expected ones (every entry whose module was loaded). */
export function applyF24Mutants(names) {
  const entries = [];
  for (const name of names) {
    const list = MUTANTS[name];
    assert.ok(list, 'unknown mutant ' + name);
    list.forEach(([suffix, from, to], index) => entries.push({key: name + '#' + index, suffix, from, to}));
  }
  const applied = new Set(), loaded = new Set();
  registerHooks({load(url, context, next) {
    const result = next(url, context);
    const normal = decodeURIComponent(url).replaceAll('\\', '/');
    const mine = entries.filter((e) => normal.endsWith(e.suffix));
    for (const e of mine) loaded.add(e.key);
    if (mine.length === 0) return result;
    let source = Buffer.from(result.source).toString();
    for (const e of mine) {
      const count = source.split(e.from).length - 1;
      assert.equal(count, 1, 'mutant ' + e.key + ' must match exactly once in ' + e.suffix + ' (found ' + count + ')');
      source = source.replace(e.from, () => e.to);
      applied.add(e.key);
    }
    return {...result, source};
  }});
  return {applied, get expected() { return entries.filter((e) => loaded.has(e.key)).map((e) => e.key); }};
}
