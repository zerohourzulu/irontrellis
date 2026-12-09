// Uses the held reader, ordinary loader, and production anchor judge. The between-read
// hook and behavioral controls are adapted from w6's m29.mjs and the review probe.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import fs from 'node:fs';
import {registerHooks} from 'node:module';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const [reader, directory, name, control = 'normal', work = 'writable', pinMode = 'valid'] = process.argv.slice(2);
if (name === 'head-conflicts') {
  for (const fixture of ['head-wrong','head-correct']) {
    const headDirectory = path.join(directory,fixture);
    assert.equal(JSON.parse(fs.readFileSync(path.join(headDirectory,'manifest.json'))).head.position,3);
    for (const change of ['e-append','f-append']) {
      execFileSync(process.execPath,[...process.execArgv,process.argv[1],reader,headDirectory,change],{stdio:'inherit'});
    }
  }
  process.exit(0);
}
const stableCases = {
  'mode-only':['HISTORY_CONFLICT','COMPANION_CHANGED_DURING_RUN'],
  'mtime-only':['HISTORY_CONFLICT','COMPANION_CHANGED_DURING_RUN'],
  'invalid-syntax':['ANCHOR_LOG_UNREADABLE','ANCHOR_LOG_UNREADABLE'],
  'wrong-root':['ATTESTED_STATE_ROOT_MISMATCH','ANCHOR_LOG'],
  'bad-migration':['MIGRATION_MARKER_INVALID',undefined]
};
if (name === 'metadata-conflicts') {
  for (const change of Object.keys(stableCases)) {
    for (const workMode of ['writable','readonly']) {
      for (const pinState of ['valid','malformed']) {
        execFileSync(process.execPath,[...process.execArgv,process.argv[1],reader,directory,change,'normal',workMode,pinState],{stdio:'inherit'});
      }
    }
  }
  process.exit(0);
}
if (name === 'conflicts') {
  for (const change of ['e-append','e-rewrite','e-quiet']) {
    for (const workMode of ['writable','readonly']) {
      for (const pinState of ['valid','malformed']) {
        if (change === 'e-quiet' && workMode === 'writable' && pinState === 'valid') continue;
        execFileSync(process.execPath,[...process.execArgv,process.argv[1],reader,directory,change,'normal',workMode,pinState],{stdio:'inherit'});
      }
    }
  }
  process.exit(0);
}
const manifest = JSON.parse(fs.readFileSync(path.join(directory, 'manifest.json')));
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
function input(file) {
  const bytes = fs.readFileSync(path.join(directory, file));
  assert.equal(digest(bytes), manifest.files[file], file);
  return bytes;
}
const stableCase = Object.hasOwn(stableCases,name);
const boundary = stableCase || ['e-append','e-rewrite','e-quiet','f-append'].includes(name);
const logName = boundary ? 'history.jsonl.anchors' : name;
const expected = manifest.cases.find(c => c.file === logName).expected;
const suppliedPin = input(expected.pin ?? 'history.jsonl.head');
const parsedPin = JSON.parse(suppliedPin);
if (pinMode === 'malformed') delete parsedPin.recordHash;
const pin = pinMode === 'malformed' ? Buffer.from(JSON.stringify(parsedPin)) : suppliedPin;
const bytes = name === 'invalid-syntax' ? Buffer.from('{BAD}\n') : input(name === 'wrong-root' ? 'rewrite-after.anchors' : logName);
const history = input('history.jsonl');
const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'm29-'));
const overlong = name.startsWith('overlong-');
const logParent = overlong ? path.join(dir,'a'.repeat(160),'b'.repeat(160)) : dir;
if (overlong) fs.mkdirSync(logParent,{recursive:true});
const log = path.join(logParent, 'history.jsonl.anchors');
fs.writeFileSync(log, bytes);
const trace = {boundaryCalls:0, lengths:[], comparisons:[], stagingFailures:[], planned:[], planChecks:[], roots:[], projections:[], entries:[]};
globalThis.m29 = {
  trace,
  between() {
    if (!boundary) return;
    trace.boundaryCalls++;
    if (name === 'e-rewrite') {
      const next = input('rewrite-after.anchors');
      assert.equal(next.length, bytes.length);
      assert.notDeepEqual(next, bytes);
      fs.writeFileSync(log, next, {flag:'r+'});
    } else if (name === 'mode-only') fs.chmodSync(log,0o400);
    else if (name === 'mtime-only') fs.utimesSync(log,1580000000,1580000000);
    else if (name === 'e-append' || name === 'f-append') {
      const next = input('append-after.anchors');
      assert.ok(next.length > bytes.length && next.subarray(0, bytes.length).equals(bytes));
      fs.appendFileSync(log, next.subarray(bytes.length));
    }
    if (work === 'readonly') fs.chmodSync(dir,0o500);
  },
  lookup(kind, position) { trace[kind].push(position); return position; }
};
const src = pathToFileURL(path.resolve('packages/core/src') + '/').href;
function replace(s, needle, repl) {
  assert.equal(s.split(needle).length, 2, needle);
  return s.replace(needle, () => repl);
}
registerHooks({load(url, ctx, next) {
  const result = next(url, ctx);
  if (!url.startsWith(src)) return result;
  let s = String(result.source);
  switch (url.slice(src.length)) {
    case 'history-facts-prepared-replay.ts':
      s = replace(s, 'const backing=companions.backing()', 'globalThis.m29.between(); const backing=companions.backing()');
      break;
    case 'history-facts-held-owner.ts': {
      if (control === 'all-roots') {
        s = replace(s,'attestation?.version===HEAD_ATTESTATION_VERSION_2&&','');
        s = replace(s,'if(entry.attestation.version===HEAD_ATTESTATION_VERSION_2)','');
      }
      if (boundary) {
        if (control === 'h10-handoff') {
          // H10 itself, with only its final digest comparison removed. Its opening
          // fstat still compares the second descriptor size with the planning size.
          s = replace(s,'again.sha256!==companions.anchors!.sha256||','');
        } else {
          const lengthGuard = "if(size!==first.bytes)changed('anchors','history companion changed during run');";
          const digestGuard = "if(second.sha256!==first.sha256)changed('anchors');";
          const bypass = name === 'f-append';
          s = replace(s, lengthGuard, 'globalThis.m29.trace.lengths.push([first.bytes,size]);' +
            (bypass ? '' : lengthGuard));
          s = replace(s, digestGuard, 'globalThis.m29.trace.comparisons.push({first,second});' +
            (bypass ? 'originals[descriptors.indexOf(file)]=fstatSync(file.fd,{bigint:true});' : digestGuard));
          s = replace(s,'stagingFailure={error};','globalThis.m29.trace.stagingFailures.push(error.detail);stagingFailure={error};');
        }
      }
      break;
    }
    case 'planned-root-table.ts':
      s = replace(s,'this.plannedPositions=count;', 'globalThis.m29.trace.planned=Array.from(positions.subarray(0,count));this.plannedPositions=count;');
      break;
    case 'canonical-record-backing.ts':
      if (control === 'missing-as-match' || control === 'h10-guard') {
        s = replace(s,'if(this.queryPorts.plannedOnly)throw new EngineError("READ_UNAVAILABLE","historical state root was not planned",{reason:"PROJECTION_UNSUPPORTED",field:"stateRoots"});',
          control === 'missing-as-match' ? 'if(this.queryPorts.plannedOnly)return undefined;' :
            'if(this.queryPorts.plannedOnly)throw new RecordStoreError("FACTS_UNAVAILABLE");');
      }
      break;
    case 'anchor.ts':
      if (boundary && control !== 'h10-handoff') {
        const guard = 'if (plan && !plan.hasPlan(position))';
        const historicalControl = control === 'missing-as-match' || control === 'h10-guard';
        s = replace(s,guard,'if (plan) globalThis.m29.trace.planChecks.push(position); ' + (historicalControl ? 'if (false)' : guard));
      }
      s = replace(s,'const root = rootAt(state, position);',
        'const root = rootAt(state, globalThis.m29.lookup("roots", ' +
        (control === 'head-root' ? 'state.head.position' : 'position') + '));');
      s = replace(s,'projectionHeadAt(state, position) !== a.projectionHead',
        'projectionHeadAt(state, globalThis.m29.lookup("projections", position)) !== a.projectionHead');
      s = replace(s,'sink.head(Object.freeze({','globalThis.m29.trace.entries.push([head.position,status]);sink.head(Object.freeze({');
      break;
    default: return result;
  }
  return {...result, source:s};
}});

const {openHeldHistoryFacts} = await import(src + 'history-facts-held-owner.ts');
const {OwnerMemoryLedger} = await import(src + 'owner-memory-ledger.ts');
const {loadBytes, judgeInspectReplay, parseInspectPin} = await import(src + 'store.ts');
const {localAnchorLog} = await import(src + 'anchor.ts');
const {defaultReplayHooks} = await import(src + 'replay.ts');
const fds = [];
function held(file) {
  const fd = fs.openSync(file, 'r');
  fds.push(fd);
  return {fd, size:fs.fstatSync(fd).size};
}
const ledger = new OwnerMemoryLedger({stage3A:true});
let facts, head, tables, plannedPositions, error, diagnostics;
try {
  if (reader === 'bounded') {
    facts = openHeldHistoryFacts({history:held(path.join(directory,'history.jsonl')), companions:{
      pin:{bytes:pin,label:'pin'}, anchors:{...held(log),label:overlong ? log : 'history.jsonl.anchors'},
      ...(name === 'bad-migration' ? {migrated:{bytes:Buffer.from('{}'),label:'migrated'}} : {})}, witness:false},
      {workParent:dir,memoryLedger:ledger});
    head = facts.identity().head;
    ({tables, plannedPositions} = facts.memory());
  } else {
    assert.equal(reader, 'ordinary');
    const loaded = loadBytes(history, defaultReplayHooks);
    if (loaded.error) throw loaded.error;
    judgeInspectReplay('held history', loaded.state, pos => loaded.recordHashes[pos],
      parseInspectPin(pin.toString(),'pin'), undefined, [localAnchorLog(log)], undefined);
    head = loaded.state.head;
  }
} catch (e) {
  error = {code:e.code,detail:e.detail,message:e.message};
  if (overlong || (boundary && control === 'normal' && ['COMPANION_CHANGED_DURING_RUN','PROJECTION_UNSUPPORTED'].includes(e.detail?.reason))) {
    const {snapshotFailureDiagnostic,anchorReadDiagnostic} = await import(pathToFileURL(path.resolve('packages/mcp-gateway/dist/snapshot-public-error.js')).href);
    diagnostics = {snapshot:snapshotFailureDiagnostic(e,'BEFORE_TARGET'),verify:anchorReadDiagnostic(e,'verify'),inspect:anchorReadDiagnostic(e,'inspect')};
  }
} finally {
  try { facts?.close(); ledger.close(); }
  finally { for (const fd of fds) fs.closeSync(fd); fs.chmodSync(dir,0o700); fs.rmSync(dir,{recursive:true}); }
}
console.log(JSON.stringify({reader,name,control,work,pinMode,head,tables,plannedPositions,error,diagnostics,anchorEntriesJudged:trace.entries.length,...trace}).replaceAll(dir,'WORK'));
const refusal = [error?.code,error?.detail?.reason];
if (boundary) {
  assert.equal(trace.boundaryCalls,1);
  if (name === 'f-append') {
    assert.deepEqual(refusal,['READ_UNAVAILABLE','PROJECTION_UNSUPPORTED']);
    assert.equal(error.detail.field,'stateRoots');
    const prior = bytes.toString().trimEnd().split('\n').map(line => JSON.parse(line).attestation.head.position);
    assert.deepEqual(trace.entries,prior.map(p=>[p,'PREFIX_OK']));
    assert.equal(trace.planChecks.at(-1),3);
    assert.ok(!trace.roots.includes(3));
    if (manifest.head.position === 3) assert.deepEqual(trace.planned,[1]);
  } else if (pinMode === 'malformed') {
    assert.deepEqual(refusal,['ROLLBACK_DETECTED','PIN_MALFORMED']);
    assert.deepEqual(trace.lengths,[]);
    assert.deepEqual(trace.roots,[]);
    assert.deepEqual(trace.entries,[]);
  } else if (stableCase) {
    assert.deepEqual(refusal,stableCases[name]);
    const identity = {bytes:bytes.length,sha256:digest(bytes)};
    assert.deepEqual(trace.comparisons,[{first:identity,second:identity}]);
    if (work === 'readonly') assert.deepEqual(trace.stagingFailures.map(e=>e.token),['EACCES']);
  } else {
    if (name === 'e-quiet') {
      assert.equal(work,'readonly');
      assert.deepEqual(refusal,['READ_UNAVAILABLE','WORK_SPACE_UNAVAILABLE']);
      assert.equal(error.detail.token,'EACCES');
    } else {
      assert.deepEqual(refusal,['HISTORY_CONFLICT','COMPANION_CHANGED_DURING_RUN']);
    }
    const next = name === 'e-quiet' ? bytes : input(name === 'e-append' ? 'append-after.anchors' : 'rewrite-after.anchors');
    assert.deepEqual(trace.lengths,[[bytes.length,next.length]]);
    if (name === 'e-append') assert.deepEqual(trace.comparisons,[]);
    else assert.deepEqual(trace.comparisons,[{first:{bytes:bytes.length,sha256:digest(bytes)},second:{bytes:next.length,sha256:digest(next)}}]);
    assert.deepEqual(trace.stagingFailures.map(e=>e.token),work === 'readonly' && name !== 'e-append' ? ['EACCES'] : []);
    if (name !== 'e-quiet') {
      assert.equal(trace.entries.length,0);
      assert.deepEqual(trace.roots,[parsedPin.attestation.head.position]);
      assert.deepEqual(trace.projections,trace.roots);
    }
  }
  if (control === 'normal' && ['COMPANION_CHANGED_DURING_RUN','PROJECTION_UNSUPPORTED'].includes(refusal[1])) {
    for (const [verb,outcome] of Object.entries({snapshot:'No snapshot was created.',verify:'Nothing was verified.',inspect:'Nothing was reported.'})) {
      const d = diagnostics[verb];
      assert.equal(d.reason,refusal[0]);
      assert.equal(d.errorReason,refusal[1]);
      assert.ok(d.detail.includes(outcome));
      if (refusal[1] === 'PROJECTION_UNSUPPORTED') {
        assert.equal(d.field,'stateRoots');
        assert.match(d.detail,/bounded memory \(stateRoots\)/);
        assert.match(d.nextStep,/report.*maintainers.*stateRoots/i);
      } else assert.match(d.nextStep,/no gateway, anchoring job, copy, backup or sync tool.*run the command again/);
    }
  }
} else if (expected.status === 'OK') {
  assert.equal(error,undefined);
  assert.deepEqual(JSON.parse(JSON.stringify(head)),manifest.head);
  const entries = bytes.toString().trimEnd().split('\n').map(line => JSON.parse(line).attestation);
  const pinAttestation = JSON.parse(pin).attestation;
  const v2 = [pinAttestation,...entries].filter(a => a.version.endsWith('/2')).map(a => a.head.position);
  assert.deepEqual(trace.entries,entries.map(a => [a.head.position,'PREFIX_OK']));
  assert.deepEqual(trace.roots,v2);
  assert.deepEqual(trace.projections,v2);
  if (reader === 'bounded') {
    const planned = [...new Set(v2)].sort((a,b) => a-b);
    assert.deepEqual(trace.planned, planned);
    assert.equal(plannedPositions,planned.length);
    if (name === 'history.jsonl.anchors') assert.deepEqual(planned,[0,708,1408,1416]);
    if (expected.plannedCount !== undefined) assert.equal(plannedPositions,expected.plannedCount);
    assert.equal(ledger.sealOutcome().seal,'SEALED');
  }
} else if (expected.status === 'UNREADABLE') {
  assert.deepEqual(refusal,['ANCHOR_LOG_UNREADABLE','ANCHOR_LOG_UNREADABLE']);
  assert.deepEqual(trace.entries,[]);
  if (overlong) {
    const line = bytes.toString().split('\n').findIndex(row => Buffer.byteLength(row) > 65536) + 1;
    assert.ok(line > 0 && log.length > 300);
    assert.equal(error.detail.line,line);
    assert.equal(error.detail.cause,'LINE_TOO_LONG');
    for (const [verb,outcome] of Object.entries({snapshot:'No snapshot was created.',verify:'Nothing was verified.',inspect:'Nothing was reported.'})) {
      const d = diagnostics[verb];
      assert.equal(d.reason,'ANCHOR_LOG_UNREADABLE');
      assert.ok(d.detail.includes(`line ${line} is longer than 65,536 bytes`));
      assert.ok(d.detail.includes(outcome));
      assert.match(d.nextStep,/Repair or restore the log .*run the command again/);
    }
  }
} else if (expected.status === 'INVALID') {
  assert.deepEqual(refusal,['ATTESTED_STATE_ROOT_MISMATCH','ANCHOR_LOG']);
  assert.equal(error.detail.anchoredHead.position,expected.position);
} else {
  assert.equal(expected.status,'ROLLBACK');
  assert.deepEqual(refusal,['ROLLBACK_DETECTED','ANCHOR_LOG_ROLLBACK']);
  assert.equal(error.detail.anchoredHead.position,expected.position);
}
