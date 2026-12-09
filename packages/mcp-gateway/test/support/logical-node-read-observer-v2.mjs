// TEST03 prototype only. API invocation entries are neither Core marks nor disk reads.
// Install before importing any product module. This module imports Node builtins only.
import fs from 'node:fs';
import { AsyncLocalStorage } from 'node:async_hooks';
import { syncBuiltinESMExports } from 'node:module';
import { basename, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const CALLBACK_NAMES = ['beginEntry', 'settleEntry', 'enterHost', 'leaveHostContext', 'settleHost'];
const MAX_EVENTS = 20_000;
const MAX_ERRORS = 128;
const descriptorEqual = (a, b) => a !== undefined && b !== undefined &&
  a.value === b.value && a.writable === b.writable && a.enumerable === b.enumerable && a.configurable === b.configurable;

// Why the storage folder's owner uid and owner-only mode are not compared where the product's ownerOnlyModeEnforced() is
// false. The caller counts this as a skip (a skipped subtest with this reason), never as a pass.
export const PARENT_PRIVACY_SKIP_REASON = 'storage folder owner uid and owner-only mode not compared: ownerOnlyModeEnforced() is false here ' +
  '(Windows), where Node synthesises the mode (a directory reports 0o40666), there is no process.getuid, and the folder is private by its ACL ' +
  '(docs/PLATFORMS.md section 3); the premise (no getuid, synthesised 0o666 permission bits) was checked instead';

// Pure privacy verdict for a canonical, non-symlink directory's bigint lstat. ownerOnlyModeEnforced is the product's
// platform answer, passed in by the caller (this module imports Node builtins only); getuid is process.getuid.
// Where it is true the uid and mode comparison runs exactly as before; where it is false only the Windows premise
// is checked and the result names the skipped comparison. Anything else is refused (null).
export function parentPrivacyVerdict(stat, { ownerOnlyModeEnforced, getuid }) {
  if (ownerOnlyModeEnforced === true) {
    if (typeof getuid !== 'function' || stat.uid !== BigInt(getuid()) || (stat.mode & 0o077n) !== 0n) return null;
    return { check: 'uid-and-mode', skipReason: null };
  }
  if (ownerOnlyModeEnforced === false) {
    if (getuid !== undefined || (stat.mode & 0o777n) !== 0o666n) return null;
    return { check: 'acl-premise', skipReason: PARENT_PRIVACY_SKIP_REASON };
  }
  return null;
}

export function installLogicalNodeReadObserver({ historyFile, aliases = [], sidefilePaths = [], absentMemberPaths = [], ownerOnlyModeEnforced = true }) {
  // Omitted means the POSIX comparison (fail closed on Windows); a caller passes the product's ownerOnlyModeEnforced().
  if (typeof ownerOnlyModeEnforced !== 'boolean') throw new Error('TEST03 ownerOnlyModeEnforced must be the product boolean');
  const native = Object.fromEntries(['openSync', 'readFileSync', 'readSync', 'closeSync', 'statSync', 'fstatSync', 'lstatSync', 'realpathSync']
    .map(name => [name, Object.getOwnPropertyDescriptor(fs, name)]));
  for (const [name, descriptor] of Object.entries(native)) {
    if (descriptor === undefined || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'function')
      throw new Error(`TEST03 native descriptor unavailable: ${name}`);
  }
  const context = new AsyncLocalStorage();
  const targetAliases = new Set();
  const sidefiles = new Map();
  const absentMembers = new Map();
  let absentMembersBound = false;
  const descriptors = new Map();
  const tokenSpans = new WeakMap();
  const events = [], spans = [], errors = [];
  const invocationStack = [];
  let canonicalHistoryPath = null, targetIdentity = null;
  let captureEnabled = false, started = false, restored = false;
  let sequence = 0, fdGeneration = 0, unknownAttributions = 0, droppedEvents = 0;
  let targetOpenEntries = 0, targetReadEntries = 0;
  let bridge = null;

  function pathOf(value) {
    if (typeof value === 'string') return resolve(value);
    if (value instanceof URL && value.protocol === 'file:') return resolve(fileURLToPath(value));
    // Current closed source uses strings. No arbitrary coercion or lossy Buffer decoding.
    return null;
  }
  function identityOf(stat) {
    return { dev: stat.dev.toString(), ino: stat.ino.toString(), nlink: stat.nlink.toString(), scalarType: 'bigint-decimal' };
  }
  const sameIdentity = (a, b) => a !== null && b !== null && a.dev === b.dev && a.ino === b.ino;
  function identityAt(path) {
    try { return { identity: identityOf(Reflect.apply(native.statSync.value, fs, [path, { bigint: true }])), error: null }; }
    catch (error) { return { identity: null, error }; }
  }
  function identityAtFD(fd) {
    try { return { identity: identityOf(Reflect.apply(native.fstatSync.value, fs, [fd, { bigint: true }])), error: null }; }
    catch (error) { return { identity: null, error }; }
  }
  // Closed reader-source registration only. These are the five terms-undefined
  // readLiveFamily root members, not request-Q, barrier, or packed paths.
  const readerMemberSuffixes = Object.freeze([
    'attempt.json', 'report.json', 'stopping.json', 'recovery-permit.json', 'recovery-used.json',
  ]);
  function originalLstat(path) {
    try { return { stat: Reflect.apply(native.lstatSync.value, fs, [path, { bigint: true }]), error: null }; }
    catch (error) { return { stat: null, error }; }
  }
  function originalRealpath(path) {
    try { return { path: Reflect.apply(native.realpathSync.value, fs, [path]), error: null }; }
    catch (error) { return { path: null, error }; }
  }
  function privateParentAt(path) {
    const found = originalLstat(path), canonical = originalRealpath(path);
    if (found.stat === null || found.stat.isSymbolicLink() || !found.stat.isDirectory() ||
      canonical.error !== null || canonical.path !== path) return null;
    const privacy = parentPrivacyVerdict(found.stat, { ownerOnlyModeEnforced, getuid: process.getuid });
    if (privacy === null) return null;
    return { identity: identityOf(found.stat), uid: found.stat.uid.toString(),
      mode: found.stat.mode.toString(), canonicalPath: canonical.path, privacy };
  }
  const sameParent = (a, b) => a !== null && b !== null && sameIdentity(a.identity, b.identity) &&
    a.uid === b.uid && a.mode === b.mode && a.canonicalPath === b.canonicalPath &&
    a.privacy.check === b.privacy.check && a.privacy.skipReason === b.privacy.skipReason;
  function absentMemberMetadata(path, binding) {
    const parent = privateParentAt(binding.parentPath), child = originalLstat(path), target = identityAt(canonicalHistoryPath);
    if (!sameParent(parent, binding.parent) || child.stat !== null || child.error?.code !== 'ENOENT' ||
      !sameIdentity(target.identity, targetIdentity)) return null;
    return { parent, childLstat: 'ENOENT', targetIdentity: target.identity };
  }
  function bindAbsentMembers() {
    absentMembersBound = false;
    if (!Array.isArray(absentMemberPaths) || (absentMemberPaths.length !== 0 && absentMemberPaths.length !== readerMemberSuffixes.length))
      throw new Error('TEST03 absent members require exactly the five registered reader paths, or none');
    if (absentMemberPaths.length === 0) { absentMembers.clear(); absentMembersBound = true; return; }
    const proposed = new Map();
    let commonParent = null, commonStem = null;
    for (const value of absentMemberPaths) {
      const path = pathOf(value);
      if (typeof value !== 'string' || value !== path || proposed.has(path) || targetAliases.has(path) || sidefiles.has(path))
        throw new Error('TEST03 invalid or overlapping absent reader member path');
      const match = /^([0-9a-f]{64})\.(attempt\.json|report\.json|stopping\.json|recovery-permit\.json|recovery-used\.json)$/.exec(basename(path));
      if (match === null) throw new Error('TEST03 unlisted absent reader member');
      const parentPath = dirname(path), parent = privateParentAt(parentPath);
      if (parent === null || (commonParent !== null && commonParent !== parentPath) ||
        (commonStem !== null && commonStem !== match[1])) throw new Error('TEST03 noncanonical or changed absent member parent');
      commonParent = parentPath; commonStem = match[1];
      const binding = { parentPath, parent, stem: match[1], member: match[2] };
      if (absentMemberMetadata(path, binding) === null) throw new Error('TEST03 reader member is not independently absent');
      proposed.set(path, binding);
    }
    if (new Set([...proposed.values()].map(binding => binding.member)).size !== readerMemberSuffixes.length)
      throw new Error('TEST03 absent reader member set is incomplete');
    absentMembers.clear();
    for (const [path, binding] of proposed) absentMembers.set(path, binding);
    absentMembersBound = true;
  }
  function errorSummary(error) {
    const value = {};
    try { if (typeof error?.name === 'string') value.name = error.name; } catch { /* retain absence */ }
    try { if (typeof error?.code === 'string') value.code = error.code; } catch { /* retain absence */ }
    return value;
  }
  function recordError(kind, detail) {
    if (!captureEnabled) return;
    if (errors.length >= MAX_ERRORS) { droppedEvents++; return; }
    let message;
    try { message = typeof detail === 'string' ? detail : JSON.stringify(detail); }
    catch { message = 'observer detail unavailable'; }
    errors.push({ sequence: ++sequence, kind, message });
  }
  function observe(work) {
    try { return work(); }
    catch (error) { recordError('bookkeeping', errorSummary(error)); return undefined; }
  }
  function markUnknown(event, detail) {
    event.attributionComplete = false;
    if (!event.unknownRecorded && event.spanIds.length > 0) {
      event.unknownRecorded = true; unknownAttributions++;
      recordError('unknown-attribution', { eventId: event.id, detail });
    }
  }
  function requireIdle() {
    if (context.getStore() !== undefined || spans.some(span => span.exitSequence === null) || invocationStack.length !== 0)
      throw new Error('TEST03 observation still active');
  }
  function bindCanonicalHistory(canonicalPath, additionalAliases = []) {
    requireIdle();
    if (captureEnabled || started) throw new Error('TEST03 bind before capture starts');
    const path = pathOf(canonicalPath);
    if (path === null || !Array.isArray(additionalAliases)) throw new Error('TEST03 invalid canonical binding');
    const found = identityAt(path);
    if (found.identity === null) throw found.error;
    const proposed = [path, historyFile, ...aliases, ...additionalAliases].map(pathOf);
    if (proposed.some(alias => alias === null)) throw new Error('TEST03 unsupported target alias');
    for (const alias of proposed) {
      const current = identityAt(alias);
      if (!sameIdentity(current.identity, found.identity)) throw new Error('TEST03 alias does not name target history');
    }
    canonicalHistoryPath = path; targetIdentity = found.identity;
    for (const alias of proposed) targetAliases.add(alias);
    for (const value of sidefilePaths) {
      const side = pathOf(value);
      if (side === null) throw new Error('TEST03 unsupported sidefile path');
      const current = identityAt(side);
      if (current.identity === null) throw current.error;
      sidefiles.set(side, current.identity);
    }
    bindAbsentMembers();
    // Off-phase probe descriptors were tracked without detailed events; classify by identity now.
    for (const entry of descriptors.values()) {
      if (sameIdentity(entry.identity, targetIdentity)) entry.canonicalPath = canonicalHistoryPath;
    }
    return canonicalHistoryPath;
  }
  function currentSpanIds() {
    const ids = [];
    for (let span = context.getStore(); span !== undefined; span = span.previous) ids.push(span.id);
    return ids;
  }
  function newEvent(api, family, input) {
    if (!captureEnabled) return null;
    if (events.length >= MAX_EVENTS) { droppedEvents++; return null; }
    const path = typeof input === 'number' ? null : pathOf(input);
    const event = {
      id: events.length + 1, sequence: ++sequence, api, family,
      rawPathOrFd: typeof input === 'number' || typeof input === 'string' ? input : input instanceof URL ? input.href : null,
      resolvedPath: path,
      rawInputType: typeof input === 'number' ? 'fd' : typeof input === 'string' ? 'string' : input instanceof URL ? 'URL' : typeof input,
      canonicalPath: null, role: 'unknown', identity: null, fdGeneration: null,
      spanIds: currentSpanIds(), parentEventId: invocationStack.at(-1)?.id ?? null,
      attributionComplete: true, unknownRecorded: false,
      outcome: null, settleSequence: null, startedBeforeDelegate: true,
    };
    events.push(event);
    for (const id of event.spanIds) {
      const span = spans[id - 1];
      if (span === undefined) markUnknown(event, 'missing ancestor span');
      else span.entryIds.push(event.id);
    }
    return event;
  }
  function classify(event, path, identity, metadataError = null) {
    if (event === null) return;
    event.identity = identity;
    const requestedTarget = path !== null && targetAliases.has(path);
    const isTarget = sameIdentity(identity, targetIdentity);
    if (requestedTarget || isTarget) {
      event.role = 'target-H'; event.canonicalPath = canonicalHistoryPath;
      if (!event.targetCounted) {
        event.targetCounted = true;
        if (event.family === 'open') targetOpenEntries++;
        if (event.family === 'read') targetReadEntries++;
      }
      if (!isTarget) markUnknown(event, 'target identity unavailable or changed');
    } else if (identity !== null) {
      event.role = path !== null && sidefiles.has(path) ? 'host-sidefile' : 'other';
      event.canonicalPath = path;
      if (path !== null && sidefiles.has(path) && !sameIdentity(identity, sidefiles.get(path)))
        markUnknown(event, 'known sidefile identity changed');
    } else markUnknown(event, metadataError === null ? 'identity unavailable' : errorSummary(metadataError));
  }
  function classifyOptionalHistoryAbsence(event, path, error) {
    // The pinned Core positive probes these two exact optional sidefiles.
    // A failed open is exempt only after independent original metadata confirms
    // both its continued absence and the unchanged target history identity.
    if (event === null || event.api !== 'fs.openSync' || event.family !== 'open' ||
      canonicalHistoryPath === null || targetIdentity === null || path === null ||
      targetAliases.has(path) || error?.code !== 'ENOENT') return false;
    const role = path === `${canonicalHistoryPath}.migrated` ? 'optional-migrated-absent'
      : path === `${canonicalHistoryPath}.anchors` ? 'optional-anchors-absent' : null;
    if (role === null) return false;
    const optional = identityAt(path), target = identityAt(canonicalHistoryPath);
    if (optional.identity !== null || optional.error?.code !== 'ENOENT' || !sameIdentity(target.identity, targetIdentity)) return false;
    event.role = role; event.canonicalPath = path; event.identity = null;
    event.nativeENOENT = true; event.optionalAbsenceVerified = true;
    event.targetIdentityVerified = target.identity;
    return true;
  }
  function beginRegisteredAbsence(event, path) {
    if (event === null || path === null || targetAliases.has(path) || !absentMembers.has(path)) return;
    // This is captured BEFORE delegation. Every ancestor matters: an inner
    // pending span does not revive an already-settled outer span.
    const allAncestorsUnsettled = event.spanIds.length > 0 && event.spanIds.every(id => spans[id - 1]?.exitSequence === null);
    event.registeredAbsenceAtEntry = { allAncestorsUnsettled,
      metadata: allAncestorsUnsettled ? absentMemberMetadata(path, absentMembers.get(path)) : null };
  }
  function classifyRegisteredReaderAbsence(event, path, error) {
    if (event === null || event.api !== 'fs.openSync' || event.family !== 'open' ||
      path === null || targetAliases.has(path) || error?.code !== 'ENOENT' || !absentMembers.has(path) ||
      event.registeredAbsenceAtEntry?.allAncestorsUnsettled !== true || event.registeredAbsenceAtEntry.metadata === null) return false;
    const binding = absentMembers.get(path), after = absentMemberMetadata(path, binding);
    if (after === null) return false;
    event.role = 'registered-reader-member-absent'; event.canonicalPath = path; event.identity = null;
    event.nativeENOENT = true; event.registeredAbsenceVerified = true;
    event.registeredMember = { stem: binding.stem, member: binding.member, parentPath: binding.parentPath };
    event.registeredAbsenceAfter = after;
    // Bracketed metadata is not proof against adversarial swap-and-restore.
    return true;
  }
  function beginRead(api, input) {
    const event = newEvent(api, 'read', input);
    if (event === null) return null;
    if (typeof input === 'number') {
      const entry = descriptors.get(input), current = identityAtFD(input);
      event.fdGeneration = entry?.generation ?? null;
      classify(event, entry?.path ?? null, current.identity, current.error);
      if (entry === undefined || !sameIdentity(entry.identity, current.identity)) markUnknown(event, 'unknown or changed fd generation/identity');
      event.identityBefore = current.identity;
    } else {
      const path = pathOf(input), current = path === null ? { identity: null, error: null } : identityAt(path);
      classify(event, path, current.identity, current.error); event.identityBefore = current.identity;
    }
    return event;
  }
  function settle(event, outcome, error) {
    if (event === null) return;
    event.outcome = outcome; event.settleSequence = ++sequence;
    if (outcome === 'threw') event.nativeError = errorSummary(error);
    if (event.family === 'read') {
      const current = event.rawInputType === 'fd' ? identityAtFD(event.rawPathOrFd)
        : event.resolvedPath !== null ? identityAt(event.resolvedPath) : { identity: null, error: null };
      event.identityAfter = current.identity;
      if (!sameIdentity(event.identityBefore, current.identity)) markUnknown(event, 'read identity changed or unavailable after native call');
    }
    for (const id of event.spanIds) {
      const span = spans[id - 1];
      if (span?.exitSequence !== null && span?.exitSequence !== undefined && event.sequence > span.exitSequence && event.role === 'target-H')
        span.lateTargetNodeEventIds.push(event.id);
    }
  }
  function invocation(event, work) {
    if (event !== null) invocationStack.push(event);
    try { return work(); }
    finally { if (event !== null) observe(() => {
      if (invocationStack.pop() !== event) recordError('invocation-stack', 'improper native API nesting');
    }); }
  }
  const wrapped = {
    openSync: function (...args) {
      const event = observe(() => newEvent('fs.openSync', 'open', args[0])) ?? null;
      const path = observe(() => pathOf(args[0])) ?? null;
      observe(() => beginRegisteredAbsence(event, path));
      let value;
      try { value = invocation(event, () => Reflect.apply(native.openSync.value, this, args)); }
      catch (error) {
        observe(() => {
          if (!classifyOptionalHistoryAbsence(event, path, error) && !classifyRegisteredReaderAbsence(event, path, error))
            classify(event, path, null, error);
          settle(event, 'threw', error);
        });
        throw error;
      }
      observe(() => {
        const current = identityAtFD(value);
        const entry = { generation: ++fdGeneration, path, identity: current.identity,
          canonicalPath: sameIdentity(current.identity, targetIdentity) ? canonicalHistoryPath : path };
        descriptors.set(value, entry);
        if (event !== null) event.fdGeneration = entry.generation;
        classify(event, path, current.identity, current.error); settle(event, 'returned');
      });
      return value;
    },
    readFileSync: function (...args) {
      const event = observe(() => beginRead('fs.readFileSync', args[0])) ?? null;
      let value;
      try { value = invocation(event, () => Reflect.apply(native.readFileSync.value, this, args)); }
      catch (error) { observe(() => settle(event, 'threw', error)); throw error; }
      observe(() => settle(event, 'returned')); return value;
    },
    readSync: function (...args) {
      const event = observe(() => beginRead('fs.readSync', args[0])) ?? null;
      let value;
      try { value = invocation(event, () => Reflect.apply(native.readSync.value, this, args)); }
      catch (error) { observe(() => settle(event, 'threw', error)); throw error; }
      observe(() => settle(event, 'returned')); return value;
    },
    closeSync: function (...args) {
      // Provenance only: no invented open/read unit for close. Even off-phase FDs are retired.
      const event = observe(() => {
        const currentEvent = newEvent('fs.closeSync', 'fd-lifecycle', args[0]);
        if (currentEvent === null) return null;
        const entry = descriptors.get(args[0]), current = identityAtFD(args[0]);
        currentEvent.fdGeneration = entry?.generation ?? null;
        classify(currentEvent, entry?.path ?? null, current.identity, current.error);
        if (entry === undefined || !sameIdentity(entry.identity, current.identity))
          markUnknown(currentEvent, 'unknown or changed closing fd');
        return currentEvent;
      }) ?? null;
      let value;
      try { value = invocation(event, () => Reflect.apply(native.closeSync.value, this, args)); }
      catch (error) {
        observe(() => { if (event !== null) markUnknown(event, 'failed close leaves fd provenance ambiguous'); settle(event, 'threw', error); });
        throw error;
      }
      observe(() => { descriptors.delete(args[0]); settle(event, 'returned'); }); return value;
    },
  };
  function restoreCallbacks(force = false) {
    if (bridge === null) return;
    if (!force) requireIdle();
    const currentBridge = bridge;
    for (const name of CALLBACK_NAMES) {
      const expected = currentBridge.installed[name];
      if (!descriptorEqual(Object.getOwnPropertyDescriptor(currentBridge.namespace, name), expected))
        recordError('callback-descriptor-changed', name);
      Object.defineProperty(currentBridge.namespace, name, currentBridge.original[name]);
    }
    bridge = null;
  }
  function attachHostBridge(namespace) {
    requireIdle();
    if (bridge !== null || captureEnabled || started) throw new Error('TEST03 attach bridge once before capture');
    const original = {};
    for (const name of CALLBACK_NAMES) {
      const descriptor = Object.getOwnPropertyDescriptor(namespace, name);
      if (descriptor === undefined || !Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'function')
        throw new Error(`TEST03 missing live own-data callback: ${name}`);
      original[name] = descriptor;
    }
    const wrappers = {
      enterHost: function (...args) {
        const token = Reflect.apply(original.enterHost.value, this, args);
        if (captureEnabled) observe(() => {
          if ((typeof token !== 'object' || token === null) && typeof token !== 'function') {
            unknownAttributions++; recordError('host-token', 'original enterHost did not return an opaque token'); return;
          }
          if (tokenSpans.has(token)) { unknownAttributions++; recordError('host-token', 'reused token'); return; }
          const path = pathOf(args[2]), previous = context.getStore();
          const span = { id: spans.length + 1, parentId: previous?.id ?? null,
            name: args[0], intentId: args[1], canonicalHistoryPath: path !== null && targetAliases.has(path) ? canonicalHistoryPath : null,
            enterSequence: ++sequence, leaveSequence: null, exitSequence: null, outcome: null,
            targetOpenAtEnter: targetOpenEntries, targetReadAtEnter: targetReadEntries,
            targetOpenAtExit: null, targetReadAtExit: null, entryIds: [], lateTargetNodeEventIds: [], previous };
          if (span.canonicalHistoryPath === null) { unknownAttributions++; recordError('host-path', 'host target path is not prebound'); }
          spans.push(span); tokenSpans.set(token, span); context.enterWith(span);
        });
        return token;
      },
      leaveHostContext: function (...args) {
        try { return Reflect.apply(original.leaveHostContext.value, this, args); }
        finally { if (captureEnabled) observe(() => {
          const span = tokenSpans.get(args[0]);
          if (span === undefined || context.getStore() !== span || span.leaveSequence !== null) {
            unknownAttributions++; recordError('host-context-leave', 'unknown token or improper nesting'); return;
          }
          span.leaveSequence = ++sequence; context.enterWith(span.previous);
        }); }
      },
      settleHost: function (...args) {
        const value = Reflect.apply(original.settleHost.value, this, args);
        if (captureEnabled) observe(() => {
          const span = tokenSpans.get(args[0]);
          if (span === undefined || span.exitSequence !== null || span.leaveSequence === null) {
            unknownAttributions++; recordError('host-settle', 'unknown, unsettled-context or repeated token'); return;
          }
          span.outcome = args[1]; span.exitSequence = ++sequence;
          span.targetOpenAtExit = targetOpenEntries; span.targetReadAtExit = targetReadEntries;
        });
        return value;
      },
    };
    const installed = { ...original };
    try {
      for (const [name, value] of Object.entries(wrappers)) {
        Object.defineProperty(namespace, name, { ...original[name], value });
        installed[name] = Object.getOwnPropertyDescriptor(namespace, name);
      }
    } catch (error) {
      for (const name of CALLBACK_NAMES) Object.defineProperty(namespace, name, original[name]);
      throw error;
    }
    bridge = { namespace, original, installed };
  }
  function startCapture() {
    requireIdle();
    if (restored || started || captureEnabled || bridge === null || targetIdentity === null || !absentMembersBound)
      throw new Error('TEST03 capture requires canonical binding and attached live bridge, once');
    started = true; captureEnabled = true;
  }
  function snapshot() {
    return structuredClone({ captureEnabled, canonicalHistoryPath, targetIdentity,
      targetOpenEntries, targetReadEntries, events,
      absentMemberRegistration: [...absentMembers].map(([path, binding]) => ({ path, ...binding })),
      spans: spans.map(({ previous, ...span }) => ({ ...span,
        targetOpenEntryIds: span.entryIds.filter(id => events[id - 1]?.role === 'target-H' && events[id - 1]?.family === 'open'),
        targetReadEntryIds: span.entryIds.filter(id => events[id - 1]?.role === 'target-H' && events[id - 1]?.family === 'read') })),
      errors, unknownAttributions, pendingSpans: spans.filter(span => span.exitSequence === null).length,
      pendingEntries: events.filter(event => event.outcome === null).length,
      lateTargetEntries: new Set(spans.flatMap(span => span.lateTargetNodeEventIds)).size,
      droppedEvents, bridgeAttached: bridge !== null,
      identityScope: 'canonical target dev+ino; prebound paths/symlink aliases; observed fd generations; original stat/fstat/lstat/realpath metadata; exact registered reader absence only; no adversarial swap-and-restore proof',
      units: { core: 'separate existing Core marks', open: 'Node high-level API invocation entries', read: 'Node high-level API invocation entries' } });
  }
  function stopCapture() {
    requireIdle();
    if (!captureEnabled) throw new Error('TEST03 capture is not enabled');
    captureEnabled = false;
  }
  function detachHostBridge() { restoreCallbacks(); }
  function restoreNative() {
    const restorationErrors = [];
    try { restoreCallbacks(true); } catch (error) { restorationErrors.push({ kind: 'callback-restore', ...errorSummary(error) }); }
    for (const name of Object.keys(wrapped)) {
      try { Object.defineProperty(fs, name, native[name]); }
      catch (error) { restorationErrors.push({ kind: 'native-restore', api: name, ...errorSummary(error) }); }
    }
    try { syncBuiltinESMExports(); }
    catch (error) { restorationErrors.push({ kind: 'esm-restore', ...errorSummary(error) }); }
    const descriptorsRestored = bridge === null && Object.keys(wrapped).every(name => descriptorEqual(Object.getOwnPropertyDescriptor(fs, name), native[name]));
    restored = descriptorsRestored;
    return { descriptorsRestored, errors: restorationErrors };
  }

  try {
    for (const [name, value] of Object.entries(wrapped)) Object.defineProperty(fs, name, { ...native[name], value });
    syncBuiltinESMExports();
  } catch (error) {
    for (const name of Object.keys(wrapped)) Object.defineProperty(fs, name, native[name]);
    syncBuiltinESMExports(); throw error;
  }
  return Object.freeze({ bindCanonicalHistory, attachHostBridge, startCapture, snapshot, stopCapture, detachHostBridge, restoreNative });
}
