// Test-only exact synthetic-config boundary fault; no product imports or source rewriting.
import fs from 'node:fs';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { resolve } from 'node:path';

export function installConfigCloseObserver({ configFile, faultEnabled, output, expectedFrames, openFrame }) {
  const names = ['openSync', 'closeSync'];
  const native = Object.fromEntries([...names, 'statSync', 'fstatSync', 'writeFileSync']
    .map(name => [name, Object.getOwnPropertyDescriptor(fs, name)]));
  const signDescriptor = Object.getOwnPropertyDescriptor(crypto, 'sign');
  const target = fs.realpathSync(configFile);
  if (target !== resolve(configFile)) throw Error('test config must have its exact canonical path');
  const identity = stat => ({ dev: stat.dev.toString(), ino: stat.ino.toString(), scalarType: 'bigint-decimal' });
  const expectedIdentity = identity(Reflect.apply(native.statSync.value, fs, [target, { bigint: true }]));
  const sameIdentity = (a, b) => a.dev === b.dev && a.ino === b.ino;
  const sameDescriptor = (a, b) => a && b && a.value === b.value && a.enumerable === b.enumerable &&
    a.configurable === b.configurable && a.writable === b.writable;
  const active = new Map(), opens = [], closes = [], faults = [], errors = [];
  let generation = 0, nativeSignCalls = 0, originalCloseCallsForConfig = 0;
  Object.defineProperty(fs, 'openSync', { ...native.openSync, value: function (...args) {
    const fd = Reflect.apply(native.openSync.value, this, args);
    generation++;
    if (typeof args[0] === 'string' && resolve(args[0]) === target) {
      let actual = null, stack = null, framesMatch = false;
      try {
        actual = identity(Reflect.apply(native.fstatSync.value, fs, [fd, { bigint: true }]));
        stack = new Error('test config open boundary').stack;
        framesMatch = stack.includes(openFrame) && expectedFrames.every(frame => stack.includes(frame));
      }
      catch (error) { errors.push({ phase: 'open-metadata', name: error.name, code: error.code }); }
      const row = { fd, generation, path: target, identity: actual, stack, framesMatch,
        targetIdentityMatches: actual !== null && sameIdentity(actual, expectedIdentity) };
      opens.push(row); active.set(fd, row);
    } else active.delete(fd);
    return fd;
  } });
  Object.defineProperty(fs, 'closeSync', { ...native.closeSync, value: function (...args) {
    const tracked = active.get(args[0]);
    if (tracked === undefined) return Reflect.apply(native.closeSync.value, this, args);
    let actual = null, stack = null, framesMatch = false, identityMatches = false;
    try {
      actual = identity(Reflect.apply(native.fstatSync.value, fs, [args[0], { bigint: true }]));
      stack = new Error('test config close boundary').stack;
      framesMatch = expectedFrames.every(frame => stack.includes(frame));
      identityMatches = tracked.identity !== null && sameIdentity(actual, tracked.identity) && sameIdentity(actual, expectedIdentity);
    } catch (error) { errors.push({ phase: 'close-metadata', name: error.name, code: error.code }); }
    const row = { ...tracked, identityBeforeClose: actual, framesMatch, identityMatches, stack,
      originalCloseCalled: false, originalCloseReturned: false, syntheticFault: false };
    closes.push(row); originalCloseCallsForConfig++; row.originalCloseCalled = true;
    let value;
    try { value = Reflect.apply(native.closeSync.value, this, args); row.originalCloseReturned = true; }
    catch (error) { row.nativeCloseError = { name: error.name, code: error.code }; throw error; }
    finally { active.delete(args[0]); }
    if (faultEnabled && faults.length === 0 && tracked.path === target && tracked.framesMatch && framesMatch && identityMatches) {
      const failure = Object.assign(new Error('Synthetic one-shot EIO after closing the exact test config fd'), { code: 'EIO', syscall: 'close' });
      row.syntheticFault = true;
      const fault = { ordinal: 1, code: failure.code, syscall: failure.syscall, message: failure.message,
        stack: failure.stack, fd: tracked.fd, generation: tracked.generation, path: target,
        originalCloseCalled: true, originalCloseReturned: true, framesMatch, identityMatches, identity: actual };
      faults.push(fault);
      throw failure;
    }
    return value;
  } });
  Object.defineProperty(crypto, 'sign', { ...signDescriptor, value: function (...args) {
    nativeSignCalls++; return Reflect.apply(signDescriptor.value, this, args);
  } });
  syncBuiltinESMExports();
  process.on('exit', exitCode => {
    for (const name of names) {
      try { Object.defineProperty(fs, name, native[name]); }
      catch (error) { errors.push({ phase: 'fs-restore', name, message: error.message }); }
    }
    try { Object.defineProperty(crypto, 'sign', signDescriptor); syncBuiltinESMExports(); }
    catch (error) { errors.push({ phase: 'sign/ESM-restore', message: error.message }); }
    const descriptorsRestored = names.every(name => sameDescriptor(Object.getOwnPropertyDescriptor(fs, name), native[name])) &&
      sameDescriptor(Object.getOwnPropertyDescriptor(crypto, 'sign'), signDescriptor);
    const data = { authoritative: true, phase: 'actual-CLI-exit-after-fault-or-healthy-command', pid: process.pid,
      ppid: process.ppid, exitCode, configFile: target, expectedIdentity, faultEnabled,
      nativeSignCalls, opens, closes, faults, originalCloseCallsForConfig,
      pendingConfigFDs: active.size, descriptorsRestored, errors,
      scope: 'One exact synthetic config path/dev+ino/tracked fd generation at pinned actual reader stack; original close once then one test-side EIO. No global close fault, Core exception fabrication or product seam.' };
    try { Reflect.apply(native.writeFileSync.value, fs, [output, JSON.stringify(data, null, 2) + '\n', { flag: 'wx', mode: 0o600 }]); }
    catch { /* Preserve the actual CLI exit; absent custody is a hard parent-test failure. */ }
  });
}
