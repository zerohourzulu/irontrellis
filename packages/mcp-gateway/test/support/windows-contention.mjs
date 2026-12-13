// Batch 15, GW4 (Astra 20261213T044201Z): the Windows acquisition branch of acquireHostLease, driven from a test file and
// from its worker process (windows-contention-worker.mjs). On Windows everything is native. Elsewhere the branch is selected
// with process.platform reporting "win32" for the duration of each gateway call, a Windows place forced (the host-lease
// seam's place) and the replace proof forced (its replaceRefused), so no control runs; the file system stays POSIX, where a
// rename over an open file is NOT refused, so a contender meeting a live holder there must have its refusal injected.
// A refusal is injected at the actual candidate-to-lease rename (fs.renameSync of gateway-host.lock.json.new-<uuid> onto
// gateway-host.lock.json), and every such rename is observed, injected or real, with its outcome.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { basename, join } from "node:path";
import * as seams from "#test-seams";
import * as ops from "../../dist/operations.js";

export const NATIVE = process.platform === "win32";
export const LEASE = "gateway-host.lock.json";
export const SHARING = Object.freeze(["EPERM", "EACCES", "EBUSY"]);
const HOST_LEASE = seams.HOST_LEASE ?? {};
const WINDOWS_PLACE = Object.freeze({ platform: "win32", machine: "volume:1", boot: "none", pidNamespace: "none", timeNamespace: "none" });

/** Select the Windows branch's forced parts for this process (nothing on Windows); resolves the undo. */
export function selectWindowsBranch() {
  if (NATIVE) return () => {};
  HOST_LEASE.place = WINDOWS_PLACE;
  HOST_LEASE.replaceRefused = true;
  return () => { delete HOST_LEASE.place; delete HOST_LEASE.replaceRefused; };
}
/** Run fn with process.platform reporting "win32" (natively, as it is). */
export function onWindowsBranch(fn) {
  if (NATIVE) return fn();
  const descriptor = Object.getOwnPropertyDescriptor(process, "platform");
  Object.defineProperty(process, "platform", { ...descriptor, value: "win32" });
  try { return fn(); } finally { Object.defineProperty(process, "platform", descriptor); }
}
/** Every candidate (.new-) name in the storage directory, sorted. */
export const candidates = (storage) => fs.readdirSync(storage).filter((n) => n.startsWith(LEASE + ".new-")).sort();
const isCandidateRename = (storage, from, to) => String(to) === join(storage, LEASE) && basename(String(from)).startsWith(LEASE + ".new-");

/**
 * One acquireHostLease on the Windows branch. options.inject: a code thrown at the candidate-to-lease rename instead of
 * renaming. options.afterRefusal(candidatePath): runs at the injected refusal, before the gateway goes on (the descriptor is
 * still open). options.hooks: { name: (real) => replacement } for other fs functions during the call (synced into the ESM
 * bindings). Resolves { outcome: "OWNS" | code, lease?, hostOwned?, renames: [{ candidate, code, injected }], candidates }.
 */
export function attempt(storage, options = {}) {
  const renames = [], realRename = fs.renameSync, saved = {};
  fs.renameSync = function (from, to, ...rest) {
    if (!isCandidateRename(storage, from, to)) return realRename.call(fs, from, to, ...rest);
    const candidate = basename(String(from));
    if (options.inject !== undefined) {
      renames.push({ candidate, code: options.inject, injected: true });
      options.afterRefusal?.(String(from));
      throw Object.assign(new Error(options.inject + ": test sharing refusal, rename '" + candidate + "'"), { code: options.inject, syscall: "rename" });
    }
    try { const r = realRename.call(fs, from, to, ...rest); renames.push({ candidate, code: "RENAMED", injected: false }); return r; }
    catch (error) { renames.push({ candidate, code: error?.code ?? String(error), injected: false }); throw error; }
  };
  for (const [name, make] of Object.entries(options.hooks ?? {})) { saved[name] = fs[name]; fs[name] = make(saved[name]); }
  syncBuiltinESMExports();
  let lease, failure;
  try { lease = onWindowsBranch(() => ops.acquireHostLease(storage)); } catch (error) { failure = error; }
  finally { fs.renameSync = realRename; for (const [name, real] of Object.entries(saved)) fs[name] = real; syncBuiltinESMExports(); }
  if (lease !== undefined) return { outcome: "OWNS", lease, renames, candidates: candidates(storage) };
  return { outcome: failure?.code ?? String(failure), error: failure, hostOwned: failure?.hostOwned, renames, candidates: candidates(storage) };
}
/** recover-dead-host on the Windows branch: its status, or its refusal's code (and the leftover it names). */
export function recover(storage) {
  try { return { outcome: onWindowsBranch(() => ops.recoverDeadHost(storage)).status }; }
  catch (error) { return { outcome: error?.code ?? String(error), ...(error?.hostOwned?.leftover === undefined ? {} : { leftover: error.hostOwned.leftover }) }; }
}
export const release = (lease) => onWindowsBranch(() => lease.release());
/** What can cross a process boundary of an attempt (no lease object, no error object). */
export const summary = ({ lease: _lease, error: _error, hostOwned, ...rest }) => ({ ...rest, ...(hostOwned === undefined ? {} : { hostOwned: { ...hostOwned } }) });
