// Support for item13-kept-and-hashed.test.mjs: one process that loads the BUILT package twice, as a program does whose dependencies
// bring two copies. The second copy gets module addresses of its own, so it has its own idle pieces and its own working buffer.
import { closeSync, openSync, readSync, writeSync } from "node:fs";
import { registerHooks } from "node:module";

const file = process.argv[2], base = new URL("../../dist/", import.meta.url).href;
registerHooks({ resolve(specifier, context, next) {
  const r = next(specifier, context);
  return context.parentURL?.endsWith("?second") && r.url.startsWith(base) && !r.url.endsWith("?second") ? { ...r, url: r.url + "?second" } : r;
} });
const first = await import(base + "store.js"), second = await import(base + "store.js?second");
const { KEPT_HISTORY_ACCOUNT_KEY } = await import(base + "kept-history.js");
if (first.openHistoryStore === second.openHistoryStore) throw new Error("only one copy was loaded");
const account = () => process[KEPT_HISTORY_ACCOUNT_KEY] ?? { grantedBytes: 0, peakGrantedBytes: 0, limitBytes: 0 };
const how = {}, answers = {}, granted = [];
const open = (copy) => { const store = copy.openHistoryStore(file, { witness: false, fsync: false, [copy.EXECUTION_PREFIX_DIGEST]: true }); copy.enablePooledPrefixChecks(store); return store; };
const check = (label, copy, store, times) => { for (let i = 0; i < times; i += 1) {
  try { answers[label] = store.withExclusiveWriter(() => "ANSWERED"); } catch (error) { answers[label] = error?.code ?? String(error); }
  const c = copy.historyCheckOf(store); (how[label] ??= []).push({ how: c?.how, reason: c?.reason });
} };
let a = open(first); const b = open(second);
check("first", first, a, 2); check("second", second, b, 2); granted.push(account().grantedBytes);
a.close(); check("second, the first closed", second, b, 1); granted.push(account().grantedBytes);
a = open(first); check("first, opened again", first, a, 2); granted.push(account().grantedBytes);
const fd = openSync(file, "r+"), byte = Buffer.alloc(1);
readSync(fd, byte, 0, 1, 1024 * 1024 + 5); byte[0] ^= 1; writeSync(fd, byte, 0, 1, 1024 * 1024 + 5); closeSync(fd);
const kept = { ...how };
check("first, changed", first, a, 1); check("second, changed", second, b, 1);
for (const store of [a, b]) { try { store.close(); } catch { /* the history is damaged by then */ } }
writeSync(1, JSON.stringify({ how: kept, answers, granted, peak: account().peakGrantedBytes, limit: account().limitBytes }) + "\n");
