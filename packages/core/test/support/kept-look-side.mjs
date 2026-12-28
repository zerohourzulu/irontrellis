// Support for item13-kept-and-hashed.test.mjs: one process that loads the BUILT package. It checks a history too small to be kept,
// looks at what that check says of itself, and only then checks one that is large enough, with another setting in between.
// With a third argument the process already has an account that no copy of Core can use.
import { writeSync } from "node:fs";

const [small, large, unusable] = process.argv.slice(2), dist = (name) => import(new URL("../../dist/" + name, import.meta.url).href);
const { EXECUTION_PREFIX_DIGEST, enablePooledPrefixChecks, historyCheckOf, openHistoryStore } = await dist("store.js");
const { KEPT_HISTORY_ACCOUNT_KEY, KEPT_HISTORY_ACCOUNT_VERSION, KEPT_HISTORY_SETTING } = await dist("kept-history.js");
if (unusable !== undefined) {
  const granted = unusable === "its balance is above its limit" ? 9 * 1024 * 1024 : 0, field = (value, writable) => ({ value, enumerable: true, writable, configurable: false });
  const made = Object.preventExtensions(Object.defineProperties({}, { version: field(KEPT_HISTORY_ACCOUNT_VERSION, false), limitBytes: field(8 * 1024 * 1024, false), grantedBytes: field(granted, true), peakGrantedBytes: field(granted, true) }));
  Object.defineProperty(process, KEPT_HISTORY_ACCOUNT_KEY, { value: made, enumerable: false, configurable: false, writable: unusable === "it can be replaced" });
}
const checks = (file) => {
  const store = openHistoryStore(file, { witness: false, fsync: false, [EXECUTION_PREFIX_DIGEST]: true }), seen = [];
  enablePooledPrefixChecks(store);
  for (let i = 0; i < 2; i += 1) { store.withExclusiveWriter(() => undefined); const { how, reason, limitBytes } = historyCheckOf(store); seen.push([how, reason ?? null, limitBytes]); }
  store.close();
  return { seen, installed: process[KEPT_HISTORY_ACCOUNT_KEY]?.limitBytes ?? null };
};
const first = checks(small);
process.env[KEPT_HISTORY_SETTING] = "16";
writeSync(1, JSON.stringify({ first, second: checks(large) }) + "\n");
