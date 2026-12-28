// TEST ONLY. --import this file: the process notes each file of ours (hooks, core) as it is loaded, and the moment the history file
// is first opened. At its end it writes what was loaded after that moment to <LOAD_ORDER.report>.<pid>.
// LOAD_ORDER is JSON: { report, history, missing?, late? }. missing: a file of ours that cannot be loaded. late: true loads one deciding
// file again right before the check command decides, the case the test must notice.
import fs, { writeFileSync } from "node:fs";
import { registerHooks, syncBuiltinESMExports } from "node:module";
import { sep } from "node:path";
import { fileURLToPath } from "node:url";

const { report, history, missing, late } = JSON.parse(process.env.LOAD_ORDER);
const order = [];
let opened = -1, applied = 0;
/** "hooks/dist/route.js" for a file of ours, else undefined. */
const ours = (url) => (url.startsWith("file:") ? /\/packages\/((?:hooks|core)\/(?:dist|bin|hook-launch)[^?]*)/.exec(fileURLToPath(url).split(sep).join("/"))?.[1] : undefined);
registerHooks({
  load(url, context, next) {
    const name = ours(url);
    if (name === undefined) return next(url, context);
    if (name === missing) throw Object.assign(new Error("cannot find " + name), { code: "ERR_MODULE_NOT_FOUND" });
    order.push(name);
    const loaded = next(url, context);
    if (late !== true || name !== "hooks/dist/cli.js") return loaded;
    const parts = String(loaded.source).split("const decision = decideTool(");
    applied += parts.length - 1;
    return { ...loaded, source: parts.join('await import("./route.js?again"); const decision = decideTool(') };
  },
});
const real = fs.openSync;
fs.openSync = function openSync(path, ...rest) {
  if (opened < 0 && path === history) opened = order.length;
  return real.call(this, path, ...rest);
};
syncBuiltinESMExports();
process.once("exit", () => writeFileSync(report + "." + process.pid, JSON.stringify({ opened: opened >= 0, before: opened < 0 ? order.length : opened, after: opened < 0 ? [] : order.slice(opened), applied })));
