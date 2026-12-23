// TEST ONLY (Builder; MR-577 M4). A front whose host's installed timeout is SHORTER than any the product installs, started the
// way hook-launch.mjs starts the ordinary entry's front: dist/front.js runFront(args, launcher). The product has no input for
// the installed timeout: it is the table HOOK_TIMEOUTS of bin/guard-events.mjs (seconds, per host and event), the front's
// limit is four fifths of it and the host's own end five fourths of that limit. The smallest tool row is 30 s, where "one
// second past the limit" always comes before "the installed timeout less 250 ms", so no call with the product's table can show
// the second bound. This file injects the shorter timeout: a module load hook, registered before any product module is
// loaded, rewrites the one number of the tool row named by M4_HOST and M4_EVENT in the source text of bin/guard-events.mjs to
// M4_HOST_TIMEOUT_S, in this process only. Every product module of this process then reads the same table. Nothing on disk
// changes, and the process fails (exit 70, a line on standard error) when the rewrite did not take, so a row can never pass
// on the product's own table by mistake.
// The front's own entry reading is noted through the measurement seam HOOK_TIMING (#test-seams, live under the test runner):
// <STEP1_DIR>/m4-<pid>.json holds the records "front-entry" and "front-refusal-delivery", written at exit.
// Started by test/step1-timeout-delivery.test.mjs in the launcher's place with the harness's environment (support/
// step1-harness.mjs envOf: the preloads, and on macOS the private account binding), as support/step1-front-refusal-child.mjs is.
import { writeFileSync } from "node:fs";
import { register } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
const [host, event] = args;
const seconds = Number(process.env.M4_HOST_TIMEOUT_S);
const stop = (why) => { process.stderr.write("step1-front-short-timeout-child: " + why + "\n"); process.exit(70); };
if (args.length !== 2 || !Number.isSafeInteger(seconds) || seconds < 1 || seconds > 29) stop("usage: M4_HOST_TIMEOUT_S=<1..29> node step1-front-short-timeout-child.mjs <host> <event>");
const hook = [
  "const HOST = " + JSON.stringify(host) + ", EVENT = " + JSON.stringify(event) + ", SECONDS = " + JSON.stringify(seconds) + ";",
  "export async function load(url, context, nextLoad) {",
  "  const result = await nextLoad(url, context);",
  "  if (!url.endsWith('/bin/guard-events.mjs')) return result;",
  "  const lines = Buffer.from(result.source).toString('utf8').split('\\n');",
  "  const at = lines.findIndex((l) => l.trimStart().startsWith(JSON.stringify(HOST) + ': Object.freeze({') || l.trimStart().startsWith(HOST + ': Object.freeze({'));",
  "  const key = ' ' + EVENT + ': ', from = at < 0 ? -1 : lines[at].indexOf(key);",
  "  if (from < 0) throw new Error('step1-front-short-timeout-child: the row of ' + HOST + ' ' + EVENT + ' was not found in HOOK_TIMEOUTS');",
  "  let to = from + key.length;",
  "  while (lines[at][to] >= '0' && lines[at][to] <= '9') to += 1;",
  "  if (to === from + key.length) throw new Error('step1-front-short-timeout-child: no number in the row of ' + HOST + ' ' + EVENT);",
  "  lines[at] = lines[at].slice(0, from + key.length) + SECONDS + lines[at].slice(to);",
  "  return { ...result, source: lines.join('\\n') };",
  "}",
].join("\n");
register("data:text/javascript," + encodeURIComponent(hook));
const { HOOK_TIMEOUTS, frontLimitMs } = await import("../../bin/guard-events.mjs");
if (HOOK_TIMEOUTS[host]?.[event] !== seconds || frontLimitMs(host, event) !== seconds * 800) stop("the shorter installed timeout was not injected: " + JSON.stringify(HOOK_TIMEOUTS[host]));
const records = [];
const seams = await import("#test-seams");
seams.HOOK_TIMING.record = (r) => { if (r.kind === "front-entry" || r.kind === "front-refusal-delivery") records.push(r); };
if (process.env.STEP1_DIR) process.on("exit", () => { try { writeFileSync(join(process.env.STEP1_DIR, "m4-" + process.pid + ".json"), JSON.stringify({ seconds, limitMs: frontLimitMs(host, event), records })); } catch { /* the row then fails on the missing note */ } });
const { runFront } = await import("../../dist/front.js");
const launcher = fileURLToPath(new URL("../../bin/irontrellis-hook.mjs", import.meta.url));
await runFront(args, launcher);
process.exit(71); // runFront never returns
