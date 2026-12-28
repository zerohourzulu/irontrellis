// Loading Core must leave the host's standard input alone (full-workspace run 19 Nov 2026, root test-python: the
// differential helper python/tests/differential_node.mjs imports Core, then reads its piped stdin with readFileSync(0) and
// died with EAGAIN). Cause: two Core modules imported `resourceUsage` from "node:process"; building that module's ESM
// facade reads every property of `process`, including the lazy `process.stdin` getter, which opens descriptor 0 as a
// stream and switches the pipe to non-blocking mode. A host that then reads its stdin synchronously before the writer has
// written gets EAGAIN.
//
// The child loads Core's public entry and the private Gateway bridge (which reach both modules), says it is ready, and
// reads its stdin synchronously. The parent writes only after "ready" and a pause, so on a non-blocking stdin the read
// finds the pipe empty and fails. Red on the parent commit: `touched true` and `ERR EAGAIN`.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";

// Import specifiers are file URLs (a bare Windows path is not a valid specifier there).
const src = (name) => new URL(`../src/${name}`, import.meta.url).href;
const CHILD = `
const own = Object.getOwnPropertyDescriptor(process, "stdin");
let touched = false;
Object.defineProperty(process, "stdin", { configurable: true, enumerable: own.enumerable, get() { touched = true; return own.get.call(this); } });
await import(${JSON.stringify(src("index.ts"))});
await import(${JSON.stringify(src("internal-memory-gateway.ts"))});
process.stdout.write("ready " + touched + "\\n");
const { readFileSync } = await import("node:fs");
let text;
try { text = readFileSync(0, "utf8"); } catch (error) { text = "ERR " + error.code; }
process.stdout.write("read " + JSON.stringify(text) + "\\n");
`;

test("loading Core does not touch process.stdin: a host can still read its piped stdin synchronously", async () => {
  const child = spawn(process.execPath, ["--input-type=module", "-e", CHILD], { stdio: ["pipe", "pipe", "pipe"] });
  let out = "", err = "";
  child.stderr.setEncoding("utf8").on("data", (d) => { err += d; });
  const ready = new Promise((resolve) => {
    child.stdout.setEncoding("utf8").on("data", (d) => { out += d; if (out.includes("ready ")) resolve(); });
  });
  const exited = new Promise((resolve) => child.on("close", (code) => resolve(code)));
  await Promise.race([ready, exited]);
  await new Promise((resolve) => setTimeout(resolve, 300));
  child.stdin.end("payload");
  const code = await exited;
  assert.equal(code, 0, `child exit ${code}: ${err}`);
  assert.deepEqual(out.trim().split("\n"), ["ready false", 'read "payload"']);
});
