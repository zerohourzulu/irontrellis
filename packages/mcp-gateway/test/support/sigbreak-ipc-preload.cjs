// MR-351 row 65 (test only): preloaded into the CLI gateway with --require. When the parent sends "SIGBREAK" over the IPC
// channel, this process emits its own 'SIGBREAK' event, as Node does when Windows delivers Ctrl+Break: the listener the gateway
// registered (cli.ts) runs, nothing else. libuv cannot send SIGBREAK to another process (uv_kill has no CTRL_BREAK_EVENT), and a
// console group event would reach every process on the console, the test runner included. The channel keeps nothing alive.
"use strict";
if (typeof process.send === "function") {
  process.on("message", (message) => { if (message === "SIGBREAK") process.emit("SIGBREAK", "SIGBREAK"); });
  process.channel?.unref();
}
