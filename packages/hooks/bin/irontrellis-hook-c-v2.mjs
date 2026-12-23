#!/usr/bin/env node
// framed stdin input2
const clientBuild = "1.0.0-rc.4";
// Unsupported development entry, excluded from the package. The first three lines
// are also checked by guard-launch.h before the in-place exec.
let first;
try { first = process.hrtime.bigint(); } catch { first = -1n; }
const args = process.argv.slice(2);
let outputStarted = false;
const hostOf = argv => argv[0];
const startupReply = (host) => {
  const message = "IronTrellis: the check gave no answer (the worker could not be started); the call is refused. [HOOK_NO_ANSWER] Nothing was changed. Next: Have the operator run irontrellis doctor in their own terminal, then make the call again.";
  const stderr = host === "claude-code" ? message.replace(/^IronTrellis: /, "\nIronTrellis · DENY: ") : message;
  const stdout = host === "cursor" ? JSON.stringify({ permission: "deny", user_message: message, agent_message: message }) + "\n" : "";
  return { stdout, stderr: stderr + "\n", exitCode: 2 };
};

// MR-539 addendum 16. This must work before any module has loaded and
// during exit itself. A started stream belongs to its original writer.
let answerExit, armed = false;
const register = (_stop, status) => { answerExit = status; };
function answerAtExit() {
  if (outputStarted) return;
  const code = answerExit?.();
  if (code !== undefined) { process.exitCode = code; return; }
  outputStarted = true;
  process.exitCode = 2;
  const { stdout, stderr } = startupReply(hostOf(args));
  const write = (name, text) => {
    if (!text) return;
    try { process.getBuiltinModule("fs").writeSync(process[name].fd, text); } catch { /* one attempt per stream */ }
  };
  write("stdout", stdout);
  write("stderr", stderr);
}
function failGuard() {
  answerAtExit();
  process.exit(process.exitCode ?? 2);
}
function arm() {
  if (armed) return;
  armed = true;
  process.once("beforeExit", () => { if (!outputStarted) failGuard(); });
  process.once("exit", answerAtExit);
  process.on("uncaughtException", failGuard);
  process.on("unhandledRejection", failGuard);
}
arm();
process.exitCode = 2;
let enter, launcher, clock, input;
try {
  if (!["claude-code", "codex", "cursor"].includes(args[0])) throw new Error();
  // Same first imported module and heap/start checks as the ordinary entry.
  const { startStep } = await import("../dist/start.js");
  startStep(process.argv, () => { outputStarted = true; });
  const { default: manifest } = await import("../package.json", { with: { type: "json" } });
  if (manifest.name !== "@ramex-labs/irontrellis-hooks" || manifest.version !== clientBuild) throw new Error();
  const { isGuardEvent, frontIsOn } = await import("./guard-events.mjs");
  const route = args.slice(0, 2);
  if (!isGuardEvent(route) || !frontIsOn(route)) throw new Error();
  const { fileURLToPath } = await import("node:url");
  launcher = fileURLToPath(new URL("./irontrellis-hook.mjs", import.meta.url));
  const front = await import("../dist/front.js");
  if (typeof front.runTimedFront !== "function") throw new Error();
  const { cGuardBudget } = await import("../dist/guard-clock.js");
  clock = cGuardBudget(args, first);
  const { nativeWorkerInput } = await import("../dist/guard-input-frame.js");
  input = nativeWorkerInput();
  enter = front.runTimedFront;
  await enter(route, launcher, clock, input, register);
} catch { failGuard(); }
failGuard(); // successful fronts exit themselves
