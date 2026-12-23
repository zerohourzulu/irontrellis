// Imported only after the entry has armed its writer. This module has no
// startup side effects. The client hands its writer to the ordinary route.
// HOOK_TIMING is frozen and empty in the shipped module. The existing
// test loader can provide a platform without adding a runtime selector.
async function frontPlatform() {
  const { HOOK_TIMING } = await import("#test-seams");
  return Object.hasOwn(HOOK_TIMING, "frontPlatform") ? HOOK_TIMING.frontPlatform : undefined;
}

const accountPlatform = process.platform === "darwin" || process.platform === "linux";

// The three protocol renderers depend only on the event table and Node.
// Reuse the armed host writer even on a prior installation.
async function unverified(args, output) {
  const { unverifiedEntryMessage } = await import("./dist/guard-entry.js");
  const { protocolFor } = await import("./dist/protocols/index.js");
  const host = args[0] === "plugin" ? args[1] : args[0];
  const protocol = protocolFor(host);
  if (!protocol) return output.usage();
  const reply = protocol.replyError(unverifiedEntryMessage(args, output.tool), output.tool);
  return output.deliver(Buffer.from(reply.stdout), Buffer.from(reply.stderr + "\n"), output.failure);
}

// The client passes its armed writer into the shared launcher. Nothing is
// disarmed or reinstalled. A direct invocation owns a fresh writer.
export async function launch(args, output, loadError) {
  const worker = args.some(a => a.startsWith("--worker="));
  const marked = worker || args.some(a => a.startsWith("--helper="));
  if (output.clock) {
    if (output.tool) return output.clockRefusal();
    const error = "IronTrellis: --client-clock is reserved for the private client.\n";
    if (!output.early(error)) process.stderr.write(error);
    process.exit(1);
  }

  let main, runMarked, Writable;
  try {
    let account;
    if (accountPlatform && (output.active || marked)) {
      const { accountLaunchForm } = await import("./dist/guard-entry.js");
      // A private suffix is outside the public vector. The worker still
      // checks the entire original argument list and its binding.
      const misplaced = marked && !/^--(?:worker|helper)=/.test(args.at(-1));
      account = misplaced ? undefined : accountLaunchForm(marked ? args.slice(0, -1) : args);
      if (!account || account.tool !== output.tool) {
        if (!marked) return await unverified(args, output);
        // No bound front can answer this invocation. Use the host's refusal.
        const { marksOf, refuseUnbound } = await import("./dist/worker.js");
        return refuseUnbound(marksOf(args).rest);
      }
    }
    const { startStep } = await import("./dist/start.js");
    startStep(process.argv, output.early);
    if (!marked) {
      const { isGuardEvent, frontIsOn } = await import("./bin/guard-events.mjs");
      const plugin = args[0] === "plugin";
      if (!account && output.tool && (args.length !== (plugin ? 3 : 2) || (plugin && args[1] !== "claude-code"))) {
        return output.usage();
      }
      if (isGuardEvent(args) !== output.tool) return output.mismatch();
      if (frontIsOn(args, await frontPlatform())) {
        const { runFront } = await import("./dist/front.js");
        const launcher = (await import("node:url")).fileURLToPath(new URL("./bin/irontrellis-hook.mjs", import.meta.url));
        output.ready();
        await runFront(args, launcher, undefined, output);
        return output.fail();
      }
      if (output.active) ({ Writable } = await import("node:stream"));
    }

    const { setDefaultVerifyThreads } = await import("@ramex-labs/irontrellis");
    const cli = await import("./dist/cli.js");
    setDefaultVerifyThreads(cli.HOOK_VERIFY_THREADS);
    main = cli.main;
    if (marked) ({ runMarked } = await import("./dist/worker.js"));
  } catch {
    return loadError();
  }
  if (marked) {
    // A bound worker only answers its front. Never send a second frame.
    await runMarked(args, main);
  } else if (output.active) {
    // Front-off: preserve the CLI reply and submit it to the same writer.
    try {
      const out = [], err = [];
      const sink = chunks => new Writable({ write(bytes, _encoding, done) { chunks.push(bytes); done(); } });
      output.ready();
      output.started();
      const code = await main(args, { stdin: process.stdin, stdout: sink(out), stderr: sink(err), env: process.env, cwd: process.cwd(), route: { kind: "off" } });
      await output.deliver(Buffer.concat(out), Buffer.concat(err), code);
    } catch { output.fail(); }
  } else {
    // Ordinary commands retain their original exits and closed-pipe behavior.
    const quietPipe = error => process.exit(error?.code === "EPIPE" ? process.exitCode ?? 0 : 1);
    process.stdout.on("error", quietPipe);
    process.stderr.on("error", quietPipe);
    process.exitCode = await main(args, { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env, cwd: process.cwd(), route: { kind: "off" } });
  }
}

// Match the daemon's socket selection and directory checks without
// importing the command graph. Unavailable destinations are unsent.
async function destination(env) {
  const { dirname, join } = await import("node:path");
  const { lstatSync, realpathSync, statSync } = await import("node:fs");
  const { defaultStateHome } = await import("./dist/state-paths.js");
  try {
    const path = env.IRONTRELLISD_SOCKET || (env.XDG_RUNTIME_DIR?.startsWith("/")
      ? join(env.XDG_RUNTIME_DIR, "irontrellis", "irontrellisd.sock")
      : join(defaultStateHome(env), "run", "irontrellisd.sock"));
    const uid = process.getuid?.();
    const dir = lstatSync(dirname(path)), socket = lstatSync(path);
    if (uid === undefined || !dir.isDirectory() || dir.uid !== uid || (dir.mode & 0o077) !== 0 ||
        !socket.isSocket() || socket.uid !== uid) return;
    let at = realpathSync(dirname(path));
    for (let parent = dirname(at); parent !== at; at = parent, parent = dirname(at)) {
      const s = statSync(parent);
      if (s.uid !== uid && s.uid !== 0) return;
      if ((s.mode & 0o022) !== 0 && !((s.mode & 0o1000) !== 0 && s.uid === 0)) return;
    }
    return path;
  } catch { return; }
}

async function tool(args, output) {
  const { nodeClientEntry } = await import("./dist/guard-clock.js");
  const entry = nodeClientEntry(args);
  if ("ordinary" in entry) return output.fail(); // inconsistent installed routing
  const { runNodeFront } = await import("./dist/front.js");
  const { fileURLToPath } = await import("node:url");
  const launcher = fileURLToPath(new URL("./bin/irontrellis-hook.mjs", import.meta.url));
  let socket, link, handed = false;
  const stop = () => link?.stop();
  const receive = data => link?.receive(data);
  function handoff(action) {
    if (handed) return;
    handed = true;
    if (action.kind === "run-full-hook") output.local();
    try {
      // Retire transport callbacks synchronously before transferring
      // a checked denial. No other outcome keeps the connection.
      socket?.off("data", receive);
      link = undefined;
      if (action.kind === "deliver-denial") action = { ...action, socket };
      else socket?.destroy();
      void runNodeFront(args, launcher, action, undefined, output).then(output.fail, output.fail);
    } catch { output.fail(); }
  }
  if ("refusal" in entry) return handoff(entry);
  const { prepareNodeTool } = await import("./dist/guard-node-route.js");
  const { default: manifest } = await import("./package.json", { with: { type: "json" } });
  if (manifest.name !== "@ramex-labs/irontrellis-hooks" || typeof manifest.version !== "string" ||
      !/^[\x21-\x7e]+$/.test(manifest.version)) return output.fail();
  output.ready();
  const call = await prepareNodeTool(entry.budget, {
    source: process.stdin, cwd: process.cwd(), env: process.env, clientVersion: manifest.version,
  });
  if (call.kind !== "connect") return handoff(call);
  output.loading();
  const { Socket } = await import("node:net");
  const path = await destination(process.env);
  output.ready();
  link = call.arm(handoff);
  if (!link) return;
  if (!path) return stop();
  try {
    socket = new Socket();
    socket.on("error", stop);
    socket.once("end", stop);
    socket.once("close", stop);
    socket.on("data", receive);
    socket.connect({ path }, () => {
      if (handed) return;
      const line = link.begin();
      if (!line) return;
      output.sent();
      try { socket.write(line); } catch { stop(); }
    });
  } catch { stop(); }
}

export async function launchClient(args, output, loadError) {
  try {
    if (output.hostless) {
      const { ACCOUNT_REFUSAL } = await import("./dist/guard-entry.js");
      return await output.deliver(Buffer.alloc(0), Buffer.from(ACCOUNT_REFUSAL + "\n"), 2);
    }
    // No paired account client is qualified for this edition. A public
    // host call may neither contact a daemon nor borrow a direct entry.
    if (accountPlatform && output.active && !output.clock) return await unverified(args, output);
    let selected = false, start;
    if (output.active && output.tool && !output.clock && args.length === 2 &&
        (process.platform === "darwin" || process.platform === "linux")) {
      start = await import("./dist/start.js");
      const { isGuardEvent, frontIsOn } = await import("./bin/guard-events.mjs");
      selected = isGuardEvent(args) && frontIsOn(args, await frontPlatform());
    }
    if (selected) {
      start.startStep(process.argv, output.early);
      await tool(args, output);
    } else {
      await launch(args, output, loadError);
    }
  } catch {
    return loadError();
  }
}
