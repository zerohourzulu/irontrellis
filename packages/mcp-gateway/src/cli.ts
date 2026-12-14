#!/usr/bin/env node
/**
 * `irontrellis-mcp-gateway --config /absolute/private/gateway.json`
 * Serves the configured gateway on stdio. Startup failures print one JSON line
 * on stderr ({"status":"REFUSED","reason":<CODE>,"detail":<why>}) and exit 2.
 * The detail names the file, setting or limit at fault (bad JSON, a file mode,
 * a relative upstream command, an unknown flag); it never echoes configuration
 * values, keys or payloads.
 */
import { loadGatewayConfig } from "./config.ts";
import { createGateway, type Gateway } from "./gateway.ts";
import { acquireHostLease, packAtCloseWithLease, packCaseWithLease, provePackedAtOpen, type HostLease } from "./operations.ts";
import { readGatewayConfig } from "./config.ts";
import { gatewayStartHeapWarning, liteModeUnsupported } from "@ramex-labs/irontrellis/internal-memory/heap-start";
import { SERVER_INFO, discoveryReply, serveGateway } from "./server.ts";
import { PassThrough, type Readable } from "node:stream";
import { parseStrictJson } from "./strict-json.ts";
import { EARLY_READER } from "#test-seams";
import { GatewayError, codeOf, describeError, explained, withFields, withInner } from "./data.ts";
import { createDemoCase } from "./demo.ts";
import { leaseStartError, writeGatewayStartRefusal } from "./start-refusal-output.ts";
import { computedCode } from "./gateway-codes.ts";
import { exitAfterClose } from "./exit-after-tree-kills.ts";

const USAGE = `◆ IronTrellis MCP gateway

Usage: irontrellis-mcp-gateway --config /absolute/private/gateway.json
       irontrellis-mcp-gateway setup /absolute/new-directory [--mode exactly-once|per-call] [--record-calls] [--investigation]
       irontrellis-mcp-gateway --help | --version

Serves the operator-approved upstream tools on stdio, exactly once per job
(mode "exactly-once", the default) or authorized on every call (mode "per-call").
"setup" creates a private synthetic case (a format-2 history, disposable keys
for the worker and for the gateway's own session, two local upstream servers,
gateway.json) to connect a client to; it refuses to overwrite. With
--investigation the case also holds a request whose reply was lost and the open
investigation duty over it (duty:incident-42), for the irontrellis duty commands.

A startup refusal is one JSON line on stderr, exit code 2:
  {"status":"REFUSED","reason":"GATEWAY_CONFIGURATION_UNAVAILABLE","code":<CODE>,"detail":<why>}
`;
const usage = (detail: string): never => { throw new GatewayError("USAGE", false, detail); };
const isHelp = (arg: string | undefined): boolean => arg === "--help" || arg === "-h" || arg === "help";
/**
 * MR-217(1)(b): the MCP SDK (2.3) negotiates a 2026-07-28 connection on a disposable process started like this one, which
 * sends only `server/discover` and is then stopped; on Windows the stop ends the process outright, before its close runs, so a
 * lease it had taken stayed behind and refused the next start (HOST_ALREADY_OWNED). So the lease is taken, and the case
 * opened, at the first frame that is not `server/discover`, or when stdin ends: `server/discover` frames before it (16 at
 * most) are answered by a server with the gateway's identity and no case behind it, and a process that ends after only those
 * never took the lease. The frames are read and bounded as the input guard reads them; anything else (a frame the guard would
 * refuse, an unfinished frame for 5 s, a larger one) hands over at once, and the guard then judges it. Resolves the input
 * to serve (what was read, then the rest of stdin), or undefined when stdin ended after only `server/discover` frames.
 */
function ownSeam<T extends object, K extends keyof T>(seams: T, key: K): T[K] | undefined {
  const own = Object.getOwnPropertyDescriptor(seams, key);
  return own !== undefined && "value" in own ? own.value as T[K] : undefined;
}
function beforeFirstSessionFrame(): Promise<Readable | undefined> {
  const stdin = process.stdin;
  return new Promise((resolve) => {
    let pending = Buffer.alloc(0), discoveries = 0, busy = false, ended = false, settled = false, timer: NodeJS.Timeout | undefined;
    const detach = (): void => { settled = true; clearTimeout(timer); stdin.removeListener("data", onData); stdin.removeListener("end", onEnd); };
    const handOver = (): void => {
      if (settled) return;
      detach(); stdin.pause();
      const replay = new PassThrough();
      if (pending.length > 0) replay.write(pending);
      if (ended) replay.end(); else stdin.pipe(replay);
      resolve(replay);
    };
    const step = async (): Promise<void> => {
      if (busy || settled) return;
      busy = true; stdin.pause();
      // MR-221 L4: the unfinished-frame timer belongs to the bytes before this step; it never fires while a frame is answered.
      clearTimeout(timer);
      try {
        for (let end = pending.indexOf(10); end !== -1; end = pending.indexOf(10)) {
          let discover = false;
          try {
            const value = parseStrictJson(pending.subarray(0, end), { maxBytes: 16384, maxDepth: 12, maxNodes: 2048 }) as { method?: unknown; id?: unknown } | null;
            discover = value !== null && typeof value === "object" && !Array.isArray(value) && value.method === "server/discover" && value.id !== undefined;
          } catch { discover = false; }
          if (!discover || discoveries >= 16) return handOver();
          await ownSeam(EARLY_READER, "beforeAnswer")?.();
          const reply = await discoveryReply(Buffer.from(pending.subarray(0, end + 1)));
          // MR-221 L4: a hand-over (or the end) that came while the answer was made has already settled this reader.
          if (settled) return;
          if (reply === undefined) return handOver();
          process.stdout.write(reply);
          discoveries += 1; pending = pending.subarray(end + 1);
        }
        if (pending.length > 16384) return handOver();
        if (ended) { if (pending.length === 0 && discoveries > 0) { detach(); resolve(undefined); return; } return handOver(); }
        clearTimeout(timer);
        if (pending.length > 0) timer = setTimeout(handOver, ownSeam(EARLY_READER, "frameTimeoutMs") ?? 5000);
        stdin.resume();
      } finally { busy = false; }
    };
    const onData = (chunk: Buffer): void => { pending = Buffer.concat([pending, chunk]); void step(); };
    const onEnd = (): void => { ended = true; void step(); };
    stdin.on("data", onData);
    stdin.once("end", onEnd);
  });
}

let gateway: Gateway | undefined, lease: HostLease | undefined;
try {
  const args = process.argv.slice(2);
  // MR-513: refused before gateway.json, the history or a setup directory is touched. A literal start-up refusal line: the
  // gateway's refusal writers load Node's network client, which --lite-mode on Node < 24 has already broken.
  if (liteModeUnsupported()) { process.stderr.write(JSON.stringify({ status: "REFUSED", reason: "NODE_LITE_MODE_UNSUPPORTED", detail: "Node 22 with --lite-mode can't run IronTrellis safely: its network client needs WebAssembly, which that mode turns off. Nothing was started: the gateway is not running.", nextStep: "Remove --lite-mode or use Node 24." }) + "\n"); process.exit(2); }
  if (args.some(isHelp)) {
    process.stdout.write(USAGE);
    process.exit(0);
  }
  if (args.length === 1 && args[0] === "--version") {
    process.stdout.write(`${SERVER_INFO.name} ${SERVER_INFO.version}\n`);
    process.exit(0);
  }
  if (args.length === 0) usage("missing --config <gateway.json>");
  if (args[0] === "setup") {
    const target = args[1];
    if (target === undefined) usage("setup needs a directory to create");
    // MR-185: what the user typed is a named field (target), not part of the detail.
    if (target!.startsWith("-")) throw withFields(new GatewayError("USAGE", false, "setup needs a directory first, not an option"), { target: target!.slice(0, 64) });
    const rest = args.slice(2);
    let mode: "exactly-once" | "per-call" = "exactly-once", recordCalls = false, investigation = false;
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === "--mode") {
        if (rest[i + 1] !== "per-call" && rest[i + 1] !== "exactly-once") usage('--mode must be "exactly-once" or "per-call"');
        mode = rest[++i] as typeof mode;
      } else if (rest[i] === "--record-calls") recordCalls = true;
      else if (rest[i] === "--investigation") investigation = true;
      else usage(`unknown setup option ${JSON.stringify(rest[i]!.slice(0, 64))}`);
    }
    const made = await createDemoCase(target!, { mode, recordCalls, investigation }).catch((error: unknown) => {
      // f22 §6: a wrapping wrapper; the cause's subreason stays reachable as errorReason.
      throw withFields(withInner(new GatewayError(computedCode(codeOf(error) ?? "SETUP_FAILED"), false, `setup: the target ${describeError(error)}`), error, "wrapping"), { target: target! });
    });
    process.stdout.write(`Private case created (${mode}${recordCalls ? ", recorded calls" : ""}). Keep it private.\nMCP configuration: ${made.configFile}\nHistory: ${made.local.historyFile}\n`);
    if (made.investigation !== undefined) {
      process.stdout.write(`Investigation: ${made.investigation.duty} (attester role ${made.investigation.role}; incident document ${made.investigation.incident}; session ${made.local.session}, key ${made.config.keyFile})\n`);
    }
    process.exit(0);
  }
  if (args[0] !== "--config") usage(`unknown argument ${JSON.stringify(args[0]!.slice(0, 64))}; expected --config <gateway.json> or setup`);
  if (args.length !== 2) usage(args.length < 2 ? "--config needs the path of gateway.json" : `unexpected argument ${JSON.stringify(args[2]!.slice(0, 64))} after --config <gateway.json>`);
  // SPEC-HEAP-SELF-RAISE-05 R20: one plain warning line on stderr, before the server's first whole-history open
  // (loadGatewayConfig, config.ts:161), when its predicted start need is above this process's heap limit. The server never
  // raises the limit itself and is never refused for it; nothing else changes. No warning when gateway.json cannot be read
  // here: loadGatewayConfig reports that as always.
  try { const warning = gatewayStartHeapWarning(readGatewayConfig(args[1]!).historyFile); if (warning !== undefined) process.stderr.write(warning); } catch { /* reported below */ }
  // MR-223 (1): gateway.json is parsed and checked at spawn, before any frame (no history read, no lease), so a configuration
  // error still refuses at once; the full load after the first frame stays as it is (MR-221 L5).
  explained("gateway.json", () => readGatewayConfig(args[1]!));
  const input = await beforeFirstSessionFrame();
  if (input === undefined) process.exit(0);
  // MR-221 L5: the wait above has no bound, so gateway.json, the keys and the history state are read after it, and the lease is
  // taken right after them, as before MR-217(1)(b): what the gateway serves is what is there when it takes the storage
  // directory. (The history's first open still comes before the lease: SPEC-HEAP-SELF-RAISE-05 T28 (b).)
  const loaded = loadGatewayConfig(args[1]!);
  // HOST_ALREADY_OWNED keeps its bounded operator projection (Astra-Sec 132044Z); every other lease error is explained as before
  // (start-refusal-output.ts leaseStartError; T19: keeping what a failed write of the start's own candidate did with it).
  if (loaded.storage !== undefined) {
    try { lease = acquireHostLease(loaded.storage); }
    catch (error) { throw leaseStartError(error); }
  }
  const inner = await createGateway(loaded.options).catch((error: unknown) => {
    if (error instanceof GatewayError && error.code === "INVALID_CONFIG") throw error;
    throw withInner(new GatewayError(computedCode(codeOf(error) ?? "INVALID_INPUT"), false, `the upstreams, operations or tools in gateway.json: ${describeError(error)}`), error, "wrapping");
  });
  const owned = (): void => lease?.assertOwned();
  // B3-E-03 ruling 3: prove the committed pairs once at open for this lease, so the pack at close need not decode them again.
  // Best effort: a failure here proves nothing and the close checks every pair as before (no notice; nothing is written).
  if (lease !== undefined && inner.packState !== undefined) { try { if ((readGatewayConfig(args[1]!).mode ?? "exactly-once") === "exactly-once") await provePackedAtOpen(args[1]!, lease, inner.packState); } catch { /* proves nothing */ } }
  // Pack at close (B2-PACKING-06 §5, B3 §15.5), under this gateway's own lease, then the lease is released. B3-S1-PACKCLOSE-01
  // (B3-E-03): the pack units run inside the gateway's close, after its drain and before its store closes, on that store's
  // writer-locked state (no second replay), with a work-admission budget; what the budget leaves is reported (one
  // PACK_AT_CLOSE_DEFERRED line) and waits for the next close or for `pack`. A gateway without a shared store (a legacy
  // store) packs as before, after its close. A pack that cannot run never blocks the shutdown: one notice line goes to
  // stderr (stdout carries the MCP protocol).
  const notice = (name: string, extra: Readonly<Record<string, unknown>>): void => { process.stderr.write(JSON.stringify({ notice: name, ...extra }) + "\n"); };
  const skipped = (error: unknown): void => notice("PACK_AT_CLOSE_SKIPPED", codeOf(error) !== undefined && /^[A-Z_]{3,60}$/.test(codeOf(error)!) ? { code: codeOf(error) } : {});
  // Astra-Sec 88E-SEC-03: whether this close packs is decided once (reading gateway.json at most once), so a configuration that
  // cannot be read is reported by exactly one PACK_AT_CLOSE_SKIPPED line, whichever path (open store or legacy) the close takes.
  let packDecision: boolean | undefined;
  const packs = (): boolean => packDecision ??= (() => { try { return lease !== undefined && (readGatewayConfig(args[1]!).mode ?? "exactly-once") === "exactly-once"; } catch (error) { skipped(error); return false; } })();
  const closeOnce = async (): Promise<void> => {
    let attempted = false;
    try {
      await inner.close({ packAtClose: async (withPackState) => {
        if (withPackState === undefined || !packs()) return;
        attempted = true;
        try {
          const report = await packAtCloseWithLease(args[1]!, lease!, withPackState);
          // PCQ-88E-03 / 88E-SEC-02: the budget that applied, the committed count, and the deferred count only when known.
          if (report.deferred !== undefined) notice("PACK_AT_CLOSE_DEFERRED", { stage: report.deferred.stage, budgetMs: report.deferred.budgetMs, committed: report.committed.length, itemsKnown: report.deferred.itemsKnown, ...(report.deferred.items === undefined ? {} : { items: report.deferred.items }) });
        } catch (error) { skipped(error); }
      } });
    } finally {
      try { if (!attempted && packs()) await packCaseWithLease(args[1]!, lease!); }
      catch (error) { skipped(error); }
      finally { lease?.release(); }
    }
  };
  // B3-S1-PACKCLOSE-01 (Astra-Sec 131206Z): close runs once. Its promise is kept before the first await, so stdin's end and a
  // SIGTERM (an MCP client sends one 2 s after closing stdin) share one inner.close, one pack and one lease release.
  let closing: Promise<void> | undefined;
  gateway = {
    ...inner,
    run: (name, input) => { owned(); return inner.run(name, input, { assertCurrent: owned }); },
    close() { closing ??= closeOnce(); return closing; },
  };
  await serveGateway(gateway, { input, historyPath: loaded.config.historyFile });
  const stop = (): void => { void exitAfterClose(() => gateway!.close(), 0); };
  if (input.readableEnded) stop(); else input.once("end", stop);
  process.once("SIGTERM", stop);
  // Windows sends no SIGTERM (a stop there terminates the process); Ctrl+Break is its console interrupt.
  if (process.platform === "win32") process.once("SIGBREAK", stop);
} catch (error) {
  // f22 step 1: the output step is start-refusal-output.ts (moved unchanged), so a test runs the same code.
  writeGatewayStartRefusal(error, { usage: USAGE, stderr: process.stderr, command: process.argv[2] === "setup" ? "setup" : "start" });
  await gateway?.close();
  try { lease?.release(); } catch { /* already released */ }
  process.exitCode = 2;
  // MR-219: since MR-217(1)(b) stdin is read before the start; a start refused after that would otherwise wait for the
  // client to close it. A refusal ends the process at once, as before.
  process.stdin.destroy();
}
