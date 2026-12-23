/**
 * Item 17, step 1 (1.0.0-rc.4), MR-465 with the front (the Coordinator's ruling, option (b), as Astra prefers it, q-astra
 * 20261212T150148Z): a worker whose command graph cannot load still hands its front ONE validated reply. This module stays
 * outside the failing import: it loads only front.ts (Core-free) and the protocols, the front's own start set. The worker is
 * bound as in 2.2 (its parent is the front named in its word, descriptors 3 and 4 are pipes, the nonce arrives on 4 within half
 * a second). Its reply carries the launcher's fixed load form without exception text,
 * exit 2 for tools or 1 for sessions, writes false. The front checks it as every reply (L3: one whole reply, the host's form) and delivers
 * it. Not bound: false, and the launcher refuses as before.
 */
import { fstatSync, writeSync } from "node:fs";
import { Socket } from "node:net";
import { frontIsOn, isGuardEvent, sessionWaitOf } from "../bin/guard-events.mjs";
import { FRAME_VERSION, frame } from "./front.ts";
import type { ProtocolId } from "./protocols/index.ts";

const WORKER_WORD = /^--worker=([1-9][0-9]*)\.([0-9a-f]{32})(\.input2)?$/;
const HOSTS: readonly ProtocolId[] = ["claude-code", "codex", "cursor"];
type LoadForm = (host: ProtocolId, event: string, session: boolean, clock: false, stage: "load") => readonly [string, string];
const isPipe = (fd: number): boolean => { try { const s = fstatSync(fd); return s.isSocket() || s.isFIFO(); } catch { return false; } };

function nonceWithin(control: Socket, ms: number): Promise<string | undefined> {
  return new Promise((done) => {
    let buffer = Buffer.alloc(0), finished = false;
    const finish = (line: string | undefined): void => { if (finished) return; finished = true; clearTimeout(timer); control.pause(); done(line); };
    // As worker.ts: the wait counts the nonce's arrival; when the timer runs out, the I/O already waiting is read first.
    const timer = setTimeout(() => setImmediate(() => finish(undefined)), ms);
    control.on("data", (chunk: Buffer) => { buffer = Buffer.concat([buffer, chunk]); const at = buffer.indexOf(0x0a); if (at >= 0) finish(buffer.subarray(0, at).toString("latin1")); else if (buffer.length > 256) finish(undefined); });
    control.once("end", () => finish(undefined));
    control.once("error", () => finish(undefined));
    control.resume();
  });
}

/**
 * Hands the bound front one reply for a guard that failed to load: "sent" when the frame went out whole; "short" when its one
 * write put out fewer bytes or failed (-04 L3: unsuccessful; no second frame follows, and nothing is recorded); "unbound" when
 * this process is not a bound worker (the launcher then refuses as before).
 */
export async function loadFailureReply(args: readonly string[], format: LoadForm): Promise<"sent" | "short" | "unbound"> {
  const marked = args.filter((a) => a.startsWith("--worker=") || a.startsWith("--helper=") ||
    a === "--client-clock" || a.startsWith("--client-clock="));
  const m = marked.length === 1 && args[args.length - 1] === marked[0] ? WORKER_WORD.exec(marked[0]!) : null;
  if (m === null) return "unbound";
  const rest = args.slice(0, -1), agent = (rest[0] === "plugin" ? rest[1] : rest[0]) as ProtocolId;
  if (m[3] && (rest.length !== 2 || !isGuardEvent(rest) || !frontIsOn(rest))) return "unbound";
  if (!HOSTS.includes(agent) || process.ppid !== Number(m[1]) || !isPipe(3) || !isPipe(4)) return "unbound";
  let control: Socket;
  try { control = new Socket({ fd: 4, readable: true, writable: false }); } catch { return "unbound"; }
  control.on("error", () => undefined);
  if ((await nonceWithin(control, 500)) !== m[2]) return "unbound";
  const session = sessionWaitOf(rest) !== undefined;
  const event = rest[rest[0] === "plugin" ? 2 : 1] ?? "";
  const [stdout, stderr] = format(agent, event, session, false, "load");
  // -04 L3 (Astra 20261212T173725Z): the one frame counts only when its one write put out every byte.
  const bytes = frame({ v: FRAME_VERSION, kind: "reply", stdout, stderr, exitCode: session ? 1 : 2, writes: false });
  let written = -1;
  try { written = writeSync(3, bytes); } catch { written = -1; }
  try { control.destroy(); } catch { /* closed */ }
  return written === bytes.length ? "sent" : "short";
}
