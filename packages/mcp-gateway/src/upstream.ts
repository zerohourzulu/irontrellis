import { h2Await } from "./h2-trace.ts";
/**
 * Upstream MCP servers: configuration capture, the pinned tool approval, and a
 * bounded client (one tool-list page, text/JSON results only, 16 KiB retained).
 * The protocol era is the operator's choice per upstream and is never negotiated:
 * the 2025 `initialize` handshake unless `protocol` is "2026-07-28".
 */
import { isFullyQualifiedPath } from "@ramex-labs/irontrellis/platform";
import { Client } from "@modelcontextprotocol/client";
import { serverFailure } from "./before-invoke-failure.ts";
import { check, codeOf, data, exact, GatewayError, id, same, type Json } from "./data.ts";
import { operatorLine } from "./operator-output.ts";
import { ProtectedStdioTransport, UpstreamRateLimited, type UpstreamFrameRate, type UpstreamConfig, type UpstreamProtocol } from "./stdio.ts";
import { checkEnvironmentNames, type UpstreamEnvironment } from "./upstream-environment.ts";

export type { UpstreamConfig, UpstreamProtocol };
const PROTOCOLS: readonly UpstreamProtocol[] = ["legacy", "2026-07-28"];
/** The operator-approved definition of one upstream tool; discovery must match it exactly before a new admission. */
export type ToolApproval = Readonly<{
  name: string; inputSchema: Json; outputSchema?: Json; annotations?: Json; execution?: Json;
}>;
/** The bounded shape of an upstream reply the gateway retains and forwards. */
export type UpstreamResult = Readonly<{ isError: boolean; content: readonly Readonly<{ type: "text"; text: string }>[]; structuredContent?: unknown }>;
export interface UpstreamConnection {
  readonly client: Client;
  close(): Promise<void>;
  /** Calls `listener` once the connection has closed (at once if it already has): the pool evicts it (GATEWAY-RATE-01). */
  onClose(listener: () => void): void;
  /**
   * GATEWAY-RATE-01: takes the reply slot for the next call now, so a call over the upstream frame rate is refused before
   * the gateway records anything (UPSTREAM_RATE_LIMIT, BEFORE_DISPATCH; nothing is written to the upstream).
   */
  reserveCall(): void;
  /** The code that closed this connection on a refused upstream frame (UPSTREAM_RATE_LIMIT or UPSTREAM_INVALID_FRAME), if any. */
  failure(): string | undefined;
  /**
   * Why the last call has no answer to keep: a code of this gateway, or UPSTREAM_TIMEOUT when no answer came in time; undefined while it is
   * under way or when it was answered. Never anything that the server said. Only for recorded calls, which run one at a time: calls that are
   * not recorded can overlap, and take the cause from the error itself.
   */
  callFailure(): string | undefined;
  /** The connection has closed for good, or the server's program has ended: a new call on it is never written. */
  closed(): boolean;
  /** Refuse unless the listed tool still matches the approval (TOOL_CHANGED) and the catalog stays bounded. */
  verify(expected: ToolApproval): Promise<void>;
  call(expected: ToolApproval, args: Json): Promise<UpstreamResult>;
}

export function captureUpstream(input: unknown): UpstreamConfig {
  const value = exact(data(input), ["id", "command", "args"], ["cwd", "protocol", "env", "envReviewed"]);
  id(value.id);
  check(typeof value.command === "string" && isFullyQualifiedPath(value.command), "INVALID_INPUT", `upstream "${String(value.id)}": "command" must be an absolute path`);
  // Windows runs a .cmd or .bat file only through cmd.exe, and Node refuses to spawn one without a shell (CVE-2024-27980);
  // the gateway never uses a shell (its arguments would be re-parsed). Name the interpreter and pass the script as an argument.
  check(process.platform !== "win32" || !/\.(cmd|bat)$/i.test(value.command as string), "INVALID_INPUT",
    `upstream "${String(value.id)}": "command" is a .cmd or .bat file, which Windows runs only through a shell; name the program itself (e.g. node.exe, with the script in "args")`);
  check(Array.isArray(value.args) && value.args.length <= 32 && value.args.every((a) => typeof a === "string" && a.length <= 2048), "INVALID_INPUT",
    `upstream "${String(value.id)}": "args" must be at most 32 strings of at most 2048 characters`);
  if (value.cwd !== undefined) check(typeof value.cwd === "string" && isFullyQualifiedPath(value.cwd), "INVALID_INPUT", `upstream "${String(value.id)}": "cwd" must be an absolute path`);
  if (value.protocol !== undefined) check(PROTOCOLS.includes(value.protocol as UpstreamProtocol), "INVALID_INPUT", `upstream "${String(value.id)}": "protocol" must be "legacy" or "2026-07-28"`);
  checkEnvironmentNames(value, `upstream "${String(value.id)}"`);
  return value as unknown as UpstreamConfig;
}
const APPROVAL_FIELDS = ["name", "inputSchema", "outputSchema", "annotations", "execution"] as const;
/** The approved definition of one configured tool, each refusal naming the field at fault. `where` names the entry, as in `tool "add_note"`. */
export function checkApproval(value: unknown, tool: string, where: string): void {
  check(value !== null && typeof value === "object" && !Array.isArray(value), "INVALID_INPUT", `${where}: "approval" must be a JSON object`);
  const extra = Object.keys(value as object).find((k) => !(APPROVAL_FIELDS as readonly string[]).includes(k));
  check(extra === undefined, "INVALID_INPUT", `${where}: "approval" has the field ${JSON.stringify(String(extra).slice(0, 64))}, which an approval does not hold; leave it out (it holds name, inputSchema and, when the server lists them, outputSchema, annotations and execution)`);
  const a = value as Readonly<{ name?: unknown; inputSchema?: unknown }>;
  check(a.name === tool, "INVALID_INPUT", `${where}: "approval.name" must be the same as "tool"`);
  check(a.inputSchema !== null && typeof a.inputSchema === "object" && (a.inputSchema as Json).type === "object", "INVALID_INPUT", `${where}: "approval.inputSchema" must be a schema of type "object"`);
  check(same(approval(value), value), "INVALID_INPUT", `${where}: "approval" is not a tool definition as the server lists it`);
}
/** The comparable projection of a tool definition (name, schemas, annotations, execution). */
export function approval(tool: unknown): ToolApproval {
  check(tool !== null && typeof tool === "object");
  const t = tool as Record<string, unknown>;
  return data<ToolApproval>({
    name: id(t.name), inputSchema: t.inputSchema,
    ...(t.outputSchema === undefined ? {} : { outputSchema: t.outputSchema }),
    ...(t.annotations === undefined ? {} : { annotations: t.annotations }),
    ...(t.execution === undefined ? {} : { execution: t.execution }),
  });
}

/** The word for a call that has no answer to keep, from a closed list; nothing that the server said leaves here. */
export const causeOfCall = (code: string | undefined): string =>
  code === "RESPONSE_LIMIT" || code === "UNSUPPORTED_RESULT" || code === "UPSTREAM_REQUEST_LIMIT" ? code
    : code === "REQUEST_TIMEOUT" ? "UPSTREAM_TIMEOUT" : "UPSTREAM_UNAVAILABLE";

/** How long an answer waits for the end of a server that is being ended: longer than close() takes to end it by force. */
const HUNG_END_MS = 2_000;
/** The line about a server that is left alone comes at most so often for one connection. */
const LEFT_ALONE_LINE_MS = 60_000;
/** For the operator: the id from gateway.json, a closed code and fixed words, never anything the server said. */
function notAnswering(upstream: string, error: unknown, timeout: number, callOpen: boolean, pid: number | undefined): string {
  const code = codeOf(error), cause = code !== undefined && /^[A-Z][A-Z0-9_]{1,59}$/.test(code) ? code : "UNKNOWN", late = `it did not answer the question for its tool list within ${timeout} ms, so the call was not sent to it; `;
  const [detail, nextStep] = cause !== "REQUEST_TIMEOUT"
    ? ["it ended, or answered with an error, when it was asked for its tool list, so the call was not sent to it", "Run this upstream's command from gateway.json by hand and look why it ends or refuses."]
    : callOpen ? [late + "a call that it got earlier may have kept it busy, or may still be at work there, so the gateway has not ended it", `If an earlier call is still running, wait until it is over. After a call that ran past its time the gateway does not restart this server by itself, because a server normally does not say when such a call is over. If that call can't be at work any more, or the server has stopped for good: look first at what the call did, then end ${pid === undefined ? "the program that this upstream's command started" : "the program with this pid"}; the next call starts it afresh. While the server does not answer, calls are refused.`]
      : [late + "the gateway ends it and starts it again at the next call", "If this repeats, run this upstream's command from gateway.json by hand and look why it stops answering. If it only needs more time, give \"timeoutMs\" in gateway.json a larger value."];
  return JSON.stringify({ notice: "UPSTREAM_NOT_ANSWERING", upstream, cause, ...(cause === "REQUEST_TIMEOUT" && callOpen ? { pid } : {}), detail, nextStep }) + "\n";
}

export async function connectUpstream(config: UpstreamConfig, timeout: number, rate?: UpstreamFrameRate, environment?: UpstreamEnvironment,
  /** Told the listed tools of each check, before the approval is compared. It decides nothing about the call. */
  onListed: (tools: readonly Readonly<{ name: string; description?: unknown }>[]) => void = () => {},
  /** Told why a check was refused, and the tool as the server lists it now. It decides nothing either. */
  onRefused: (code: string | undefined, expected: ToolApproval, now: Json | undefined) => void = () => {}): Promise<UpstreamConnection> {
  const transport = new ProtectedStdioTransport(config, rate, environment);
  // Set before connect: the SDK keeps a transport's own onclose and calls it before its own teardown.
  let closed = false;
  const closeListeners: Array<() => void> = [];
  transport.onclose = () => { closed = true; for (const listener of closeListeners.splice(0)) listener(); };
  // No automatic `input_required` rounds: a fulfilled round re-sends the call, which an exactly-once job must never do.
  const client = new Client({ name: "irontrellis-gateway-upstream", version: "1.0.0" }, {
    capabilities: {}, versionNegotiation: { mode: config.protocol === "2026-07-28" ? { pin: "2026-07-28" } : "legacy" }, inputRequired: { autoFulfill: false },
  });
  // Upstream stderr is never forwarded: a tool may print private payloads or credentials.
  // A request refused on the frame rate before it was written surfaces as that refusal, not as the SDK's wrapper.
  const refusalOr = (error: unknown): unknown => transport.takeRefusal() ?? error;
  // Before the governed call is written (connect, discovery), a close on the frame rate refuses that call before dispatch.
  const beforeCall = (error: unknown): unknown => transport.takeRefusal() ?? (transport.failure === "UPSTREAM_RATE_LIMIT" ? transport.limitRefusal() : error);
  const failed = (error: unknown): unknown => (error instanceof UpstreamRateLimited ? error : serverFailure(error));
  /** This connection was given up because the server did not answer; `saidAt`: when the operator was last told that it is left alone. */
  let hung = false, saidAt = -Infinity;
  /** The question for the tool list has no answer. Nothing of the governed call is written yet. */
  const listFailed = async (error: unknown, answered: number): Promise<unknown> => {
    if (error instanceof UpstreamRateLimited) return error;
    const late = codeOf(error) === "REQUEST_TIMEOUT", open = transport.callOpen || transport.callsAnswered !== answered; // busy with a call for a part of the time is not hung
    const now = performance.now(), alone = late && open;
    if (!hung && !(alone && now - saidAt < LEFT_ALONE_LINE_MS)) { if (alone) saidAt = now; operatorLine(notAnswering(config.id, error, timeout, open, transport.pid)); }
    if (late && !open && !hung) {
      hung = true;
      for (const listener of closeListeners.splice(0)) listener(); // the pool starts the server afresh, also if this one's end takes long
      let timer: NodeJS.Timeout | undefined;
      await h2Await("upstream/await-005", () => (Promise.race([client.close(), new Promise<void>((resolve) => { timer = setTimeout(resolve, HUNG_END_MS); })])));
      clearTimeout(timer);
    }
    return failed(late || hung ? new GatewayError("UPSTREAM_UNAVAILABLE") : error);
  };
  try { await h2Await("upstream/await-001", () => (client.connect(transport, { timeout }))); } catch (error) { await h2Await("upstream/await-002", () => (transport.close())); throw failed(beforeCall(error)); }
  const connection: Omit<UpstreamConnection, "callFailure"> = {
    client,
    close: () => client.close(),
    onClose(listener) { if (closed) listener(); else closeListeners.push(listener); },
    reserveCall: () => transport.reserveRequest(),
    failure: () => transport.failure,
    closed: () => transport.closed,
    async verify(expected) {
      // One bounded page (an explicit cursor): the cursor-less call walks every page, which would allow unbounded discovery.
      let listed: Awaited<ReturnType<typeof client.listTools>>;
      const answered = transport.callsAnswered;
      try { listed = await h2Await("upstream/await-003", () => (client.listTools({ cursor: "" }, { timeout, cacheMode: "refresh" }))); } catch (error) { throw await listFailed(beforeCall(error), answered); }
      const tool = listed.tools.find((t) => t.name === expected.name);
      try {
        check(listed.nextCursor === undefined && listed.tools.length <= 64, "CATALOG_LIMIT");
        const names = new Set<string>();
        for (const t of listed.tools) { check(!names.has(t.name), "CATALOG_CONFLICT"); names.add(t.name); }
        onListed(listed.tools);
        let now: ToolApproval | undefined;
        try { now = tool === undefined ? undefined : approval(tool); } catch { /* a definition the gateway can't read isn't the approved one */ }
        check(now !== undefined && same(now, expected), "TOOL_CHANGED");
      } catch (error) { onRefused(codeOf(error), expected, tool); throw error; }
    },
    async call(expected, args) {
      // The approved definition (not a cached listing) drives output validation and disables the SDK's header-mismatch redelivery.
      let raw: Record<string, unknown>;
      try { raw = await h2Await("upstream/await-004", () => (client.callTool({ name: expected.name, arguments: { ...args } }, { timeout, toolDefinition: expected as never }))) as Record<string, unknown>; }
      catch (error) { throw refusalOr(error); }
      check(raw.resultType === undefined || raw.resultType === "complete", "UNSUPPORTED_RESULT");
      check(raw.inputRequests === undefined && raw.task === undefined, "UNSUPPORTED_RESULT");
      check(Array.isArray(raw.content) && raw.content.length <= 16, "UNSUPPORTED_RESULT");
      // Only bounded text/JSON is forwarded. No links, binary content, resources, tasks or input requests.
      const content = (raw.content as unknown[]).map((c) => {
        const item = c as Record<string, unknown>;
        check(item.type === "text" && typeof item.text === "string", "UNSUPPORTED_RESULT");
        return { type: "text" as const, text: item.text };
      });
      let result: UpstreamResult;
      try { result = data<UpstreamResult>({ isError: raw.isError === true, content, ...(raw.structuredContent === undefined ? {} : { structuredContent: raw.structuredContent }) }); }
      catch (error) {
        // The reply, not the request: one text over 4,096 bytes, or a number with a fraction, say.
        check(codeOf(error) !== "INVALID_INPUT", "UNSUPPORTED_RESULT");
        throw error;
      }
      check(Buffer.byteLength(JSON.stringify(result)) <= 16384, "RESPONSE_LIMIT");
      return result;
    },
  };
  // Kept beside the call and not added to its error: the callers and the record see the same error as before.
  let callFailure: string | undefined;
  return {
    ...connection,
    callFailure: () => callFailure,
    call(expected, args) {
      callFailure = undefined;
      const answer = connection.call(expected, args);
      answer.catch((error: unknown) => { callFailure = transport.failure ?? causeOfCall(codeOf(error)); });
      return answer;
    },
  };
}
