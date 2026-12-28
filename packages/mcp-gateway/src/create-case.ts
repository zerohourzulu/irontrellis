/**
 * `irontrellis-mcp-gateway create`: a private case for one real MCP server, in per-call mode, from the server's own list of tools.
 * It has three steps, so that the command can say what it is about to do before it does it: planCase checks what was asked and
 * touches nothing; discoverTools starts the server once, as the gateway would, and asks only for its list of tools; writeCase
 * makes the folder. No right is granted: every call is refused until the owner grants it.
 *
 * Every name and text from the server is foreign. A name goes into a grant and a printed command only in a closed set of
 * characters; a text is judged by approvableDescription and printed through printable().
 */
import { chmodSync, closeSync, constants, existsSync, fsyncSync, lstatSync, mkdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import {
  createLocalAttemptOwner, createLocalDomain, effectiveThreshold, generateKeyPair, loadOwnerKeyFile, openHistoryStore, openLocalOwner, ownerKeyClass, ownerKeyPathFor, ownerKeysAt, ownerPolicyAt,
  policyEnablesAttemptDuties, versionSetAtLeast, type LocalOwner, type ReplayState,
} from "@ramex-labs/irontrellis";
import { openNewFileAtName } from "@ramex-labs/irontrellis/platform";
import { holdAncestry } from "./anchored-walk.ts";
import { loadWitnessedGatewayConfig, type GatewayConfigFile } from "./config.ts";
import { GatewayError, check, codeOf, pathField, same, withOperatorStep } from "./data.ts";
import { RESERVED_TOOL_NAMES, checkToolSchema, createGateway, listingOf, type ToolListing } from "./gateway.ts";
import { allVisible, leaves, visible, visibleJson } from "./foreign-text.ts";
import { recoverAttemptStorage } from "./operations-recovery.ts";
import { DEFAULT_STORAGE_SLOT } from "./storage-generation.ts";
import { approvableDescription, descriptionDigest } from "./tool-description.ts";
import { approval, captureUpstream, checkApproval, connectUpstream, type ToolApproval, type UpstreamConfig, type UpstreamConnection } from "./upstream.ts";

const DAY = 86_400_000;
export const SESSION_DAYS = 7, MAX_SESSION_DAYS = 30, DISCOVERY_MS = 30_000;
/** How long the gateway waits for one answer of the server: real servers and their first start need more than the 5 s default. */
export const CALL_MS = 30_000;
export const CONFIG_BYTES = 131_072;
/** A name that can stand in a grant and in a printed command: nothing a shell, a list or a resource template reads as more than text. */
const PLAIN_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/, PLAIN_TOOL = /^[A-Za-z][A-Za-z0-9_./-]{0,47}$/;

export type CreateRequest = Readonly<{
  directory: string; server: string; command: string; args: readonly string[]; env?: readonly string[];
  /** Names the operator has looked up: written to "envReviewed". */
  envReviewed?: readonly string[];
  /** Milliseconds both sessions last. */
  lastsMs?: number; recordCalls?: boolean; history?: string; agent?: string;
}>;
/** `startedIn`: where the program is started now; gateway.json holds a folder only when an argument needs it ("cwd"). */
/** `exposed`: why snapshot and inspect will refuse a case with records in this place, in their own words; undefined when they won't. */
export type CasePlan = Readonly<{ exposed?: string; directory: string; upstream: UpstreamConfig; startedIn: string; agent: string; gatewayAgent: string; lastsMs: number; recordCalls: boolean; history?: string }>;
/** `listing`: what the agent will be given about the tool, whole. The owner is shown it, and the gateway must publish the same. */
export type DiscoveredTool = Readonly<{ name: string; tool: string; approval: ToolApproval; listing: ToolListing; readOnly: boolean; said: string | undefined; description?: string }>;
export type LeftOutTool = Readonly<{ number: number; why: "NAME" | "DEFINITION" | "LENGTH" }>;
/** All texts of one tool are shown before it is approved; a tool with more than a person reads is not one to approve so. */
export const MAX_SHOWN_CHARACTERS = 8000;
export type Discovery = Readonly<{ tools: readonly DiscoveredTool[]; leftOut: readonly LeftOutTool[] }>;
export type CreatedCase = Readonly<{ directory: string; historyFile: string; ownHistory: boolean; configFile: string; keyFiles: readonly string[]; storage?: string; agent: string; expiresAt: number;
  grants: readonly Readonly<{ id: string; to: string; action: string; resource: string }>[] }>;

/** What is at a path: nothing, or something (a broken link counts as something). */
export const present = (path: string): boolean => { try { lstatSync(path); return true; } catch { return false; } };
/** A new file only its owner can read. It fails when anything is at the name, a link included (on Windows too, where an exclusive
 * create alone would follow it), so an earlier look at the name decides nothing. */
export function createPrivateFile(path: string, text: string): void {
  const fd = openNewFileAtName(path, 0o600, (constants.O_NOFOLLOW as number | undefined) ?? 0);
  try { writeFileSync(fd, text); fsyncSync(fd); } finally { closeSync(fd); }
}
const FOLDER_EXISTS = "the folder already exists. Name a new one: create never writes into a folder that is there";
const FOLDER_UNFINISHED = "the folder already exists. It has a session key and no gateway.json: a create that was interrupted, or a case in use whose gateway.json was moved. Keep it as it is and name a new location that does not exist yet: create writes and deletes nothing in a folder that is there";

/** What a stopped create may have left in a history that was there before, and what to do with it (create-command.ts prints it too). */
export const leftInHistory = (agent: string, gatewayAgent: string): string =>
  `Look into the history first: irontrellis --history <file> handover <agent>, run for ${agent} and for ${gatewayAgent}, shows whether they are there and what they have. create grants no permissions: if a grant is listed, leave the agent as it is. Only if the session belongs to this interrupted creation, is current at epoch 1 and the agent is not used elsewhere, end it: irontrellis --history <file> epoch advance <agent> --from 1 --to 2. If you are unsure, leave it. The names stay used: name a new one with --agent next time`;

export function planCase(request: CreateRequest, now: { cwd: string } = { cwd: process.cwd() }): CasePlan {
  const directory = resolve(now.cwd, pathField(request.directory));
  check(existsSync(dirname(directory)) && statSync(dirname(directory)).isDirectory(), "INVALID_INPUT", "the folder that should hold the new one does not exist");
  check(PLAIN_NAME.test(request.server), "INVALID_INPUT", "--server needs a short name for the server: a letter, then letters, digits, _ or -, at most 32 characters");
  const agent = request.agent ?? "worker";
  check(PLAIN_NAME.test(agent), "INVALID_INPUT", "--agent needs a short name: a letter, then letters, digits, _ or -, at most 32 characters");
  const gatewayAgent = agent === "worker" ? "gateway" : `${agent}-gateway`;
  const unfinished = present(join(directory, `${agent}-1.key`)) && !present(join(directory, "gateway.json"));
  if (unfinished && !present(join(directory, "history.jsonl"))) throw withOperatorStep(new GatewayError("INVALID_INPUT", false, FOLDER_UNFINISHED), `Was it made with --history? Do not delete the folder while a case may use it. Before you ever delete it, do this: ${leftInHistory(agent, gatewayAgent)}.`);
  check(!present(directory), "INVALID_INPUT", unfinished ? FOLDER_UNFINISHED : FOLDER_EXISTS);
  check([directory, now.cwd, request.command, ...request.args, request.history ?? ""].every(visible), "INVALID_INPUT", "a path, the program or one of its arguments has a character that nobody can see; it would be printed and stored");
  check(isAbsolute(request.command), "INVALID_INPUT", "the program needs its full path (on Linux and macOS, `which <program>` shows it): a client starts the gateway with a search path of its own");
  // A path given from this folder means something here and nowhere else. The script (the first argument that is no option) goes
  // into gateway.json with its full path; for that and any other such argument the folder is recorded as the working folder.
  const local = (a: string): boolean => !a.startsWith("-") && !isAbsolute(a) && existsSync(resolve(now.cwd, a));
  const script = request.args.findIndex((a) => !a.startsWith("-")), full = resolve(now.cwd, request.args[script] ?? "");
  const args = request.args.map((a, i) => i === script && local(a) && statSync(full).isFile() ? full : a);
  const named = (list: readonly string[] | undefined, field: "env" | "envReviewed") => list === undefined || list.length === 0 ? {} : { [field]: [...list] };
  const upstream = captureUpstream({ id: request.server, command: request.command, args, ...(request.args.some(local) ? { cwd: now.cwd } : {}), ...named(request.env, "env"), ...named(request.envReviewed, "envReviewed") });
  const lastsMs = request.lastsMs ?? SESSION_DAYS * DAY;
  check(Number.isSafeInteger(lastsMs) && lastsMs >= 60_000 && lastsMs <= MAX_SESSION_DAYS * DAY, "INVALID_INPUT", `--expires must be between +1m and +${MAX_SESSION_DAYS}d`);
  const plan = { directory, upstream, startedIn: now.cwd, agent, gatewayAgent, lastsMs, recordCalls: request.recordCalls === true };
  const placed = (...paths: string[]) => { const exposed = plan.recordCalls ? exposedAncestor(paths) : undefined; return exposed === undefined ? {} : { exposed }; };
  const place = join(realpathSync(dirname(directory)), basename(directory));
  if (request.history === undefined) return { ...plan, ...placed(place) };
  const history = realpathSync(resolve(now.cwd, pathField(request.history)));
  checkSharedHistory(history, plan.agent, plan.gatewayAgent, plan.recordCalls);
  if (plan.recordCalls) checkRecordsPlaceFree(history); // TWO-GATEWAYS-4: before the server is asked and before anything is signed
  return { ...plan, ...placed(place, history), history };
}
/** The check that snapshot and inspect make of the folders above a case, made before there is one. */
function exposedAncestor(paths: readonly string[]): string | undefined {
  try { for (const path of paths) for (const d of holdAncestry(path)) closeSync(d.fd); return undefined; }
  catch (error) { return error instanceof GatewayError && error.code === "PRIVATE_FILE_INVALID" ? visible(error.detail ?? "") ? error.detail : "a folder above it is not private" : undefined; }
}
/**
 * Refuses a command that signs with this host's owner key alone when the owner policy in force asks for more for one of its events
 * (`types`): before anything is made or signed, so that it does not stop half-way. `step` is what can be done instead.
 */
export function requireOneSignature(state: ReplayState, history: string, types: readonly Parameters<typeof effectiveThreshold>[1][], step: string): void {
  const next = state.head.position + 1, policy = ownerPolicyAt(state, next);
  if (policy === undefined) return;
  const needed = Math.max(...types.map((type) => effectiveThreshold(policy, type)));
  let agentKey = false;
  try { agentKey = ownerKeyClass(policy, ownerKeysAt(state, next), loadOwnerKeyFile(ownerKeyPathFor(history))) === "AGENT"; } catch { /* no key here: said where the key is used */ }
  if (needed < 2 && !agentKey) return;
  throw withOperatorStep(new GatewayError("CONTROL_AUTHORIZATION_INVALID", false, needed < 2 ? "the owner key here is of class AGENT, which never signs alone, and this command signs with it alone"
    : `the owner policy of this history asks for ${needed} owner signatures, and this command can make only one`), step);
}
/** A history that is there already must be one a gateway can use, and the names must be new: an old agent may have rights. */
function checkSharedHistory(history: string, agent: string, gatewayAgent: string, recordCalls: boolean): void {
  const store = openHistoryStore(history, { inspect: true, witness: false });
  try {
    const state = store.state();
    if (!policyEnablesAttemptDuties(state.genesis.adapterPolicyHash)) throw withOperatorStep(new GatewayError("PROFILE_MISMATCH", false, "this history was not made for a gateway. irontrellis init --for gateway makes one that is"),
      "Make a new history with irontrellis init --for gateway and create the case on that. This history stays as it is and can still be read and checked.");
    for (const name of [agent, gatewayAgent]) check(!state.agents.has(name), "INVALID_INPUT", `the history already has an agent named "${name}", which may have rights. Name a new one with --agent`);
    requireOneSignature(state, history, ["AGENT_CREATED", "RUNTIME_SESSION_ADMITTED", ...(recordCalls ? ["ROLE_CREATED", "AGENT_APPOINTED"] as const : [])],
      "Ask the owners to prepare the agents and sessions in this history with the required approvals. A new history would not carry over its restrictions.");
  } finally { store.close(); }
}

const DISCOVERY_FAILURES = Object.freeze({
  MISSING: "the program was not found. Give its full path",
  FORBIDDEN: "this user may not run the program",
  SILENT: "the program did not answer as an MCP server on its standard input and output in time. Start it yourself in a terminal: its own error messages are not shown here",
  ENDED: "the program ended, or answered something else, before it had answered as an MCP server. Start it yourself in a terminal: its own error messages are not shown here",
});
/** Start the server once and ask for its list of tools; no tool is called. The whole step has one time limit. */
export async function discoverTools(plan: CasePlan, limitMs = DISCOVERY_MS): Promise<Discovery> {
  let connection: UpstreamConnection | undefined, late = false, timer: NodeJS.Timeout | undefined;
  const until = Date.now() + limitMs;
  const ask = async (): Promise<Discovery> => {
    const c = await connectUpstream(plan.upstream, limitMs);
    if (late) { await c.close(); throw new GatewayError("UPSTREAM_UNAVAILABLE"); }
    connection = c;
    // One page, as the gateway itself reads it (upstream.ts verify): a list it would refuse later is refused here.
    const listed = await c.client.listTools({ cursor: "" }, { timeout: Math.max(1, until - Date.now()), cacheMode: "refresh" });
    check(listed.nextCursor === undefined && listed.tools.length <= 64, "CATALOG_LIMIT", "the server has more than 64 tools, or lists them on more than one page; the gateway serves neither");
    check(new Set(listed.tools.map((t) => t.name)).size === listed.tools.length, "CATALOG_CONFLICT", "the server lists two tools of the same name");
    return judgeTools(listed.tools);
  };
  const limit = new Promise<never>((_resolve, reject) => { timer = setTimeout(() => { late = true; reject(new GatewayError("UPSTREAM_UNAVAILABLE", false, DISCOVERY_FAILURES.SILENT)); }, limitMs); });
  try { return await Promise.race([ask(), limit]); } catch (error) {
    if (error instanceof GatewayError && error.detail !== undefined) throw error;
    const code = codeOf(error);
    throw new GatewayError("UPSTREAM_UNAVAILABLE", false, code === "ENOENT" ? DISCOVERY_FAILURES.MISSING : code === "EACCES" || code === "EPERM" ? DISCOVERY_FAILURES.FORBIDDEN
      : Date.now() >= until ? DISCOVERY_FAILURES.SILENT : DISCOVERY_FAILURES.ENDED);
  } finally {
    clearTimeout(timer);
    await connection?.close().catch(() => { /* it is ending already */ });
  }
}
/** Which listed tools the gateway can serve. One it cannot is left out by its number: its name may be what is wrong with it. */
export function judgeTools(listed: readonly Readonly<Record<string, unknown>>[]): Discovery {
  const tools: DiscoveredTool[] = [], leftOut: LeftOutTool[] = [], names = new Set<string>();
  listed.forEach((t, i) => {
    const tool = t.name, name = typeof tool === "string" ? tool.replace(/[^A-Za-z0-9_]/g, "_") : "";
    if (typeof tool !== "string" || !PLAIN_TOOL.test(tool) || RESERVED_TOOL_NAMES.has(name) || names.has(name)) { leftOut.push({ number: i + 1, why: "NAME" }); return; }
    try {
      const approved = approval(t);
      checkApproval(approved, tool, "the tool");
      checkToolSchema(approved.inputSchema);
      const description = approvableDescription(t.description), said = typeof t.description === "string" && t.description.trim() !== "" ? t.description : undefined;
      const listing = listingOf({ name, tool, approval: approved, ...(description === undefined ? {} : { description }) });
      // Judged on what the agent would be given, whole; and a description it would not be given is still a reason to distrust the tool.
      // What the agent is not given (an output schema, say) is written into gateway.json all the same, so it is judged too.
      check(allVisible(listing) && allVisible(approved) && visible((said ?? "").replace(/\s+/gu, " ")), "INVALID_INPUT");
      if (leaves(listing).reduce((sum, l) => sum + l.at.length + String(l.value).length, 0) > MAX_SHOWN_CHARACTERS) { leftOut.push({ number: i + 1, why: "LENGTH" }); return; }
      tools.push({ name, tool, approval: approved, listing, readOnly: listing.annotations.readOnlyHint === true, said, ...(description === undefined ? {} : { description }) });
      names.add(name);
    } catch { leftOut.push({ number: i + 1, why: "DEFINITION" }); }
  });
  check(tools.length > 0, "INVALID_INPUT", listed.length === 0 ? "the server offers no tools, so there is nothing to approve" : "the gateway can serve none of the server's tools: their names or definitions do not fit, or hold characters nobody can see, or are too long to be shown whole");
  return { tools, leftOut };
}

/** Make the case. What fails leaves no folder behind; in a history that was there before, agents without rights may remain. */
export async function writeCase(plan: CasePlan, found: Discovery, now: () => number = Date.now): Promise<CreatedCase> {
  const tools = found.tools.map((t) => ({ name: t.name, upstream: plan.upstream.id, tool: t.tool, resource: `${plan.upstream.id}:${t.tool}`, approval: t.approval, ...(t.description === undefined ? {} : { description: t.description }), descriptionDigest: descriptionDigest(t.said) }));
  // planCase looked before the server was asked; this is what decides, and it fails when a folder has come there since.
  try { mkdirSync(plan.directory, { mode: 0o700 }); } catch (error) { check(codeOf(error) !== "EEXIST", "INVALID_INPUT", FOLDER_EXISTS); throw error; }
  let owner: LocalOwner | undefined, complete = false;
  try {
    if (process.platform !== "win32") chmodSync(plan.directory, 0o700);
    const directory = realpathSync(plan.directory), historyFile = plan.history ?? join(directory, "history.jsonl"), expiresAt = now() + plan.lastsMs;
    const names = { worker: `${plan.agent}:1`, gateway: `${plan.gatewayAgent}:1` }, files = { worker: join(directory, `${plan.agent}-1.key`), gateway: join(directory, `${plan.gatewayAgent}-1.key`) };
    const keys = { worker: generateKeyPair("ed25519", `key:${names.worker}`), gateway: generateKeyPair("ed25519", `key:${names.gateway}`) };
    const role = `${plan.agent}-calls`, storage = plan.recordCalls ? join(directory, "records") : undefined;
    const profile = plan.history === undefined ? { domain: createLocalDomain(), owner: "owner", controller: "owner" } : profileOfHistory(plan.history);
    const config = (historyId: string): GatewayConfigFile => ({ historyFile, ...profile, historyId, session: names.worker, keyFile: files.worker, connector: { session: names.gateway, keyFile: files.gateway },
      mode: "per-call", timeoutMs: CALL_MS, upstreams: [plan.upstream], tools, ...(storage === undefined ? {} : { recordCalls: true, storage, role, tenure: `${role}:1` }) }) as GatewayConfigFile;
    const text = (historyId: string): string => visibleJson(config(historyId)) + "\n";
    // Before anything is signed; recover-storage adds the storage's id and slot, which the room left here covers.
    check(Buffer.byteLength(text("0x" + "0".repeat(64))) <= CONFIG_BYTES - 1024, "INVALID_INPUT", "the definitions of the server's tools are too large together for one gateway.json");
    for (const path of [historyFile, files.worker, files.gateway, ...(storage === undefined ? [] : [storage])]) pathField(path);
    for (const who of ["worker", "gateway"] as const) createPrivateFile(files[who], keys[who].privateKey + "\n");
    if (storage !== undefined) mkdirSync(storage, { mode: 0o700 });
    owner = plan.history === undefined ? await createLocalAttemptOwner({ historyFile, ...profile, now }) : openLocalOwner({ historyFile, ...profile, now });
    for (const [agent, who] of [[plan.agent, "worker"], [plan.gatewayAgent, "gateway"]] as const) {
      await owner.createAgent({ id: agent });
      await owner.admitRuntime({ agent, session: names[who], epoch: 1, key: `key:${names[who]}`, credential: keys[who].credential, expiresAt });
    }
    if (storage !== undefined) { await owner.createRole({ id: role }); await owner.appoint({ agent: plan.agent, role, tenure: `${role}:1`, number: 1 }); }
    owner.close(); owner = undefined;
    const store = openHistoryStore(historyFile, { inspect: true, witness: false });
    let historyId: string, recoverable: boolean;
    try { const state = store.state(); historyId = state.eventHistoryHashes[0]!; recoverable = versionSetAtLeast(state, "2.4"); } finally { store.close(); }
    const configFile = join(directory, "gateway.json");
    createPrivateFile(configFile, text(historyId));
    if (storage !== undefined && recoverable) await recoverAttemptStorage(configFile);
    // The gateway's own loader and constructor judge what was written, so a case it would refuse is never left behind.
    const gateway = await createGateway((await loadWitnessedGatewayConfig(configFile)).options);
    // Only what the owner was shown may reach an agent: what this gateway would publish is compared with it, whole.
    try { check(same(gateway.tools(), found.tools.map((t) => t.listing)), "PROFILE_MISMATCH", "the gateway would tell the agent something else than was shown here"); } finally { await gateway.close(); }
    complete = true;
    return { directory, historyFile, ownHistory: plan.history === undefined, configFile, keyFiles: [files.worker, files.gateway].map((f) => basename(f)), ...(storage === undefined ? {} : { storage }), agent: plan.agent, expiresAt,
      grants: tools.map((t) => ({ id: plan.history === undefined ? t.name : `${plan.agent}-${t.name}`, to: plan.agent, action: t.tool, resource: t.resource })) };
  } finally {
    try { owner?.close(); } catch { /* the failure above is what is reported */ }
    if (!complete) rmSync(plan.directory, { recursive: true, force: true, maxRetries: 10 }); // this call made it, a moment ago
  }
}
/**
 * TWO-GATEWAYS-4: a case with recorded calls takes the history's one place for a record folder (the slot a configuration without
 * "storageSlot" names). When another case has it, the new case could not start: refused in planCase, with the agents not yet created.
 */
function checkRecordsPlaceFree(history: string): void {
  const store = openHistoryStore(history, { inspect: true, witness: false });
  try {
    check(!store.state().storageSlots.has(DEFAULT_STORAGE_SLOT), "INVALID_INPUT", "this history already keeps the recorded calls of another gateway, and it has one place for them. Make this case without --history, so that it gets a history of its own, or without --record-calls");
  } finally { store.close(); }
}
function profileOfHistory(history: string) {
  const store = openHistoryStore(history, { inspect: true, witness: false });
  try {
    const state = store.state(), owner = state.events[1]?.type === "PRINCIPAL_CREATED" ? String((state.events[1].data as { principalId?: unknown }).principalId) : undefined;
    check(owner !== undefined, "INVALID_HISTORY", "the history names no owner");
    const first = state.events.find((e) => e.type === "AGENT_CREATED");
    return { domain: state.genesis.domain, owner: owner!, controller: first === undefined ? owner! : String((first.data as { controllerId?: unknown }).controllerId) };
  } finally { store.close(); }
}
