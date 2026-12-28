/** Shared by the account installer and deciding hook. Load only after
 * the entry check and account selection on host calls. */
import { AccountInputError, HookError } from "./hook-error.ts";
import { lstatSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import {
  minimumWitnessPolicy, parseKeyReference, parseStrictJson, retiredOwnerKeyFilesForStrict,
  OWNER_KEY_REF_VERSION, OWNER_KEY_VERSION, OWNER_NEXT_KEY_REF_VERSION, OWNER_NEXT_KEY_VERSION,
} from "@ramex-labs/irontrellis";
import { validateConfig, type HookConfig } from "./config.ts";
import { custodyOf } from "./protect.ts";
import { accountLocation, readAccount, readApprovedPolicy, readBoundFile, selectAccountForEvent } from "./guard-account-reader.ts";
import { ACCOUNT_LIMIT, PROJECT_CONFIG_NAME, AccountDiskChanged, AccountNeedsInstall, accountDigest, type AccountEntry } from "./guard-account.ts";
import { accountSettingsPath, recordedSettingsMatch } from "./guard-account-host.ts";
import { accountLaunchForm } from "./guard-entry.ts";
import type { HookEvent, Protocol } from "./protocols/types.ts";
import type { HookAccountSettings } from "@ramex-labs/irontrellis/internal-operator";

type Selectors = AccountEntry["selectors"];
function requireFact(ok: unknown): asserts ok {
  if (!ok) throw new HookError("The account policy could not be verified.");
}
const fingerprint = (path: string, text: string) => Object.freeze({ path, sha256: accountDigest(text) });

// Keep only a path and digest for a validated reference. Local key
// material, command arguments and signer settings never enter a proposal.
function reference(path: string, next: boolean, uid: number): Selectors["ownerReference"] {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st) return null;
  const text = readBoundFile(path, uid, 65_536);
  const parsed = parseStrictJson(text);
  requireFact(parsed && typeof parsed === "object" && "version" in parsed);
  if (parsed.version === (next ? OWNER_NEXT_KEY_VERSION : OWNER_KEY_VERSION)) return null;
  requireFact(parsed.version === (next ? OWNER_NEXT_KEY_REF_VERSION : OWNER_KEY_REF_VERSION));
  parseKeyReference(parsed, "the reference");
  return fingerprint(path, text);
}
/** Whether the ssh-agent that holds the owner key is found through SSH_AUTH_SOCK alone. Nothing else of the reference is told. */
export function ownerAgentByVariable(history: string, uid: number): boolean {
  const parsed = parseStrictJson(readBoundFile(history + ".owner-key.json", uid, 65_536)) as { version?: unknown } | null;
  if (parsed?.version !== OWNER_KEY_REF_VERSION) return false;
  const { signer } = parseKeyReference(parsed, "the reference");
  return signer.kind === "ssh-agent" && signer.socket === undefined;
}
export function approvedPolicy(path: string | null): Selectors["witnessPolicy"] {
  if (path === null) return null;
  requireFact(isAbsolute(path) && realpathSync.native(path) === path);
  const file = path;
  const text = readBoundFile(file, undefined, 1_048_576);
  requireFact(minimumWitnessPolicy({ IRONTRELLIS_WITNESS_POLICY: file }) !== undefined);
  requireFact(text === readBoundFile(file, undefined, 1_048_576));
  return fingerprint(file, text);
}

export function signerReferences(history: string, uid: number) {
  const ownerReference = reference(history + ".owner-key.json", false, uid);
  const nextReference = reference(history + ".owner-next-key.json", true, uid);
  const retiredReferences = [...retiredOwnerKeyFilesForStrict(history)].sort()
    .map(name => reference(name, false, uid)).filter(r => r !== null);
  return Object.freeze({ ownerReference, nextReference, retiredReferences: Object.freeze(retiredReferences) });
}

/** Never discover a second path or take failOpen from the policy text.
 * Keep the approved genesis hash on the result even for older configs
 * without an explicit history identity. */
export function approvedHookConfig(row: AccountEntry, text: string): HookConfig {
  try {
    const chosen = row.scope === "project" ? row.project?.config : row.defaults;
    requireFact(chosen && accountDigest(text) === chosen.sha256);
    const raw = parseStrictJson(text);
    requireFact(raw !== null && typeof raw === "object" && !Array.isArray(raw));
    const s = row.selectors;
    const config = validateConfig({ ...raw, failOpen: s.failOpen }, chosen.path);
    if (row.project && chosen.path !== join(row.project.path, PROJECT_CONFIG_NAME)) {
      requireFact(config.protocol === row.host && config.historyId === s.historyId);
    }
    requireFact((!row.project || config.project === row.project.path) && config.history === s.history &&
      (config.protocol === undefined || config.protocol === row.host) &&
      (config.historyId === undefined || config.historyId === s.historyId));
    requireFact(realpathSync.native(s.history) === s.history && lstatSync(s.history).isFile());
    const loc = accountLocation();
    const env = { HOME: loc.home, SSH_AUTH_SOCK: s.capture.SSH_AUTH_SOCK ?? undefined };
    requireFact(custodyOf(config, env).incomplete === undefined);
    const refs = signerReferences(s.history, loc.uid);
    requireFact(JSON.stringify(refs.ownerReference) === JSON.stringify(s.ownerReference) &&
      JSON.stringify(refs.nextReference) === JSON.stringify(s.nextReference) &&
      JSON.stringify(refs.retiredReferences) === JSON.stringify(s.retiredReferences));
    requireFact(JSON.stringify(approvedPolicy(s.witnessPolicy?.path ?? null)) === JSON.stringify(s.witnessPolicy));
    return Object.freeze({ ...config, historyId: s.historyId });
  } catch { throw new HookError("The account policy could not be verified."); }
}

/** Map only the deciding policy's typed fields. Never assign to the
 * process environment. Resource roots and policy-file roots are
 * independent for user approvals. */
export function accountResources(row: AccountEntry, home: string, project: string, config: HookConfig) {
  const s = row.selectors, c = s.capture, profile = c.IRONTRELLIS_CHALLENGE_PROFILE ?? "g3";
  requireFact(profile === "g3" || profile === "frozen-r2.3");
  requireFact(isAbsolute(project) && (!row.project || row.project.path === project));
  requireFact(config.path === (row.project?.config ?? row.defaults)?.path && config.history === s.history &&
    config.historyId === s.historyId && config.failOpen === s.failOpen);
  requireFact(!(lstatSync(s.stateHome, { throwIfNoEntry: false })?.isSymbolicLink() === true && statSync(s.stateHome, { throwIfNoEntry: false }) === undefined));
  const settings: HookAccountSettings = Object.freeze({ stateHome: s.stateHome, profile,
    threads: c.IRONTRELLIS_VERIFY_THREADS, minimum: s.witnessPolicy, agentSocket: c.SSH_AUTH_SOCK });
  const env = Object.freeze({
    HOME: home, PATH: "/usr/bin:/bin", LC_ALL: "C", CLAUDE_PROJECT_DIR: project,
    CLAUDE_CONFIG_DIR: c.CLAUDE_CONFIG_DIR ?? undefined, CODEX_HOME: c.CODEX_HOME ?? undefined,
    IRONTRELLIS_HOME: s.stateHome, IRONTRELLIS_HISTORY: s.history,
    IRONTRELLIS_WITNESS_POLICY: s.witnessPolicy?.path, SSH_AUTH_SOCK: c.SSH_AUTH_SOCK ?? undefined,
    IRONTRELLISD_SOCKET: c.IRONTRELLISD_SOCKET ?? undefined,
  });
  return Object.freeze({ settings, env, config: Object.freeze({ ...config, project }) });
}

/** A slot is a hint, never a source of paths to open. A helper without
 * unique evidence for this host records only the fields it knows. */
export function accountReportPolicy(host: AccountEntry["host"], path: string, sha256: string) {
  const account = readAccount();
  const rows = account.entries.filter(row => {
    const pin = row.project?.config ?? row.defaults;
    return row.host === host && pin?.path === path && pin.sha256 === sha256;
  });
  const row = rows[0];
  if (!row || rows.length !== 1) return;
  const config = approvedHookConfig(row, readApprovedPolicy(row));
  return accountResources(row, account.home, row.project?.path ?? config.project, config);
}

function verifiedConfig(protocol: Protocol, selected: ReturnType<typeof selectAccountForEvent>): HookConfig {
  const { invoked, policy, home, text } = selected;
  // The reader checked the pin and distribution files on each selected
  // plugin record. Local enablement evidence never authorizes an event.
  // Only direct entries have an installed handler in the settings file.
  if (invoked.route !== "plugin") {
    requireFact(invoked.settings === accountSettingsPath(home, invoked));
    requireFact(recordedSettingsMatch(protocol, home, invoked, readBoundFile(invoked.settings, undefined, ACCOUNT_LIMIT)));
  }
  const config = approvedHookConfig(policy, text);
  if (invoked !== policy) approvedHookConfig(invoked, readApprovedPolicy(invoked));
  return config;
}

/** A busy route has no worker or event input. Verify the launch and the
 * route's own account policy for reporting only. Never consult a blocker. */
export function busyRouteReport(protocol: Protocol, args: readonly string[], cwd: string) {
  const form = accountLaunchForm(args);
  requireFact(form && form.host === protocol.id && form.tool &&
    protocol.events.includes(form.event) && protocol.toolEvents.includes(form.event));
  const selected = selectAccountForEvent(protocol.id, form.route, form.argument, { cwd });
  const config = verifiedConfig(protocol, selected);
  const report = accountResources(selected.policy, selected.home, selected.project, config);
  return { config: report.config, settings: report.settings };
}

type ActiveEvent = Exclude<HookEvent, { kind: "ignored" | "malformed" }>;

/** Use the directory already resolved by the account reader for both
 * resource templates and relative input. Keep the original tool input. */
export function accountEventAt(event: ActiveEvent, directory: string): ActiveEvent {
  return Object.freeze({ ...event, cwd: directory });
}

/** Preflight establishes the policy. It never authorizes a handler to
 * yield to a different process or grants an error fallback. */
export function prepareAccountEvent(protocol: Protocol, args: readonly string[], payload: Readonly<Record<string, unknown>>) {
  try {
    const form = accountLaunchForm(args);
    requireFact(form && protocol.id === form.host && protocol.events.includes(form.event));
    const { event: eventName, route, argument } = form;
    let event: ReturnType<Protocol["parse"]>;
    try {
      event = protocol.parse(eventName, payload);
      requireFact(event.kind !== "ignored" && event.kind !== "malformed" && event.cwd && isAbsolute(event.cwd));
      requireFact(protocol.toolEvents.includes(eventName) === form.tool && form.tool === (event.kind === "tool"));
    } catch {
      // Ask only on refusal. Cursor accepts either of two identifiers. A selector failure is still an invalid event.
      let missing = false;
      try { missing = protocol.sessionIdOf(payload) === undefined; } catch { /* no reliable diagnosis */ }
      throw new AccountInputError(missing ? "MISSING_SESSION_ID" : "INVALID_EVENT");
    }
    const selected = selectAccountForEvent(protocol.id, route, argument, event);
    const { invoked, policy, directory, project, accountHandler, home, otherProjects } = selected;
    const config = { ...verifiedConfig(protocol, selected), otherProjects };
    const warning = event.kind === "session-start" && config.failOpen
      ? "IronTrellis is set to ALLOW tool calls when it fails for this installation. Run irontrellis doctor in your own terminal."
      : undefined;
    return Object.freeze({ event: accountEventAt(event, directory), eventName, invoked, policy, directory, accountHandler, warning,
      ...accountResources(policy, home, project, config) });
  } catch (error) {
    if (error instanceof AccountNeedsInstall || error instanceof AccountDiskChanged || (error instanceof HookError && error.code === "HOOK_INPUT_INVALID")) throw error;
    throw new HookError("The account hook event could not be verified.");
  }
}
