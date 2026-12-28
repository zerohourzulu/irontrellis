/**
 * SPEC-HEAP-SELF-RAISE-05 R8 and Astra-Sec finding 2 (AS-2): what the start step's plan needs from the command table, without
 * loading it: every command name (to find the command words as cli.ts does) and, for each write route of heap-routes.ts, its
 * options in the parser's terms. Data only, so the plan's dependencies hold no command module. test/heap-b-start-leaf.test.mjs
 * checks both against the live command table: a command, or a write route's option, added or changed without this table fails
 * there. Each option is its name, then its kind unless boolean, then "required" and "identifier" when they hold.
 */
import type { OptionKind, OptionSpec } from "./args.ts";

/**
 * Every command name, in the command table's order (commands.ts COMMANDS, then demo), on this platform: on Windows the three
 * windows commands (windows-commands.ts WINDOWS_COMMANDS) stand before brief and there is no operator-store command
 * (commands.ts BRIEF_COMMANDS); elsewhere the reverse. MR-464 (P2).
 *
 * Kept here as data on purpose, never imported from commands.ts (Astra-Sec finding 2, AS-2): this module is a data-only leaf of
 * the start step's plan, and importing COMMANDS here would load the whole command graph into the image that restarts, before
 * the step removes its marker. test/heap-b-start-leaf.test.mjs keeps the two in step on both platforms (POSIX in-process, and
 * Windows in a child with the platform forced before either module loads) and pins the start set.
 */
const POSIX_ONLY_NAMES: readonly string[] = ["operator-store init", "operator-store status"];
const WINDOWS_ONLY_NAMES: readonly string[] = ["windows approve-helper", "windows revoke-helper", "windows helper-status"];
export const COMMAND_NAMES: readonly string[] = Object.freeze([
  "init", "status", "verify", "quarantine rotation-batch", "inspect rotation-batch", "repair rotation-batch", "repin",
  "migrate", "owner status", "owner commit-next-key", "owner rotate-key", "owner recover", "owner export-key-events",
  "agent create", "agent terminate", "role create", "appoint", "unappoint", "succession declare", "succeed", "session admit",
  "epoch advance", "grant", "delegate", "prohibit", "revoke", "authorize", "why", "responsible", "survives", "handover",
  "anchor", "anchor verify", "capacity", "witness add", "witness status", "witness sync", "witness remove", "witness recover-lock", "signer test",
  "signer ref", "signer list", "signer to-ssh", "doctor", "budget declare", "budget update", "budget close", "budget show",
  "budget headroom", "checkpoint create", "checkpoint ensure", "checkpoint cosign", "checkpoint coverage", "checkpoint list",
  "checkpoint verify", "counterparty register", "counterparty rotate", "counterparty retire", "counterparty receipts",
  "duty describe", "duty activate", "duty dispose", "duty contest", "duty inspect", "export", "export verify", "cosign",
  "upgrade", "dispositions show", "dispositions record", "dispositions repair",
  ...(process.platform === "win32" ? WINDOWS_ONLY_NAMES : []), "brief", ...(process.platform === "win32" ? [] : POSIX_ONLY_NAMES), "demo",
]);

const ROUTE_OPTIONS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "agent create": [],
  "agent terminate": [
    "succession:string:required:identifier", "role:string:required:identifier", "tenure:string:required:identifier",
  ],
  "role create": [],
  "appoint": [
    "role:string:required:identifier", "tenure:string:required:identifier", "number:number:required",
    "succession:string:identifier",
  ],
  "unappoint": ["role:string:required:identifier", "tenure:string:required:identifier"],
  "succession declare": ["from:string:required:identifier", "to:string:required:identifier", "role:string:required:identifier"],
  "succeed": [
    "rule:string:required:identifier", "from:string:required:identifier", "from-tenure:string:required:identifier",
    "to:string:required:identifier", "to-tenure:string:required:identifier", "role:string:required:identifier",
    "number:number:required",
  ],
  "epoch advance": ["from:number:required", "to:number:required"],
  "grant": [
    "to:string:required:identifier", "actions:list:required:identifier", "resources:list:required:identifier",
    "expires:string:required", "not-before:string", "max-amount:string", "max-cumulative:string", "max-transactions:number",
    "delegable:number", "requires:list:identifier", "independent", "parent:string:identifier", "from:string:identifier",
  ],
  "delegate": [
    "to:string:required:identifier", "actions:list:required:identifier", "resources:list:required:identifier",
    "expires:string:required", "not-before:string", "max-amount:string", "max-cumulative:string", "max-transactions:number",
    "delegable:number", "requires:list:identifier", "independent", "parent:string:required:identifier",
    "from:string:required:identifier",
  ],
  "prohibit": [
    "actions:list:required:identifier", "resources:list:required:identifier", "subject:string:identifier",
    "root:string:identifier", "anchor:string:identifier", "from:string:identifier", "global", "expires:string",
    "not-before:string", "max-amount:string", "literal",
  ],
  "revoke": [],
  "owner rotate-key": [
    "next-key:string", "next-key-ref:string", "new-next-public-key:string", "new-next-key-ref:string", "emergency",
    "reason:string", "disposition-log:string", "key-id:string:identifier", "owner-policy:string", "reset-policy",
  ],
  "owner commit-next-key": [
    "public-key:string", "next-key-ref:string", "reason:string", "disposition-log:string", "emergency", "owner-policy:string",
    "reset-policy",
  ],
  "owner export-key-events": ["since:number"],
  "witness add": [
    "verifier-key:string:required", "name:string", "token:string", "timeout-ms:number", "quorum:number", "mode:string",
    "require-on-open", "max-unwitnessed:number", "cache-ms:number", "allow-offline", "allow-insecure-http", "reason:string",
    "disposition-log:string",
  ],
  "witness sync": [],
  "budget declare": [
    "actors:list:identifier", "roles:list:identifier", "actions:list:identifier", "resources:list:identifier",
    "metric:string:identifier", "amount-cap:string", "count-cap:number", "per-operation-cap:string", "expires:string",
    "period-ms:number", "origin:string", "carry-unused", "carry-cap:string", "not-before:string",
  ],
  "budget update": [
    "actors:list:identifier", "roles:list:identifier", "actions:list:identifier", "resources:list:identifier",
    "amount-cap:string", "count-cap:number", "per-operation-cap:string", "expires:string", "clear:list",
  ],
  "budget close": [],
  "checkpoint create": ["id:string:identifier"],
  "checkpoint ensure": ["max-distance:number"],
  "counterparty register": ["key:list:required", "allow-key-rebind", "reason:string", "disposition-log:string"],
  "counterparty retire": [],
  "counterparty rotate": ["key:list:required", "allow-key-rebind", "reason:string", "disposition-log:string"],
  "verify": [
    "log-key:list", "log-origin:list", "tsa-chain:list", "witness:list", "require-anchor", "accept-missing-anchor-entries",
    "require-timestamp", "allow-unpinned", "accept-rollback", "anchors-file:string", "remote", "allow-unreachable-witness",
    "report-lines", "expect-history-id:string", "expect-owner-key:list", "expect-owner-keys:string", "reason:string",
    "disposition-log:string",
  ],
  "repin": ["accept-rollback", "anchors-file:string", "reason:string", "disposition-log:string"],
  "migrate": [
    "status", "plan:string", "accept-unpinned-source", "reuse-existing-key", "next-key", "next-public-key:string",
    "next-key-ref:string", "session-time-horizon:number", "owner-key-ref:string", "signer:string", "public-key:string",
    "agent-socket:string", "signer-command:string", "signer-timeout-ms:number", "pass-env:string", "vault-addr:string",
    "vault-key:string", "vault-mount:string", "vault-key-version:number", "vault-namespace:string", "vault-ca-file:string",
    "vault-token-file:string", "key-id:string:identifier", "reason:string", "disposition-log:string",
  ],
  "session admit": [
    "agent:string:required:identifier", "epoch:number:required", "key:string:required:identifier", "expires:string:required",
    "credential:string", "address:string", "new-key:string", "scheme:string",
  ],
  "owner recover": [
    "next-key:list", "reveal-elsewhere:list", "new-next-public-key:list", "new-next-key-ref:list",
    "keep-owner-key:list:identifier", "emergency", "reason:string", "disposition-log:string", "dry-run", "yes",
    "owner-policy:string", "reset-policy",
  ],
  "witness remove": ["accept-loss", "reason:string", "disposition-log:string"],
  "anchor": [
    "complete:string", "abandon:string", "writer-gone", "lost-journal", "archived-entry:string", "kind:string", "log:string",
    "url:string", "log-key:string", "log-origin:string", "publisher-key:string", "witness:list", "tsa-url:string",
    "tsa-chain:string", "allow-remote", "allow-public-log", "anchors-file:string", "reason:string", "disposition-log:string",
  ],
  "upgrade": ["to:string", "dry-run", "yes", "reason:string"],
  "dispositions record": ["disposition-log:string", "dry-run", "accept-unsigned", "include-unbound", "reviewed-head:string"],
  "dispositions repair": ["disposition-log:string", "reason:string"],
  "checkpoint cosign": ["position:number"],
  "authorize": [
    "actor:string", "action:string", "resource:string", "amount:string", "counterparty:string", "terms:string",
    "metric:string", "record-refusal", "session:string:identifier", "session-key:string", "allow-unpinned", "no-witness",
    "reason:string", "disposition-log:string",
  ],
  "duty activate": [
    "duty:string:required:identifier", "incident:string", "incident-digest:string", "attester-role:string:required:identifier",
    "authority:string:required:identifier", "session:string:required:identifier", "session-key:string:required",
  ],
  "duty dispose": [
    "duty:string:required:identifier", "disposition:string:required", "report:string", "report-digest:string",
    "checklist:string", "all-satisfied:string", "next-step:string", "attestation-authority:string:required:identifier",
    "disposition-authority:string:required:identifier", "attester-session:string:identifier", "attester-key:string",
    "session:string:required:identifier", "session-key:string:required",
  ],
  "duty contest": [
    "duty:string:required:identifier", "target:string:required:identifier", "reason:string:required", "report:string",
    "report-digest:string", "attestation-authority:string:required:identifier",
    "disposition-authority:string:required:identifier", "attester-session:string:identifier", "attester-key:string",
    "session:string:required:identifier", "session-key:string:required",
  ],
  "quarantine rotation-batch": [],
  "repair rotation-batch": [],
});

/** The options of a write route's command, for the parser (help text is not needed), or undefined for any other command. */
export function writeRouteOptions(command: string): readonly OptionSpec[] | undefined {
  if (!Object.hasOwn(ROUTE_OPTIONS, command)) return undefined;
  return ROUTE_OPTIONS[command]!.map((text): OptionSpec => {
    const [name, ...rest] = text.split(":");
    const kind: OptionKind = rest[0] === "string" || rest[0] === "number" || rest[0] === "list" ? rest[0] : "boolean";
    return Object.freeze({ name: name!, kind, help: "", ...(rest.includes("required") ? { required: true } : {}), ...(rest.includes("identifier") ? { identifier: true } : {}) });
  });
}
