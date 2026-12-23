// Checkout-only setup for a fresh, disposable direct project. No operator
// confirmation is synthesized and no preexisting file may be rewritten.
import { ACCOUNT_START, SEAMS_LIVE } from "#test-seams";
import { lstatSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, sep } from "node:path";
import { openHistoryStore, parseStrictJson } from "@ramex-labs/irontrellis";
import { accountLocation, accountDirectoryIdentity, readAccount, readPolicySource, readBoundFile,
  observedClaudeEntry, readApprovedPolicy } from "../../dist/guard-account-reader.js";
import { ACCOUNT_LIMIT, CAPTURE_NAMES, PROJECT_CONFIG_NAME, accountDigest, entryToken, previewAccount } from "../../dist/guard-account.js";
import { approvedHookConfig, approvedPolicy, signerReferences } from "../../dist/guard-account-policy.js";
import { recordedSettingsMatch } from "../../dist/guard-account-host.js";
import { validateConfig } from "../../dist/config.js";
import { PROTOCOLS } from "../../dist/protocols/index.js";
import { OWN_LAUNCHER, claudeEntryScript } from "../../dist/protect.js";
import { planAccountSettings } from "../../dist/setup.js";

function requireTest(ok) {
  if (!ok) throw new Error("Expected a fresh project and a bound checkout test account.");
}
function identity(path) {
  const st = lstatSync(path, { bigint: true });
  return st.dev + ":" + st.ino;
}
function createFile(path, data, mode = 0o600) {
  writeFileSync(path, data, { flag: "wx", mode });
}

// MR-586 addendum 9 (a): `failOpen` records fail-open in the account, as "install --fail-open" does in the operator's own
// terminal (only the account's value takes effect: guard-account-policy.ts approvedHookConfig); without it a project file
// that asks for failOpen is refused here, as before. `hostFolder`: the host's settings folder may exist already (a test
// that wrote other files there); the settings file itself is still created exclusively. `stateHome`: <home>/.irontrellis may
// exist already (an init that kept state there); the guard folder inside it is still created exclusively, and the existing
// part is verified by the product's own chain check first. `captured`: values the install captures from the operator's
// environment (guard-account.ts CAPTURE_NAMES, CODEX_HOME for one), recorded as given; the product validates the record.
export function publish({ directory, home }, project, host, { failOpen = false, hostFolder = false, stateHome = false, captured = {} } = {}) {
  requireTest(typeof failOpen === "boolean" && typeof hostFolder === "boolean" && typeof stateHome === "boolean" &&
    Object.entries(captured).every(([key, value]) => CAPTURE_NAMES.includes(key) && typeof value === "string"));
  requireTest(SEAMS_LIVE && home && ACCOUNT_START?.home() === home && dirname(home) === directory);
  const loc = accountLocation();
  requireTest(loc.home === home && project !== home && dirname(project) === directory &&
    realpathSync.native(project) === project && lstatSync(project).isDirectory() &&
    lstatSync(project).uid === loc.uid && Object.hasOwn(PROTOCOLS, host));
  accountDirectoryIdentity("home");
  const path = join(project, PROJECT_CONFIG_NAME);
  const text = readPolicySource(path, "project");
  const config = validateConfig(parseStrictJson(text), path);
  const history = config.history;
  requireTest((!config.protocol || config.protocol === host) && (failOpen || !config.failOpen) &&
    history.startsWith(directory + sep) && realpathSync.native(history) === history && lstatSync(history).isFile());
  const historyId = openHistoryStore(history, { inspect: true, witness: false }).state().eventHistoryHashes[0];
  requireTest(historyId && (!config.historyId || config.historyId === historyId));
  const runtime = realpathSync.native(process.execPath);
  const capture = Object.fromEntries(CAPTURE_NAMES.map(key => [key, captured[key] ?? null]));
  const proposal = {
    host, route: "hook", scope: "project", token: entryToken("project"),
    project: { path: project, identity: identity(project), config: { path, sha256: accountDigest(text) } },
    defaults: null, runtime, runtimeIdentity: identity(runtime),
    launcher: { path: OWN_LAUNCHER, sha256: accountDigest(readBoundFile(OWN_LAUNCHER, undefined, 1_048_576)) },
    pluginPin: null,
    // The state home the product would record (src/guard-account-publish.ts:264): a captured IRONTRELLIS_HOME, else <home>/.irontrellis.
    selectors: { capture, history, historyId, stateHome: captured.IRONTRELLIS_HOME ?? join(home, ".irontrellis"),
      failOpen, witnessPolicy: approvedPolicy(capture.IRONTRELLIS_WITNESS_POLICY), ...signerReferences(history, loc.uid) },
  };
  const protocol = PROTOCOLS[host];
  const plan = planAccountSettings(protocol, home, proposal, [], undefined);
  requireTest(dirname(dirname(plan.file)) === project && Buffer.byteLength(plan.intended) <= ACCOUNT_LIMIT);
  const { route, scope, token, defaults, runtimeIdentity, launcher, pluginPin, selectors } = proposal;
  const row = { host, route, scope, token, project: proposal.project, defaults, settings: plan.file,
    entriesDigest: plan.entriesDigest, runtime, runtimeIdentity, launcher, pluginPin, selectors };
  const image = previewAccount(undefined, loc.uid, home, row);
  approvedHookConfig(row, text);
  if (!stateHome || lstatSync(dirname(loc.directory), { throwIfNoEntry: false }) === undefined) mkdirSync(dirname(loc.directory), { mode: 0o700 });
  accountDirectoryIdentity("parent");
  mkdirSync(loc.directory, { mode: 0o700 });
  accountDirectoryIdentity("guard");
  const folder = dirname(plan.file);
  if (!hostFolder || lstatSync(folder, { throwIfNoEntry: false }) === undefined) mkdirSync(folder, { mode: 0o700 });
  requireTest(lstatSync(folder).isDirectory() && lstatSync(folder).uid === loc.uid && realpathSync.native(folder) === folder);
  createFile(plan.file, plan.intended);
  if (host === "claude-code") {
    createFile(loc.claudeEntry, claudeEntryScript(), 0o700);
    observedClaudeEntry();
  }
  requireTest(recordedSettingsMatch(protocol, home, row, readBoundFile(plan.file, loc.uid, ACCOUNT_LIMIT)));
  createFile(loc.document, image.document);
  const saved = readAccount();
  requireTest(JSON.stringify(saved) === JSON.stringify(image.account));
  approvedHookConfig(saved.entries[0], readApprovedPolicy(saved.entries[0]));
  return saved;
}
