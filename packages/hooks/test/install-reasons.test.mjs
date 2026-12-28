// The installation's preview says why it stops when the policy is for another host or its history file is missing, and a second
// removal says that nothing is recorded. An entry that is recorded but cannot be verified keeps the earlier text. Nothing is written.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { init, loadConfigFile, PROTOCOLS } from "../dist/index.js";
import { CAPTURE_NAMES } from "../dist/guard-account.js";
import { accountLocation } from "../dist/guard-account-reader.js";
import { installAccount, removeAccountEntry } from "../dist/guard-account-publish.js";
import { boundCheckoutAccount } from "./support/mac-account.mjs";
import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
import { tracked } from "./support/tmp.mjs";
const account = boundCheckoutAccount();

/** The account's folders are accepted only below folders that nobody else can write. */
function sharedAncestor(folder) {
  for (let at = folder; ; at = dirname(at)) {
    const st = lstatSync(at);
    if ((st.uid !== process.getuid?.() && st.uid !== 0) || (st.mode & 0o022) !== 0) return at;
    if (at === dirname(at)) return undefined;
  }
}
const shared = LINUX_ACCOUNT_SKIP || process.platform === "win32" ? undefined : sharedAncestor(realpathSync.native(tmpdir()));
const ROW = { skip: LINUX_ACCOUNT_SKIP || (process.platform === "win32" ? "the reviewed installation is for macOS and Linux" : shared !== undefined &&
  "the temporary folder is under " + shared + ", which others can write or own: the installation stops there. Set TMPDIR to a folder of this account alone. Skipped, not passed.") };
const refusal = (promise) => promise.then(() => assert.fail("a preview was given"), (error) => error.message);

test("a preview for another host, or without its history file, names the reason", ROW, async () => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "install-reasons-"))));
  const project = join(root, "app"), stateHome = join(root, "state"), now = Date.now;
  for (const dir of [project, stateHome]) mkdirSync(dir, { mode: 0o700 });
  await init({ protocol: PROTOCOLS["claude-code"], project, stateHome, allow: [], expiresAt: now() + 86_400_000, force: false, acceptSameUserRisk: false, now });
  // The installation refuses settings it does not know, so the runner's own variables are put aside for a preview, never for a write.
  const preview = async (host) => {
    const aside = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.startsWith("IRONTRELLIS_")));
    for (const name of Object.keys(aside)) delete process.env[name];
    try {
      assert.equal(accountLocation().home, account.home, "still the test's own account home");
      return await refusal(installAccount({ host, route: "hook", scope: "project", directory: project }, false));
    } finally { Object.assign(process.env, aside); }
  };
  assert.equal(await preview("codex"), "This policy was prepared for claude-code, not for codex. No settings were changed. Install it for claude-code, or give codex a policy of its own.");
  const { history } = loadConfigFile(join(project, "irontrellis-hook.json"));
  rmSync(history);
  assert.equal(await preview("claude-code"), "The history file that this policy names is missing: " + JSON.stringify(history) +
    ". No settings were changed. Find out where the file went and put your latest copy back, then install again.");
});

test("a second removal says that nothing is recorded; an entry that cannot be verified keeps its text", ROW, async () => {
  const loc = accountLocation(), project = join(loc.home, "app"), guard = join(loc.home, ".irontrellis", "guard");
  mkdirSync(guard, { recursive: true, mode: 0o700 });
  const entry = { host: "claude-code", route: "hook", scope: "project", token: "1.project",
    project: { path: project, identity: "1:2", config: { path: join(project, "irontrellis-hook.json"), sha256: "a".repeat(64) } }, defaults: null,
    settings: join(project, ".claude/settings.json"), entriesDigest: "c".repeat(64), runtime: "/opt/node/bin/node", runtimeIdentity: "3:4",
    launcher: { path: "/opt/pkg/bin/irontrellis-hook.mjs", sha256: "d".repeat(64) }, pluginPin: null,
    selectors: { capture: Object.fromEntries(CAPTURE_NAMES.map((name) => [name, null])), history: join(loc.home, "history.jsonl"), historyId: "0x" + "1".repeat(64),
      stateHome: join(loc.home, ".irontrellis"), failOpen: false, witnessPolicy: null, ownerReference: null, nextReference: null, retiredReferences: [] } };
  const put = (entries) => writeFileSync(loc.document, JSON.stringify({ version: "irontrellis-guard-account/1", uid: loc.uid, home: loc.home, entries }) + "\n", { mode: 0o600 });
  const remove = () => refusal(removeAccountEntry({ host: "claude-code", route: "hook", scope: "project", location: project }, false));
  put([]);
  const before = readFileSync(loc.document, "utf8");
  assert.match(await remove(), /^No installation is recorded for this host, route, scope and exact path, so there is nothing to remove\. Nothing was changed\. /);
  assert.equal(readFileSync(loc.document, "utf8"), before);
  mkdirSync(project, { mode: 0o700 }); // another directory than the recorded one, with settings that cannot be read as settings
  mkdirSync(join(project, ".claude", "settings.json"), { recursive: true, mode: 0o700 });
  const st = lstatSync(project, { bigint: true });
  put([{ ...entry, project: { ...entry.project, identity: st.dev + ":" + st.ino } }]);
  assert.match(await remove(), /^Cannot verify the recorded entry\. /);
  writeFileSync(loc.document, "{", { mode: 0o600 });
  assert.match(await remove(), /^Cannot verify the recorded entry\. /, "a record that cannot be read shows nothing");
});
