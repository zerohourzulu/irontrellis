// The host settings this release's install writes for a project, from the planner install itself uses (macOS and Linux). It only
// builds text: nothing in the account's home is read or written.
import { join } from "node:path";
import { planAccountSettings } from "../../../hooks/dist/setup.js";
import { claudeCode } from "../../../hooks/dist/protocols/index.js";

export function plannedClaudeSettings({ home, project, history, node, launcher }) {
  return planAccountSettings(claudeCode, home, {
    host: "claude-code", route: "hook", scope: "project", token: "1.project",
    project: { path: project, identity: "1:2", config: { path: join(project, "irontrellis-hook.json"), sha256: "0".repeat(64) } },
    defaults: null, runtime: node, runtimeIdentity: "1:3", launcher: { path: launcher, sha256: "1".repeat(64) }, pluginPin: null,
    selectors: { capture: { CLAUDE_CONFIG_DIR: null, CODEX_HOME: null }, history, historyId: "0".repeat(64),
      stateHome: join(home, ".irontrellis"), failOpen: false, witnessPolicy: null, ownerReference: null, nextReference: null, retiredReferences: [] },
  }, [], undefined).intended;
}
