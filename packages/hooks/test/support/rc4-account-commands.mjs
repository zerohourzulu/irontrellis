// TEST ONLY (MR-586 A1, Coordinator ruling 20 Dec 2026, L1(b) as a class). The exact texts of 1.0.0-rc.4 for the rc.3 commands
// that Linux and macOS no longer run. On those two systems (src/argv.ts accountPlatform, read from the HOST when the module
// loads, so a platform forced inside a test does not change it) "install" needs an explicit scope, "choose <n>" and
// "choose --decline" write nothing, "choose --status" prints the recorded account state, and the statusline says what the
// account record lets it say. A test written for the rc.3 commands states here, word for word, what the command answers
// now, and keeps its rc.3 body for Windows, where the rc.3 commands still run.
import assert from "node:assert/strict";

/** Linux or macOS, as the product decides it: by the host, at load. */
export const ACCOUNT_HOST = process.platform === "darwin" || process.platform === "linux";

/** install without --scope (src/argv.ts): the first line of standard error; the usage lines follow. Exit 1. */
export const INSTALL_NEEDS_SCOPE = "irontrellis-hook: usage error: install requires --scope project or --scope user. No settings were changed. See irontrellis-hook --help.";
/** install --command (an rc.3 option): the first line of standard error; the usage lines follow. Exit 1. */
export const INSTALL_UNKNOWN_COMMAND_OPTION = "irontrellis-hook: usage error: unknown option --command. No settings were changed. See irontrellis-hook --help.";
/** The four usage lines printed after an install usage error. */
export const INSTALL_USAGE = [
  "irontrellis-hook install <agent> [--plugin] --scope project --dir <project> [--fail-open|--no-fail-open [--record-only]] [--dry-run|--write] [--json]",
  "irontrellis-hook install <agent> [--plugin] --scope user --account-policy <file> [--fail-open|--no-fail-open [--record-only]] [--dry-run|--write] [--json]",
  "irontrellis-hook install <agent> --remove [--plugin|--client] --scope project --dir <absolute-path> [--dry-run|--write] [--json]",
  "irontrellis-hook install <agent> --remove [--plugin|--client] --scope user --account-policy <absolute-file> [--dry-run|--write] [--json]",
].join("\n") + "\n";
/** choose 1, choose 3, choose --decline: the whole standard error. Exit 1, nothing on standard output, nothing written. */
export const CHOICE_REFUSED = "No pin or choice was written. Use irontrellis-hook install claude-code --plugin with an explicit scope in your own terminal. Use choose --status to inspect the recorded scope.\n";
/** choose 2 (it used to run init): the whole standard error. Exit 1, nothing on standard output, nothing written. */
export const CHOICE_2_REFUSED = "No pin or choice was written. Prepare a new project with irontrellis-hook init if needed. Use irontrellis-hook install claude-code --plugin with an explicit scope in your own terminal. Use choose --status to inspect the recorded scope.\n";
/** statusline when no account record admits the project: the whole standard output. Exit 0. */
export const STATUSLINE_UNVERIFIED = "IronTrellis: installation unverified\n";
/**
 * choose --status when no account record admits the project: the whole standard output. `files` is "unverified" when the
 * account cannot be read (a process under the test condition with no account home bound) and "no matching record" when it can
 * be read, or is absent, and holds no record for the project; `plugin` when the plugin is enabled in the project's settings.
 */
export const chooseStatus = ({ files, plugin = false }) => "Legacy preference: none\nRecorded route: none verified\nInstallation files: " + files +
  "\nHost activation was not checked.\nirontrellis-hook install claude-code " + (plugin ? "--plugin " : "") + "--scope project --dir <project>\n";

/** An install usage refusal: exit 1, nothing on standard output, the sentence and then the four usage lines, word for word. */
export function assertInstallUsage(r, sentence, what) {
  const code = r.code ?? r.status, stdout = r.stdout ?? r.out, stderr = r.stderr ?? r.err;
  assert.equal(code, 1, what + ": exit 1: " + stdout + stderr);
  assert.equal(stderr, sentence + "\n" + INSTALL_USAGE, what + ": the usage error, word for word");
  assert.equal(stdout, "", what + ": nothing on standard output");
}
/** A refused choice: exit 1, nothing on standard output, the whole sentence. */
export function assertChoiceRefused(r, text, what) {
  const code = r.code ?? r.status, stdout = r.stdout ?? r.out, stderr = r.stderr ?? r.err;
  assert.equal(code, 1, what + ": exit 1: " + stdout + stderr);
  assert.equal(stderr, text, what + ": no pin or choice was written, word for word");
  assert.equal(stdout, "", what + ": nothing on standard output");
}
