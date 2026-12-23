// Expected public syntax. Keep it independent of the parser and its help renderer.
import assert from "node:assert/strict";

export const scoped = process.platform === "darwin" || process.platform === "linux";
const options = " [--fail-open|--no-fail-open [--record-only]] [--dry-run|--write] [--json]";
const installLines = [
  "irontrellis-hook install <agent> [--plugin] --scope project --dir <project>" + options,
  "irontrellis-hook install <agent> [--plugin] --scope user --account-policy <file>" + options,
  "irontrellis-hook install <agent> --remove [--plugin|--client] --scope project --dir <absolute-path> [--dry-run|--write] [--json]",
  "irontrellis-hook install <agent> --remove [--plugin|--client] --scope user --account-policy <absolute-file> [--dry-run|--write] [--json]",
];

export function assertUsage(command, stderr) {
  const [message, ...remaining] = Buffer.concat(stderr).toString().split("\n");
  assert.match(message, /^irontrellis-hook: usage error: .+\. No settings were changed\. See irontrellis-hook --help\.$/);
  assert.deepEqual(remaining, scoped && command === "install" ? [...installLines, ""] : [""]);
}
