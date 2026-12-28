/** Advisory origin evidence only. The account guard never imports a
 * receipt as approval. No history, signer or project contents are read. */
import { createHash } from "node:crypto";
import { lstatSync, realpathSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

/** Derive the exact expected private receipt for the supplied bytes.
 * The caller must check the file against this description. */
export function hookInitReceipt(file: string, configDigest: string, history: string, historyId: string | null) {
  try {
    if ((process.platform !== "darwin" && process.platform !== "linux") ||
        !/^[0-9a-f]{64}$/.test(configDigest) || !historyId || !/^0x[0-9a-f]{64}$/.test(historyId) ||
        !isAbsolute(file) || !isAbsolute(history) || resolve(history) !== history) return;
    const project = dirname(file), directory = dirname(history);
    const original = file === join(project, "irontrellis-hook.json");
    if (!original && !["claude-code", "codex", "cursor"].some(host => file === join(project, `irontrellis-hook.${host}.json`))) return;
    if (realpathSync.native(project) !== project ||
        realpathSync.native(directory) !== directory) return;
    const offset = relative(project, directory);
    if (offset !== ".." && !offset.startsWith(".." + sep)) return;
    const { uid, homedir } = userInfo();
    if (uid < 0 || uid !== process.getuid?.() || uid !== process.geteuid?.() || !isAbsolute(homedir)) return;
    const root = lstatSync(project, { bigint: true }), state = lstatSync(directory, { bigint: true });
    if (!root.isDirectory() || root.ino <= 0n || !state.isDirectory() || state.ino <= 0n ||
        state.uid !== BigInt(uid) || (state.mode & 0o7777n) !== 0o700n) return;
    // The digest includes both physical folders. Keep account names,
    // history paths and project details out of the receipt itself.
    const version = "irontrellis-hook-init/1";
    const subject = JSON.stringify([version, uid, homedir, project, String(root.dev), String(root.ino),
      configDigest, history, historyId, String(state.dev), String(state.ino), ...(original ? [] : [file])]);
    const hash = createHash("sha256").update(subject).digest("hex");
    return { uid, directory, path: join(directory, ".irontrellis-init-" + hash + ".json"),
      text: JSON.stringify({ version, hash }) + "\n" };
  } catch { return; }
}
