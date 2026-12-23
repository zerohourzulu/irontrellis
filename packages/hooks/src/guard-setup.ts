/** MR-539 addendum 05. Metadata only. These names do not establish whether
 * a signer is present and do not change the deciding hook's inventory. */
import { isAbsolute } from "node:path";

export function recordNames(history: string, policy: string | undefined): string[] {
  const names = ["", ".pin", ".witness.json", ".owner-key.pending.json", ".owner-next-key.pending.json",
    ".rotation.pending.json", ".connector.json", ".head", ".anchors"].map(suffix => history + suffix);
  if (policy && isAbsolute(policy)) names.push(policy);
  return names;
}

type Identity = Readonly<{ dev: bigint; ino: bigint }>;
export const fileIdentity = (st: Identity): string => st.dev + ":" + st.ino;

/** No directory walk over session keys. When a session folder exists,
 * an extra link on its device leaves the source uncertain. Only a decline
 * label is affected. The ordinary hook still runs all its own checks. */
export function separateFromSessions(file: Identity & { nlink: bigint }, parent: Identity, sessions: Identity): boolean {
  if (fileIdentity(parent) === fileIdentity(sessions)) return false;
  return file.dev !== sessions.dev || file.nlink === 1n;
}

export function matchesSetup(expected: string, opened: Identity & { size: bigint }, settings: boolean): boolean {
  return fileIdentity(opened) === expected && (!settings || opened.size <= 4_194_304n);
}
