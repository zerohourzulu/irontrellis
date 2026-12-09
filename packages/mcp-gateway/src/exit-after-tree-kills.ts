import { treeKillOutcomes } from "@ramex-labs/irontrellis/internal-memory/gateway";

/**
 * MR-417 (gate69 row 44): ends the gateway process with `code`. On Windows it first waits for any command signer's tree kill
 * still waiting on taskkill (at most its 2,000 ms bound): process.exit would end taskkill with the gateway, and the signer's
 * grandchild could survive. Elsewhere it exits at once, as before.
 */
export function exitAfterTreeKills(code: number): void {
  if (process.platform !== "win32") process.exit(code);
  // MR-476 D (founder 2A: a standard user may not stop a signer's tree; the gateway is truthful about it): each tree kill that was
  // pending and is not confirmed (its tree not stopped, or the signer's end not seen) is said on stderr before the exit, in the
  // refusal's own words with its next step; never "stopped". The exit code is unchanged.
  treeKillOutcomes().then((outcomes) => {
    const lines = outcomes.filter((o) => !o.stopped).map((o) => `irontrellis-mcp-gateway: when the gateway stopped, a command signer (the one the key reference names${o.signerPid === undefined ? "" : `, pid ${o.signerPid}`}) was being stopped: ${o.note ?? "its end was not confirmed"}.\n`);
    if (lines.length === 0) { process.exit(code); return; }
    process.stderr.write(lines.join(""), () => process.exit(code));
  }, () => process.exit(code));
}

/**
 * The gateway's stop: closes the gateway, then ends the process with `code` through exitAfterTreeKills. A close that fails (or
 * throws) is caught here: the exit code stays `code`, as when the exit followed the close at once, and on Windows the exit still
 * waits for the pending tree kills. Left uncaught, the failed close would end the process first, with code 1, while a tree
 * kill was still pending.
 */
export function exitAfterClose(close: () => Promise<void>, code: number): Promise<void> {
  return Promise.resolve().then(close).then(() => undefined, () => undefined).then(() => exitAfterTreeKills(code));
}
