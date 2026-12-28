import { openHistoryStore, openLocalOwner, type AuthorizationDomain, type HistoryHead } from "@ramex-labs/irontrellis";
import { GatewayError, check, codeOf, exact } from "./data.ts";
import { refuseOpsHeap } from "./operations-heap.ts";

export type RevocationRequest = Readonly<{
  historyFile: string; authority: string;
  /** Owner profile; derived from the history when absent (genesis domain, PRINCIPAL_CREATED, the recorded controller). */
  domain?: AuthorizationDomain; owner?: string; controller?: string;
  now?: () => number;
}>;
export type RevocationResult = Readonly<{
  status: "AUTHORITY_REVOKED" | "ALREADY_REVOKED"; authorityId: string; eventId?: string; head: HistoryHead; historyChanged: boolean; authorityChanged: boolean;
  /** ALREADY_REVOKED only: the pin's owner attestation does not reach the revocation yet, so a copy cut back before it still verifies. */
  nextStep?: string;
  /** Whether a grant of this id still decides any current permission: never, once revoked. */
  followsRestart: false;
}>;
/** Revoke one recorded authority (grant, delegation or prohibition) as the owner. Control writes are always admitted, whatever the capacity. */

export async function revokeAuthority(request: RevocationRequest): Promise<RevocationResult> {
  const r = exact(request, ["historyFile", "authority"], ["domain", "owner", "controller", "now"]) as RevocationRequest;
  check(typeof r.historyFile === "string" && typeof r.authority === "string" && r.authority.length > 0);
  refuseOpsHeap(r.historyFile, "irontrellis-mcp-ops revoke");
  const reader = openHistoryStore(r.historyFile);
  // A witness policy with requireOnOpen: the history is confirmed with the remote witnesses before it is read (the owner write asks them anyway).
  if (reader.witnessStatus()?.checkRequired === true) await reader.checkWitnesses();
  const state = reader.state();
  const principal = state.events[1];
  check(principal?.type === "PRINCIPAL_CREATED", "PROFILE_MISMATCH", "the history does not begin with its owner");
  // RSO-3: both answers below come from the state the first open holds; neither needs the owner open that follows.
  const authority = state.authorities.get(r.authority);
  check(authority !== undefined, "UNKNOWN_AUTHORITY");
  if (authority.revocationEventId !== undefined) {
    const attested = (reader.pinnedHead()?.attestation?.head.position ?? -1) >= (authority.revocationEventPosition ?? 0);
    return Object.freeze({ status: "ALREADY_REVOKED", authorityId: r.authority, eventId: authority.revocationEventId, head: state.head, historyChanged: false, authorityChanged: false, followsRestart: false,
      ...(attested ? {} : { nextStep: "The revocation is recorded, but the pin does not attest it yet: a copy cut back before it still verifies. Run irontrellis repin once the owner's signer works." }) });
  }
  const recordedController = state.events.find((e: import("@ramex-labs/irontrellis").CanonicalEvent) => e.type === "AGENT_CREATED" || e.type === "RUNTIME_SESSION_ADMITTED")?.data.controllerId;
  const owner = openLocalOwner({
    historyFile: r.historyFile, domain: r.domain ?? state.genesis.domain, owner: r.owner ?? (principal.data.principalId as string),
    controller: r.controller ?? (typeof recordedController === "string" ? recordedController : (principal.data.principalId as string)), now: r.now ?? Date.now,
    // The file's own format is named (the core opens older formats read only without it, SPEC §16.1).
    format: state.format,
  });
  const written = await owner.revoke(r.authority);
  // The revocation is durable once revoke() returns. A short-lived operator process then settles what the write still owes,
  // as the irontrellis CLI's write() does: flush() reports the pin attestation of an asynchronous signer (ssh-agent, a
  // command, a KMS) and submits the head statement to the remote witnesses (best effort; rollback or split-view evidence is an
  // error). A failed attestation (SIGNER_FAILED, KEY_UNAVAILABLE) leaves the revocation in the unattested tail, where a copy
  // cut back to the last attested head still verifies (SECURITY.md §3), so the operator is told WRITTEN_UNATTESTED
  // (irontrellis-mcp-ops exits 4, the CLI's code), never AUTHORITY_REVOKED (KNOWN-ISSUES 94).
  try { await owner.flush(); } catch (error) {
    const code = codeOf(error);
    if (code === "SIGNER_FAILED" || code === "KEY_UNAVAILABLE") {
      throw new GatewayError("WRITTEN_UNATTESTED", true, `the revocation of ${r.authority} IS recorded (event ${written.eventId}), but its pin attestation failed (${code}); the pin keeps its earlier head until \`irontrellis repin\` succeeds`);
    }
    // H3 (FABLE-REVIEW-01, MR-212): rollback or split-view evidence found by the flush comes AFTER the durable revocation, so
    // it is the recorded form with the finding as its reason (COMMITTED_WITH_FINDING, exit 4, as the help text promises), as
    // the attestation failure above is: never a refusal, whose effect would read "Nothing was revoked.".
    if (code === "ROLLBACK_DETECTED") throw new GatewayError("COMMITTED_WITH_FINDING", true, `the revocation of ${r.authority} IS recorded (event ${written.eventId}); a check after it found rollback evidence (ROLLBACK_DETECTED): do not revoke again, run \`irontrellis verify\` and treat it as a security event`, "ROLLBACK_DETECTED");
    if (code === "WITNESS_SPLIT_VIEW") throw new GatewayError("COMMITTED_WITH_FINDING", true, `the revocation of ${r.authority} IS recorded (event ${written.eventId}); a check after it found a witness split view (WITNESS_SPLIT_VIEW): do not revoke again, run \`irontrellis witness status\` and treat it as a security event`, "WITNESS_SPLIT_VIEW");
  }
  return Object.freeze({ status: "AUTHORITY_REVOKED", authorityId: r.authority, eventId: written.eventId, head: written.head, historyChanged: true, authorityChanged: true, followsRestart: false });
}
