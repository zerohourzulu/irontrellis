/**
 * Owner-key custody: the registry of signer backends a key reference can name
 * (docs/CUSTODY.md). A reference file (`irontrellis-owner-key-ref/1`) holds no
 * secret: it names the key (its Ed25519 public key) and the backend that holds
 * it (`signer.kind`). The backend is asked for a signature over the 32-byte
 * hash IronTrellis signs; `referenceSigner` (reference.ts) verifies every
 * signature locally against the pinned public key before it is used.
 *
 * Adding a backend (`vault-transit` is built this way): implement
 * `SignerBackend` in `custody/<kind>.ts` and add it to `BUILT_IN` below, or call
 * `registerSignerBackend` from host code before loading a reference that names
 * it. `parse` validates the reference's `signer` record (no I/O), `sign`
 * returns the raw 64-byte signature and throws `EngineError` KEY_UNAVAILABLE
 * (the backend does not hold the key) or SIGNER_FAILED (anything else).
 */
import { EngineError } from "../errors.js";
import { COMMAND_BACKEND } from "./command.js";
import { SSH_AGENT_BACKEND } from "./ssh-agent.js";
import { VAULT_TRANSIT_BACKEND } from "./vault-transit.js";
export const SIGN_PURPOSES = Object.freeze([
    "control-authorization", "head-attestation", "head-statement", "next-key-proof", "rotation-seal", "cache-seal", "signer-test", "plan-commitment", "witness-disclosure", "witness-disclosure-requester", "anchor-receipt", "anchor-disclosure",
]);
const BUILT_IN = Object.freeze([SSH_AGENT_BACKEND, COMMAND_BACKEND, VAULT_TRANSIT_BACKEND]);
const backends = new Map(BUILT_IN.map((backend) => [backend.kind, backend]));
/** The backend registered for `kind`, or `undefined`. */
export function signerBackend(kind) {
    return backends.get(kind);
}
/** Every registered backend kind (built-in first). */
export function signerBackendKinds() {
    return Object.freeze([...backends.keys()]);
}
/**
 * Registers a backend for references whose `signer.kind` is `backend.kind` (host configuration; call it before loading
 * such a reference). A built-in kind cannot be replaced; registering another kind twice replaces it.
 */
export function registerSignerBackend(backend) {
    if (backend === null || typeof backend !== "object" || typeof backend.kind !== "string" || !/^[a-z][a-z0-9-]{0,31}$/.test(backend.kind) ||
        typeof backend.parse !== "function" || typeof backend.sign !== "function" || typeof backend.describe !== "function" || typeof backend.identity !== "function") {
        throw new EngineError("INVALID_INPUT", "registerSignerBackend expects { kind (lowercase, a-z0-9-), parse, describe, identity, sign }");
    }
    if (BUILT_IN.some((builtIn) => builtIn.kind === backend.kind))
        throw new EngineError("INVALID_INPUT", `signer backend ${backend.kind} is built in and cannot be replaced`);
    backends.set(backend.kind, Object.freeze({ ...backend }));
}
//# sourceMappingURL=registry.js.map