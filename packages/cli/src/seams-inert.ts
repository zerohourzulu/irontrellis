/**
 * TEST-SEAMS-01 commit 2: the CLI's test seams as published, inert. package.json "imports" maps `#test-seams` here (built:
 * `dist/seams-inert.js`) unless the process runs with `--conditions=irontrellis-test`, which maps it to
 * `test/support/seams-live.mjs`. That file is never in `files`. Everything here is frozen, empty and null-prototype.
 */

import type { Signer } from "@ramex-labs/irontrellis";

/** False here; true only in the test-only live module. */
export const SEAMS_LIVE: boolean = false;
/** verify: `afterIdentity` between the identity read and the verification, `beforeRecheck` between it and the re-check. */
export const IDENTITY: Readonly<{ afterIdentity?: () => void; beforeRecheck?: () => void }> = Object.freeze(Object.create(null));
/**
 * Override planning (the Coordinator's ruling 20261123T044914Z, the O2 controls): `afterPlan` runs in withOverrides after
 * the intents are written and before the command body; `beforeAuthoritativeOpen` in openWriter between the reader's check
 * and openLocalOwner. A test moves the history there. `anchorSigner` wraps the owner signer the anchor command loads, so a
 * test can count what it is asked to sign (the Coordinator's ruling 20261123T055453Z).
 */
export const OVERRIDE_PLAN: Readonly<{ afterPlan?: () => void | Promise<void>; beforeAuthoritativeOpen?: () => void | Promise<void>; anchorSigner?: (signer: Signer) => Signer;
  /** anchor: between the first check and the check before the disclosure is signed (Q3 a). */
  beforeDisclosure?: () => void | Promise<void>;
  /** witness remove --accept-loss: between the inspection and the recovery handle (Q2). */
  beforeRecoveryOpen?: () => void | Promise<void>;
  /** anchor: just before a ceremony's prepared request is marked superseded; a test throws here to inject a failed write of the mark. */
  beforeSupersede?: (prepared: string) => void }> = Object.freeze(Object.create(null));
/** Test-only environment switches (IRONTRELLIS_TEST_BINDING_FAULT, …_KILL, …_WRITE): read only through here. */
export const TEST_ENV: Readonly<{ envValue?: (name: string) => string | undefined }> = Object.freeze(Object.create(null));
