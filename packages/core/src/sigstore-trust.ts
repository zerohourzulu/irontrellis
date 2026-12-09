/**
 * The public Sigstore Rekor v2 logs, resolved from pinned TUF documents (Rekor part c).
 *
 * `sigstore-trust-data.ts` is generated from `conformance/sigstore-trust/` (production and staging `trusted_root.json`
 * and `signing_config_rekor_v2.v0.2.json`, each checked against the targets metadata that names it). Nothing here is a
 * hand-written URL or key: the log to write to is the signing config's Rekor v2 URL valid at the time asked, and its key
 * is the trusted root's log with that base URL whose validity covers the same time. A receipt from any Rekor v2 log in
 * the trusted root still verifies (`sigstoreRekorLogs`), so a shard rotation never strands earlier anchors. When
 * Sigstore rotates shards beyond these documents, the documents are refreshed (README there) and the data regenerated.
 */
import { EngineError } from "./errors.ts";
import { rekorLogKey, type RekorLogKey } from "./rekor.ts";
import { SIGSTORE_TRUST_DATA } from "./sigstore-trust-data.ts";

export type SigstoreEnvironment = "production" | "staging";
export const SIGSTORE_ENVIRONMENTS: readonly SigstoreEnvironment[] = Object.freeze(["production", "staging"]);

export type SigstoreRekorLog = Readonly<{
  environment: SigstoreEnvironment;
  /** The log's base URL (entries are posted to `${url}/api/v2/log/entries`). */
  url: string;
  /** The pinned key; its origin is the URL's host, as Rekor v2 names its checkpoints. */
  log: RekorLogKey;
  validFrom: string | null;
  validUntil: string | null;
}>;

/** Where the pins come from: the TUF targets metadata and the documents' hashes. */
export type SigstoreTrustSource = Readonly<{
  environment: SigstoreEnvironment; targetsUrl: string; targetsVersion: number; targetsSha256: string; trustedRootSha256: string; signingConfigSha256: string;
}>;
export const sigstoreTrustSource = (environment: SigstoreEnvironment): SigstoreTrustSource => {
  const d = SIGSTORE_TRUST_DATA[environment];
  return Object.freeze({ environment, targetsUrl: d.targetsUrl, targetsVersion: d.targetsVersion, targetsSha256: d.targetsSha256, trustedRootSha256: d.trustedRootSha256, signingConfigSha256: d.signingConfigSha256 });
};

const within = (at: number, from: string | null, until: string | null): boolean =>
  (from === null || Date.parse(from) <= at) && (until === null || at < Date.parse(until));

const toLog = (environment: SigstoreEnvironment, t: (typeof SIGSTORE_TRUST_DATA)[SigstoreEnvironment]["tlogs"][number]): SigstoreRekorLog =>
  Object.freeze({
    environment, url: t.baseUrl, log: rekorLogKey(new URL(t.baseUrl).host, Buffer.from(t.publicKey, "base64")), validFrom: t.validFrom, validUntil: t.validUntil,
  });

/**
 * Every Rekor v2 log the trusted root lists (the Ed25519 ones: Rekor v1 logs use ECDSA P-256), current or retired: a
 * receipt from any of them verifies, whichever shard was current when it was written.
 */
export function sigstoreRekorLogs(environment: SigstoreEnvironment): readonly SigstoreRekorLog[] {
  return Object.freeze(SIGSTORE_TRUST_DATA[environment].tlogs.filter((t) => t.keyDetails === "PKIX_ED25519").map((t) => toLog(environment, t)));
}

/**
 * The log to write to at `at` (ms since the epoch): the signing config's Rekor v2 URL valid then (the latest start if
 * several are), with the trusted root's key for that URL valid then. Throws when the documents name none.
 */
export function sigstoreRekorWriteLog(environment: SigstoreEnvironment, at: number = Date.now()): SigstoreRekorLog {
  const d = SIGSTORE_TRUST_DATA[environment];
  const urls = d.rekorUrls.filter((u) => u.majorApiVersion === 2 && within(at, u.validFrom, u.validUntil))
    .sort((a, b) => Date.parse(b.validFrom ?? "1970-01-01T00:00:00Z") - Date.parse(a.validFrom ?? "1970-01-01T00:00:00Z"));
  const url = urls[0]?.url;
  if (url === undefined) throw new EngineError("INVALID_INPUT", `the pinned Sigstore ${environment} signing config (targets v${d.targetsVersion}) names no Rekor v2 log valid at ${new Date(at).toISOString()}`);
  const tlog = d.tlogs.find((t) => t.baseUrl === url && t.keyDetails === "PKIX_ED25519" && within(at, t.validFrom, t.validUntil));
  if (tlog === undefined) throw new EngineError("INVALID_INPUT", `the pinned Sigstore ${environment} trusted root (targets v${d.targetsVersion}) has no key for ${url} valid at ${new Date(at).toISOString()}`);
  return toLog(environment, tlog);
}

/** Rekor part (f): a pinned RFC 3161 authority (its chain leaf first, DER) and where it is asked. */
export type SigstoreTimestampAuthority = Readonly<{ environment: SigstoreEnvironment; url: string; chain: readonly Buffer[]; validFrom: string | null; validUntil: string | null }>;
const toTsa = (environment: SigstoreEnvironment, a: (typeof SIGSTORE_TRUST_DATA)[SigstoreEnvironment]["timestampAuthorities"][number]): SigstoreTimestampAuthority =>
  Object.freeze({ environment, url: a.uri, chain: Object.freeze(a.chain.map((c) => Buffer.from(c, "base64"))), validFrom: a.validFrom, validUntil: a.validUntil });
/** Every timestamp authority of the trusted root: a token from any of them, in its validity, verifies. */
export function sigstoreTimestampAuthorities(environment: SigstoreEnvironment): readonly SigstoreTimestampAuthority[] {
  return Object.freeze(SIGSTORE_TRUST_DATA[environment].timestampAuthorities.map((a) => toTsa(environment, a)));
}
/** The TSA to ask at `at`: the signing config's TSA URL valid then (RFC 3161, API v1), and the authorities it may sign as. */
export function sigstoreTimestampAuthority(environment: SigstoreEnvironment, at: number = Date.now()): Readonly<{ url: string; authorities: readonly SigstoreTimestampAuthority[] }> {
  const d = SIGSTORE_TRUST_DATA[environment];
  const url = d.tsaUrls.filter((u) => within(at, u.validFrom, u.validUntil)).sort((a, b) => Date.parse(b.validFrom ?? "1970-01-01T00:00:00Z") - Date.parse(a.validFrom ?? "1970-01-01T00:00:00Z"))[0]?.url;
  if (url === undefined) throw new EngineError("INVALID_INPUT", `the pinned Sigstore ${environment} signing config (targets v${d.targetsVersion}) names no timestamp authority valid at ${new Date(at).toISOString()}`);
  const authorities = sigstoreTimestampAuthorities(environment).filter((a) => a.url === url && within(at, a.validFrom, a.validUntil));
  if (authorities.length === 0) throw new EngineError("INVALID_INPUT", `the pinned Sigstore ${environment} trusted root has no certificate chain for ${url} valid at ${new Date(at).toISOString()}`);
  return Object.freeze({ url, authorities: Object.freeze(authorities) });
}
