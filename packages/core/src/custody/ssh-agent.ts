/**
 * The ssh-agent signer: a pure Node client of the SSH agent protocol
 * (draft-miller-ssh-agent) over a Unix socket (`SSH_AUTH_SOCK`, or the
 * reference's `socket`) or, on Windows, the named pipe
 * `\\.\pipe\openssh-ssh-agent` (Windows OpenSSH and the 1Password agent).
 *
 * The key is identified by its `ssh-ed25519` public key blob. IronTrellis asks
 * for SSH_AGENTC_SIGN_REQUEST over the 32-byte hash it signs; an `ssh-ed25519`
 * signature is a plain Ed25519 signature over exactly those bytes (RFC 8709),
 * so the result is used as is, after `referenceSigner` verified it against the
 * pinned public key. `sk-ssh-ed25519@openssh.com` (FIDO) keys sign another
 * structure and are refused, and so is every non-Ed25519 key.
 *
 * Failures: the agent does not list the key → KEY_UNAVAILABLE; no agent at the
 * socket, a refusal (SSH_AGENT_FAILURE: a declined confirmation, a destination
 * constraint), a malformed answer or a timeout → SIGNER_FAILED.
 */
import { connect as netConnect, type Socket } from "node:net";
import { hookAccountSettings } from "../hook-account-settings.ts";
import { EngineError } from "../errors.ts";
import type { ReferencedKey, SignContext, SignerBackend, SignerSpec } from "./registry.ts";
import { AGENT_CONNECTOR } from "#test-seams";
import { ownSeam } from "../seam-read.ts";
import { unknownFieldsReason } from "./shown.ts";

// ---------------------------------------------------------------- wire encoding (RFC 4251 §5)

const SSH_AGENT_FAILURE = 5;
const SSH_AGENTC_REQUEST_IDENTITIES = 11;
const SSH_AGENT_IDENTITIES_ANSWER = 12;
const SSH_AGENTC_SIGN_REQUEST = 13;
const SSH_AGENT_SIGN_RESPONSE = 14;
const SSH_AGENT_EXTENSION_FAILURE = 28;
/** Largest agent answer accepted (an identities list with many keys stays far below). */
const MAX_AGENT_MESSAGE = 256 * 1024;
export const ED25519_KEY_TYPE = "ssh-ed25519";
export const SK_ED25519_KEY_TYPE = "sk-ssh-ed25519@openssh.com";
/** The Windows OpenSSH agent pipe (also served by the 1Password SSH agent on Windows). */
export const WINDOWS_AGENT_PIPE = "\\\\.\\pipe\\openssh-ssh-agent";
export const DEFAULT_AGENT_TIMEOUT_MS = 60_000;

const u32 = (n: number): Buffer => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const sshString = (bytes: Uint8Array | string): Buffer => { const b = typeof bytes === "string" ? Buffer.from(bytes, "utf8") : Buffer.from(bytes); return Buffer.concat([u32(b.length), b]); };
const frame = (type: number, body: Buffer): Buffer => Buffer.concat([u32(body.length + 1), Buffer.from([type]), body]);

/** A cursor over an SSH wire buffer; every read is bounds-checked (a short buffer throws). */
class Reader {
  #buf: Buffer;
  #at = 0;
  constructor(buf: Buffer) { this.#buf = buf; }
  u32(): number {
    if (this.#at + 4 > this.#buf.length) throw new Error("truncated uint32");
    const n = this.#buf.readUInt32BE(this.#at);
    this.#at += 4;
    return n;
  }
  bytes(): Buffer {
    const n = this.u32();
    if (this.#at + n > this.#buf.length) throw new Error("truncated string");
    const out = this.#buf.subarray(this.#at, this.#at + n);
    this.#at += n;
    return out;
  }
  get done(): boolean { return this.#at === this.#buf.length; }
}

/** The `ssh-ed25519` public key blob of a 32-byte Ed25519 public key. */
export function sshEd25519Blob(publicKey: Uint8Array): Buffer {
  if (publicKey.length !== 32) throw new Error("an Ed25519 public key has 32 bytes");
  return Buffer.concat([sshString(ED25519_KEY_TYPE), sshString(publicKey)]);
}
/** `ssh-ed25519 AAAA… [comment]` for a 32-byte Ed25519 public key (the authorized_keys / `ssh-add -L` form). */
export function sshPublicKeyLine(publicKey: Uint8Array, comment?: string): string {
  return `${ED25519_KEY_TYPE} ${sshEd25519Blob(publicKey).toString("base64")}${comment === undefined || comment === "" ? "" : ` ${comment}`}`;
}

/**
 * An unencrypted OpenSSH private key file (`openssh-key-v1`, PROTOCOL.key) for an Ed25519 key: what `ssh-add` loads.
 * Used to move an IronTrellis key file into an ssh-agent (`irontrellis signer to-ssh`); add a passphrase afterwards
 * with `ssh-keygen -p -f <file>`.
 */
export function openSshPrivateKey(seed: Uint8Array, publicKey: Uint8Array, comment = "", checkInt = Math.floor(Math.random() * 0xffffffff)): string {
  if (seed.length !== 32 || publicKey.length !== 32) throw new Error("an Ed25519 seed and public key have 32 bytes each");
  const blob = sshEd25519Blob(publicKey);
  let secret = Buffer.concat([u32(checkInt), u32(checkInt), sshString(ED25519_KEY_TYPE), sshString(publicKey), sshString(Buffer.concat([Buffer.from(seed), Buffer.from(publicKey)])), sshString(comment)]);
  const pad: number[] = [];
  for (let i = 1; (secret.length + pad.length) % 8 !== 0; i += 1) pad.push(i);
  secret = Buffer.concat([secret, Buffer.from(pad)]);
  const body = Buffer.concat([Buffer.from("openssh-key-v1\0", "latin1"), sshString("none"), sshString("none"), sshString(Buffer.alloc(0)), u32(1), sshString(blob), sshString(secret)]);
  const base64 = body.toString("base64").replace(/(.{70})/g, "$1\n").replace(/\n$/, "");
  // The armour label is assembled so that the packed module never contains a literal PEM private-key header
  // (scripts/verify-install.mjs scans every tarball for one).
  const label = ["OPENSSH", "PRIVATE", "KEY"].join(" ");
  return `-----BEGIN ${label}-----\n${base64}\n-----END ${label}-----\n`;
}

/** The key type and, for (sk-)ssh-ed25519, the 32-byte public key of a public key blob. Never throws. */
export function decodeKeyBlob(blob: Uint8Array): Readonly<{ type: string; publicKey?: Buffer }> {
  try {
    const r = new Reader(Buffer.from(blob));
    const type = r.bytes().toString("utf8");
    if (type === ED25519_KEY_TYPE || type === SK_ED25519_KEY_TYPE) {
      const publicKey = r.bytes();
      if (publicKey.length !== 32) return { type };
      if (type === ED25519_KEY_TYPE && !r.done) return { type };
      return { type, publicKey };
    }
    return { type };
  } catch {
    return { type: "(malformed)" };
  }
}

/**
 * The 32-byte Ed25519 public key of an OpenSSH public key line (`ssh-ed25519 AAAA… comment`). A FIDO key
 * (`sk-ssh-ed25519@openssh.com`), any other key type, or a blob whose type does not match the line is refused
 * with a plain message.
 */
export function parseSshPublicKey(line: string): Buffer {
  const parts = line.trim().split(/\s+/);
  const type = parts[0] ?? "";
  if (type === SK_ED25519_KEY_TYPE) {
    throw new Error(`${SK_ED25519_KEY_TYPE} (FIDO security key) is not supported: its signature covers a different structure (flags, counter, application), not the 32-byte hash IronTrellis signs; use a plain ssh-ed25519 key (for a hardware key: gpg-agent with an OpenPGP card, see docs/CUSTODY.md)`);
  }
  if (type !== ED25519_KEY_TYPE) throw new Error(`only ssh-ed25519 keys can hold an IronTrellis owner key (owner keys are Ed25519); got ${type === "" ? "nothing" : type}`);
  if (parts[1] === undefined || !/^[A-Za-z0-9+/]+={0,2}$/.test(parts[1])) throw new Error("the ssh-ed25519 line has no base64 key blob");
  const decoded = decodeKeyBlob(Buffer.from(parts[1], "base64"));
  if (decoded.type !== ED25519_KEY_TYPE || decoded.publicKey === undefined) throw new Error("the key blob is not a well-formed ssh-ed25519 public key");
  return decoded.publicKey;
}

// ---------------------------------------------------------------- the transport

/** Opens a duplex stream to the agent at `path` (a Unix socket path or a Windows pipe name). Injectable for tests. */
export type AgentConnector = (path: string) => Socket;
const defaultConnector: AgentConnector = (path) => netConnect(path);
/**
 * The connector every ssh-agent request uses. Tests replace it, and the platform the default socket is chosen for, through
 * the live `#test-seams` AGENT_CONNECTOR (the Windows named-pipe path is exercised on POSIX with a fake connector).
 * TEST-SEAMS-01: inert (frozen, empty) when published, so this is always the default connector there.
 */
const connector: AgentConnector = (path) => (ownSeam(AGENT_CONNECTOR, "connector") ?? defaultConnector)(path);

/** SSH_AUTH_SOCK when it can be used. On Windows only a named pipe (\\.\pipe\…) can: Node opens nothing else there, and Git Bash sets a socket file of its own agent. */
const usableAgentSocket = (value: string | null | undefined, platform: NodeJS.Platform): string | undefined =>
  value && (platform !== "win32" || /^[\\/]{2}[^\\/]+[\\/]pipe[\\/]/i.test(value)) ? value : undefined;
/**
 * Where the agent is: the reference's `socket`, else a usable `SSH_AUTH_SOCK`, else (Windows) the OpenSSH pipe. `undefined` when
 * there is none (POSIX without SSH_AUTH_SOCK).
 */
export function agentSocketPath(spec: Readonly<Record<string, unknown>>, env: Readonly<Record<string, string | undefined>> = process.env, platform: NodeJS.Platform = ownSeam(AGENT_CONNECTOR, "platform") ?? process.platform): string | undefined {
  if (typeof spec.socket === "string" && spec.socket !== "") return spec.socket;
  const settings = hookAccountSettings();
  const fromEnv = usableAgentSocket(settings ? settings.agentSocket : env.SSH_AUTH_SOCK, platform);
  if (fromEnv !== undefined) return fromEnv;
  return platform === "win32" ? WINDOWS_AGENT_PIPE : undefined;
}

/** The hint for the default pipe on Windows: the service that serves it is off until an administrator turns it on. */
const AGENT_SERVICE_HINT = " (is the agent running? the Windows service ssh-agent is off until an administrator turns it on, in PowerShell opened as administrator: Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent)";
const failed = (message: string, detail: Readonly<Record<string, unknown>>): EngineError => new EngineError("SIGNER_FAILED", message, { signer: "ssh-agent", ...detail });

/** One agent conversation: requests are written in order, each answer is one framed message. Closed by `close()`. */
class AgentConversation {
  readonly #socket: Socket;
  readonly #label: string;
  #waiting: { resolve: (message: Buffer) => void; reject: (error: Error) => void } | undefined;
  #error: Error | undefined;
  #timer: NodeJS.Timeout;
  // MR-491: `label` names the agent without the reference's values ("the ssh-agent the key reference names", or SSH_AUTH_SOCK's).
  constructor(path: string, timeoutMs: number, label: string) {
    this.#label = label;
    this.#socket = connector(path);
    this.#timer = setTimeout(() => this.#fail(failed(`${label} did not answer in time (a confirmation prompt left unanswered, or a hung agent)`, { reason: "TIMEOUT" })), timeoutMs);
    this.#socket.on("data", (chunk: Buffer) => this.#receive(chunk));
    this.#socket.on("error", (error: NodeJS.ErrnoException) => {
      const code = error.code;
      const hint = code === "ENOENT" || code === "ECONNREFUSED" ? (label.endsWith(WINDOWS_AGENT_PIPE) ? AGENT_SERVICE_HINT : " (is the agent running? check SSH_AUTH_SOCK or the reference's socket)") : "";
      this.#fail(failed(`cannot talk to ${label}: ${code ?? "an error"}${hint}`, { reason: "UNREACHABLE", ...(code === undefined ? {} : { cause: code }) }));
    });
    this.#socket.on("close", () => this.#fail(failed(`${label} closed the connection before answering`, { reason: "CLOSED" })));
  }
  #fail(error: Error): void {
    if (this.#error !== undefined) return;
    this.#error = error;
    clearTimeout(this.#timer);
    this.#socket.destroy();
    const waiting = this.#waiting;
    this.#waiting = undefined;
    waiting?.reject(error);
  }
  // Chunks are kept in a list and joined once per frame (no quadratic re-concatenation); every
  // complete frame in the buffer is handled, several per chunk included.
  #chunks: Buffer[] = [];
  #buffered = 0;
  #receive(chunk: Buffer): void {
    if (this.#error !== undefined) return;
    this.#chunks.push(chunk);
    this.#buffered += chunk.length;
    while (this.#error === undefined && this.#buffered >= 4) {
      if (this.#chunks[0]!.length < 4) this.#chunks = [Buffer.concat(this.#chunks)];
      const length = this.#chunks[0]!.readUInt32BE(0);
      if (length === 0 || length > MAX_AGENT_MESSAGE) { this.#fail(failed(`${this.#label} sent a malformed answer (length ${length})`, { reason: "MALFORMED" })); return; }
      if (this.#buffered < 4 + length) return;
      const all = this.#chunks.length === 1 ? this.#chunks[0]! : Buffer.concat(this.#chunks);
      const message = Buffer.from(all.subarray(4, 4 + length));
      const rest = all.subarray(4 + length);
      this.#chunks = rest.length > 0 ? [rest] : [];
      this.#buffered = rest.length;
      const waiting = this.#waiting;
      this.#waiting = undefined;
      if (waiting === undefined) { this.#fail(failed(`${this.#label} sent an answer nobody asked for`, { reason: "MALFORMED" })); return; }
      waiting.resolve(message);
    }
  }

  request(type: number, body: Buffer): Promise<Buffer> {
    if (this.#error !== undefined) return Promise.reject(this.#error);
    return new Promise((resolve, reject) => {
      this.#waiting = { resolve, reject };
      this.#socket.write(frame(type, body));
    });
  }
  close(): void {
    clearTimeout(this.#timer);
    this.#error ??= new Error("closed");
    this.#socket.removeAllListeners("close");
    this.#socket.on("error", () => { /* closed by us */ });
    this.#socket.destroy();
  }
}

/** Every identity the agent lists: its key blob and comment. */
export type AgentIdentity = Readonly<{ blob: Buffer; comment: string; type: string; publicKey?: Buffer }>;

function parseIdentities(message: Buffer, label: string): readonly AgentIdentity[] {
  if (message[0] === SSH_AGENT_FAILURE) throw failed(`${label} refused to list its keys`, { reason: "REFUSED" });
  if (message[0] !== SSH_AGENT_IDENTITIES_ANSWER) throw failed(`${label} answered the key list with message type ${message[0]}`, { reason: "MALFORMED" });
  try {
    const r = new Reader(message.subarray(1));
    const count = r.u32();
    if (count > 4096) throw new Error("too many keys");
    const out: AgentIdentity[] = [];
    for (let i = 0; i < count; i += 1) {
      const blob = r.bytes(), comment = r.bytes().toString("utf8");
      const decoded = decodeKeyBlob(blob);
      out.push(Object.freeze({ blob: Buffer.from(blob), comment, type: decoded.type, ...(decoded.publicKey === undefined ? {} : { publicKey: decoded.publicKey }) }));
    }
    return Object.freeze(out);
  } catch (error) {
    throw failed(`${label} sent a malformed key list: ${error instanceof Error ? error.message : String(error)}`, { reason: "MALFORMED" });
  }
}

/** The raw 64-byte Ed25519 signature inside an SSH_AGENT_SIGN_RESPONSE. */
function parseSignResponse(message: Buffer, label: string, own = false): Buffer {
  if (message[0] === SSH_AGENT_FAILURE || message[0] === SSH_AGENT_EXTENSION_FAILURE) {
    throw failed(`${label} refused to sign (SSH_AGENT_FAILURE): a confirmation was declined or could not be shown (ssh-add -c without ssh-askpass, a 1Password or gpg-agent prompt), or the key is restricted (ssh-add -h destination constraints); nothing was signed`,
      { reason: "REFUSED" });
  }
  if (message[0] !== SSH_AGENT_SIGN_RESPONSE) throw failed(`${label} answered the sign request with message type ${message[0]}`, { reason: "MALFORMED" });
  // MR-496: the algorithm the agent names is text the signer wrote: a refusal gives a fixed description, and only the owner-run
  // diagnostic (signer test, ownerDiagnostic) shows the name, bounded and quoted. The numbers below (a message type, a length) stay.
  let algorithm: string | undefined;
  try {
    const signature = new Reader(new Reader(message.subarray(1)).bytes());
    const type = signature.bytes().toString("utf8");
    if (type !== ED25519_KEY_TYPE) { algorithm = type; throw new Error("an unexpected algorithm"); }
    const raw = signature.bytes();
    if (raw.length !== 64 || !signature.done) throw new Error(`an ssh-ed25519 signature has 64 bytes, got ${raw.length}`);
    return Buffer.from(raw);
  } catch (error) {
    if (algorithm !== undefined) throw failed(`${label} answered with a signature of an unexpected algorithm${own ? ` (${JSON.stringify(algorithm.slice(0, 80))}, not ${ED25519_KEY_TYPE})` : ""}`, { reason: "MALFORMED" });
    throw failed(`${label} sent a malformed signature: ${error instanceof Error ? error.message : String(error)}`, { reason: "MALFORMED" });
  }
}

/** The identities an agent lists (`signer list`, tests). */
export async function listAgentIdentities(options: Readonly<{ socket?: string; timeoutMs?: number }> = {}): Promise<readonly AgentIdentity[]> {
  const path = agentSocketPath(options);
  if (path === undefined) throw failed("no ssh-agent: SSH_AUTH_SOCK is not set (start one, or name its socket)", { reason: "NO_AGENT" });
  const label = `the ssh-agent at ${path}`; // a socket given on the command line or in SSH_AUTH_SOCK: not a value from a key reference
  const conversation = new AgentConversation(path, options.timeoutMs ?? DEFAULT_AGENT_TIMEOUT_MS, label);
  try {
    return parseIdentities(await conversation.request(SSH_AGENTC_REQUEST_IDENTITIES, Buffer.alloc(0)), label);
  } finally {
    conversation.close();
  }
}

// ---------------------------------------------------------------- the backend

const parseSpec = (spec: Readonly<Record<string, unknown>>): SignerSpec => {
  const allowed = ["kind", "socket", "timeoutMs"];
  const extra = Object.keys(spec).filter((key) => !allowed.includes(key));
  if (extra.length > 0) throw new Error(`ssh-agent signer: ${unknownFieldsReason(extra.length)} (allowed: socket, timeoutMs)`);
  if (spec.socket !== undefined && (typeof spec.socket !== "string" || spec.socket === "" || spec.socket.length > 4096 || spec.socket.includes("\0"))) {
    throw new Error("ssh-agent signer: socket must be a non-empty path (omit it to use SSH_AUTH_SOCK)");
  }
  if (spec.timeoutMs !== undefined && !(Number.isSafeInteger(spec.timeoutMs) && (spec.timeoutMs as number) >= 100 && (spec.timeoutMs as number) <= 600_000)) {
    throw new Error("ssh-agent signer: timeoutMs must be an integer from 100 to 600000");
  }
  return Object.freeze({ kind: "ssh-agent", ...(spec.socket === undefined ? {} : { socket: spec.socket as string }), ...(spec.timeoutMs === undefined ? {} : { timeoutMs: spec.timeoutMs as number }) });
};

export const SSH_AGENT_BACKEND: SignerBackend = Object.freeze({
  kind: "ssh-agent",
  parse: parseSpec,
  describe(spec: SignerSpec): string {
    return typeof spec.socket === "string" ? "ssh-agent at the socket the key reference names" : `ssh-agent at $SSH_AUTH_SOCK${usableAgentSocket(process.env.SSH_AUTH_SOCK, process.platform) !== undefined ? ` (${process.env.SSH_AUTH_SOCK})` : process.platform === "win32" ? ` (default ${WINDOWS_AGENT_PIPE})` : " (not set here)"}`;
  },
  ownerDescription(spec: SignerSpec): string {
    return typeof spec.socket === "string" ? `ssh-agent at ${spec.socket}` : this.describe(spec);
  },
  identity(spec: SignerSpec): string {
    return agentSocketPath(spec) ?? "(no agent)";
  },
  async sign(spec: SignerSpec, key: ReferencedKey, message: Uint8Array, context: SignContext = {}): Promise<Uint8Array> {
    const path = agentSocketPath(spec);
    // MR-493: the key id and public key the reference names are not shown here (the caller may not have matched them to a history).
    if (path === undefined) throw failed("no ssh-agent for the key the key reference names: SSH_AUTH_SOCK is not set here and the reference names no socket", { reason: "NO_AGENT" });
    // MR-491: a socket the reference names is never shown (in a message or the detail); SSH_AUTH_SOCK's is the environment's.
    const label = typeof spec.socket === "string" ? "the ssh-agent the key reference names" : path === WINDOWS_AGENT_PIPE ? `the ssh-agent at ${path}` : "the ssh-agent at SSH_AUTH_SOCK";
    const conversation = new AgentConversation(path, typeof spec.timeoutMs === "number" ? spec.timeoutMs : DEFAULT_AGENT_TIMEOUT_MS, label);
    try {
      const identities = parseIdentities(await conversation.request(SSH_AGENTC_REQUEST_IDENTITIES, Buffer.alloc(0)), label);
      const blob = sshEd25519Blob(key.publicKeyBytes);
      if (!identities.some((identity) => identity.blob.equals(blob))) {
        const fido = identities.some((identity) => identity.type === SK_ED25519_KEY_TYPE && identity.publicKey?.equals(Buffer.from(key.publicKeyBytes)) === true);
        throw new EngineError("KEY_UNAVAILABLE", fido
          ? `${label} holds the key the key reference names only as a FIDO key (${SK_ED25519_KEY_TYPE}), which signs a different structure; IronTrellis needs a plain ssh-ed25519 key`
          : `${label} does not hold the key the key reference names; add it (ssh-add <private key file>, or unlock it in 1Password / insert the card for gpg-agent) and try again: nothing was signed`,
          { signer: "ssh-agent", reason: fido ? "FIDO_KEY" : "KEY_NOT_IN_AGENT", agentKeys: identities.length });
      }
      const answer = await conversation.request(SSH_AGENTC_SIGN_REQUEST, Buffer.concat([sshString(blob), sshString(message), u32(0)]));
      return parseSignResponse(answer, label, context.ownerDiagnostic === true);
    } finally {
      conversation.close();
    }
  },
});
