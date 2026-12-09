#!/usr/bin/env node
/**
 * The detached release manifest: one file that binds a release's commit and tree to every file it publishes or names.
 *
 *   node scripts/release-manifest.mjs --tarballs <dir> --out <file> [--copy-assets <dir>] [--repo <dir>] [--draft]
 *   node scripts/release-manifest.mjs --tarballs <dir> --check <manifest.json> [--repo <dir>] [--draft]
 *   node scripts/release-manifest.mjs --verify-release <dir> [--repo <dir>]
 *
 * Everything except the npm tarballs is read from the COMMITTED tree (HEAD of --repo, default: this checkout), never
 * from the working directory:
 *  - release-assets/pins.json: the guest source the proof container rebuilds (its own commit, tree and archive, kept
 *    apart from this release's), the container's assets, and the five expected identity values;
 *  - release-assets/verifier-keys/: the public verifier components, each checked against that directory's SHA256SUMS
 *    (one line per file, no other file, regular files only).
 * The tarballs are the *.tgz files in --tarballs (other files there are ignored, so a folder holding every downloaded
 * release file works). The output is canonical JSON (keys sorted, two-space indent, one final newline) and holds no
 * time and no hash of itself, so the same commit and the same tarballs always give the same bytes: anyone can
 * regenerate it from the release's tag and compare (--check). The release's SHA512SUMS lists it like every other file.
 *
 * Refused (exit 1, with the reason): a malformed pins.json; a verifier component that does not match SHA256SUMS; the
 * guest source given as this release's commit, tree or one of its ancestors; a duplicate file name; a file of 2 GiB or
 * more (GitHub's limit per release file); and, unless --draft, a guest source whose publication is still pending or
 * container assets still unresolved. A --draft manifest says so in its "status" and is never a release manifest.
 * --check: exit 0 when the file is byte-identical to the regenerated manifest, 1 otherwise.
 * --copy-assets: writes the verifier components (the committed bytes) into <dir>, for the release to attach.
 * --verify-release: the check of a whole release as published, in a folder holding every file of it (the workflow's
 * files and the ones uploaded after it: the guest-source archive when it is a release file, and the container parts).
 * The folder's manifest must regenerate byte for byte from this checkout (as --check); then every file the manifest
 * names is read: its real byte length and hash must match (sha512 for the npm tarballs, sha256 for the rest), and
 * SHA512SUMS must match the files it lists. A missing, extra, non-regular or altered file fails. Every problem is
 * listed; exit 0 only when there is none. When the guest source is published as a repository, it is not in the folder:
 * the output names it as a separate step (fetch that commit and check its tree), never as checked here. Equal hashes
 * show the files are the ones the release names; they bind no source to an executable.
 * Exit 2 on usage or I/O errors.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, lstatSync, openSync, readdirSync, readFileSync, readSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const MANIFEST_SCHEMA = "irontrellis-release-manifest/1";
export const PINS_SCHEMA = "irontrellis-release-pins/1";
export const MANIFEST_NAME = "irontrellis-release-manifest.json";
export const PINS_PATH = "release-assets/pins.json";
export const VK_DIR = "release-assets/verifier-keys";
/** GitHub refuses a release file of 2 GiB or more. */
export const MAX_ASSET_BYTES = 2 * 1024 ** 3;
export const STATEMENT =
  "The public verifier components are verifier files published with this release. The VM commitment among the expected identity values is evidence about them; it does not bind them to the rebuilt executable. The container rebuilds the program from source and checks its identity values. This manifest makes no claim about proofs.";
const IDENTITY_KEYS = Object.freeze({
  elfSha256: /^[0-9a-f]{64}$/, vmexeSha256: /^[0-9a-f]{64}$/,
  executableCommitment: /^0x[0-9a-f]{64}$/, programPcsCommitment: /^0x[0-9a-f]{64}$/, vmCommitment: /^0x[0-9a-f]{64}$/,
});
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const HEX40 = /^[0-9a-f]{40}$/, HEX64 = /^[0-9a-f]{64}$/;

export class Refusal extends Error {}
const refuse = (message) => { throw new Refusal(message); };

/** JSON with object keys sorted at every level, two-space indent, one final newline. */
export function canonicalJson(value) {
  const sort = (v) => (Array.isArray(v) ? v.map(sort) : v !== null && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v);
  return `${JSON.stringify(sort(value), null, 2)}\n`;
}

const git = (repo, args, binary = false) => execFileSync("git", ["-C", repo, ...args], { encoding: binary ? null : "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 30 });
const sha = (algorithm, bytes) => createHash(algorithm).update(bytes).digest("hex");

function exactKeys(object, keys, where) {
  if (object === null || typeof object !== "object" || Array.isArray(object)) refuse(`${where} must be an object`);
  const extra = Object.keys(object).filter((k) => !keys.includes(k)), missing = keys.filter((k) => !(k in object));
  if (extra.length > 0) refuse(`${where} has unknown field(s): ${extra.join(", ")}`);
  if (missing.length > 0) refuse(`${where} lacks field(s): ${missing.join(", ")}`);
}
function sizeOk(bytes, where) {
  if (!Number.isSafeInteger(bytes) || bytes <= 0) refuse(`${where}: bytes must be a positive integer`);
  if (bytes >= MAX_ASSET_BYTES) refuse(`${where}: ${bytes} bytes is not under 2 GiB (GitHub's limit per release file)`);
}

/** Validates pins.json (exact fields, formats, sizes) and returns it frozen. */
export function validatePins(pins, { draft }) {
  exactKeys(pins, ["schema", "guestSource", "containerAssets", "expectedIdentityValues"], "pins.json");
  if (pins.schema !== PINS_SCHEMA) refuse(`pins.json: schema must be ${PINS_SCHEMA}`);
  const g = pins.guestSource;
  exactKeys(g, ["commit", "tree", "archiveName", "archiveBytes", "archiveSha256", "publication"], "pins.json guestSource");
  if (!HEX40.test(g.commit)) refuse("pins.json guestSource.commit must be 40 lowercase hex digits");
  if (!HEX40.test(g.tree)) refuse("pins.json guestSource.tree must be 40 lowercase hex digits");
  if (typeof g.archiveName !== "string" || !NAME.test(g.archiveName)) refuse("pins.json guestSource.archiveName is not a plain file name");
  sizeOk(g.archiveBytes, "pins.json guestSource");
  if (!HEX64.test(g.archiveSha256)) refuse("pins.json guestSource.archiveSha256 must be 64 lowercase hex digits");
  const p = g.publication;
  if (p === null || typeof p !== "object") refuse("pins.json guestSource.publication must be an object");
  if (p.kind === "release-asset") exactKeys(p, ["kind"], "pins.json guestSource.publication");
  else if (p.kind === "repository") {
    exactKeys(p, ["kind", "url"], "pins.json guestSource.publication");
    if (typeof p.url !== "string" || !/^https:\/\/[^\s]+$/.test(p.url)) refuse("pins.json guestSource.publication.url must be an https URL");
  } else if (p.kind === "pending") {
    exactKeys(p, ["kind"], "pins.json guestSource.publication");
    if (!draft) refuse("pins.json: the guest source's publication is still pending (a release needs it decided; --draft only for rehearsals)");
  } else refuse("pins.json guestSource.publication.kind must be release-asset, repository or pending");
  const c = pins.containerAssets;
  exactKeys(c, ["status", "items"], "pins.json containerAssets");
  if (!Array.isArray(c.items)) refuse("pins.json containerAssets.items must be an array");
  if (c.status === "unresolved") {
    // The container's files do not exist yet: nothing is pinned, and only a rehearsal (--draft) may go on.
    if (c.items.length !== 0) refuse("pins.json containerAssets: an unresolved status lists no items");
    if (!draft) refuse("pins.json containerAssets are unresolved (a release needs them pinned; --draft only for rehearsals)");
  } else if (c.status === "pinned") {
    if (c.items.length === 0) refuse("pins.json containerAssets: a pinned status lists at least one item");
  } else refuse("pins.json containerAssets.status must be pinned or unresolved");
  c.items.forEach((asset, i) => {
    exactKeys(asset, ["name", "bytes", "sha256"], `pins.json containerAssets.items[${i}]`);
    if (typeof asset.name !== "string" || !NAME.test(asset.name)) refuse(`pins.json containerAssets.items[${i}].name is not a plain file name`);
    sizeOk(asset.bytes, `pins.json containerAssets.items[${i}] (${asset.name})`);
    if (!HEX64.test(asset.sha256)) refuse(`pins.json containerAssets.items[${i}].sha256 must be 64 lowercase hex digits`);
  });
  exactKeys(pins.expectedIdentityValues, Object.keys(IDENTITY_KEYS), "pins.json expectedIdentityValues");
  for (const [key, pattern] of Object.entries(IDENTITY_KEYS)) {
    if (typeof pins.expectedIdentityValues[key] !== "string" || !pattern.test(pins.expectedIdentityValues[key])) refuse(`pins.json expectedIdentityValues.${key} is malformed`);
  }
  return pins;
}

/** The verifier components at HEAD: regular files, each with exactly one well-formed SHA256SUMS line that matches. */
function verifierComponents(repo) {
  const listing = git(repo, ["ls-tree", "-z", "--full-tree", "HEAD", `${VK_DIR}/`]).split("\0").filter(Boolean);
  const entries = new Map();
  for (const line of listing) {
    const [meta, path] = line.split("\t");
    const [mode, type, object] = meta.split(" ");
    const name = path.slice(VK_DIR.length + 1);
    if (type !== "blob" || mode !== "100644") refuse(`${path}: only regular, non-executable files may be in ${VK_DIR} (mode ${mode}, ${type})`);
    entries.set(name, object);
  }
  if (!entries.has("SHA256SUMS")) refuse(`${VK_DIR}/SHA256SUMS is missing`);
  const sums = git(repo, ["cat-file", "blob", `HEAD:${VK_DIR}/SHA256SUMS`]);
  if (!sums.endsWith("\n")) refuse(`${VK_DIR}/SHA256SUMS must end with a newline`);
  const listed = new Map();
  sums.slice(0, -1).split("\n").forEach((line, i) => {
    const match = /^([0-9a-f]{64}) {2}([A-Za-z0-9][A-Za-z0-9._-]{0,127})$/.exec(line);
    if (match === null) refuse(`${VK_DIR}/SHA256SUMS line ${i + 1} is malformed (want "<64 hex>  <name>")`);
    if (match[2] === "SHA256SUMS" || listed.has(match[2])) refuse(`${VK_DIR}/SHA256SUMS line ${i + 1}: ${match[2]} is listed twice or lists itself`);
    listed.set(match[2], match[1]);
  });
  const files = [...entries.keys()].filter((n) => n !== "SHA256SUMS").sort();
  const missing = [...listed.keys()].filter((n) => !entries.has(n)), unlisted = files.filter((n) => !listed.has(n));
  if (missing.length > 0) refuse(`${VK_DIR}/SHA256SUMS lists file(s) not in the directory: ${missing.join(", ")}`);
  if (unlisted.length > 0) refuse(`${VK_DIR} holds file(s) SHA256SUMS does not list: ${unlisted.join(", ")}`);
  if (files.length === 0) refuse(`${VK_DIR} holds no verifier component`);
  return files.map((name) => {
    const bytes = git(repo, ["cat-file", "blob", `HEAD:${VK_DIR}/${name}`], true);
    const digest = sha("sha256", bytes);
    if (digest !== listed.get(name)) refuse(`${VK_DIR}/${name}: sha256 ${digest} does not match SHA256SUMS (${listed.get(name)})`);
    sizeOk(bytes.length, `${VK_DIR}/${name}`);
    return { name, bytes, sha256: digest };
  });
}

/** Builds the manifest. Returns { text, components } (components: the verifier files' committed bytes). */
export function buildManifest({ repo, tarballs, draft = false }) {
  const commit = git(repo, ["rev-parse", "--verify", "HEAD^{commit}"]).trim();
  const tree = git(repo, ["rev-parse", "--verify", "HEAD^{tree}"]).trim();
  let pins;
  try {
    pins = JSON.parse(git(repo, ["cat-file", "blob", `HEAD:${PINS_PATH}`]));
  } catch (error) {
    refuse(`${PINS_PATH} at HEAD is missing or not JSON (${error instanceof Error ? error.message.split("\n")[0] : error})`);
  }
  validatePins(pins, { draft });
  const version = JSON.parse(git(repo, ["cat-file", "blob", "HEAD:packages/core/package.json"])).version;
  if (typeof version !== "string" || version.length === 0) refuse("packages/core/package.json at HEAD has no version");

  // The two identities stay apart: the guest source is never this release's commit, tree or history.
  const g = pins.guestSource;
  if (g.commit === commit) refuse("pins.json guestSource.commit is this release's commit: the guest source and the release are different identities");
  if (g.tree === tree) refuse("pins.json guestSource.tree is this release's tree: the guest source and the release are different identities");
  const ancestor = spawnSync("git", ["-C", repo, "merge-base", "--is-ancestor", g.commit, "HEAD"], { stdio: "ignore" });
  if (ancestor.status === 0) refuse("pins.json guestSource.commit is an ancestor of this release: the guest source and the release are different identities");

  const components = verifierComponents(repo);
  const npm = readdirSync(tarballs).filter((n) => n.endsWith(".tgz")).sort().map((name) => {
    const path = join(tarballs, name);
    if (!statSync(path).isFile()) refuse(`${path} is not a regular file`);
    if (!NAME.test(name)) refuse(`${name} is not a plain file name`);
    const bytes = readFileSync(path);
    sizeOk(bytes.length, name);
    return { name, bytes: bytes.length, sha512: sha("sha512", bytes) };
  });
  if (npm.length === 0) refuse(`${tarballs} holds no .tgz file`);

  const names = [MANIFEST_NAME, "SHA512SUMS", ...npm.map((t) => t.name), ...components.map((c) => c.name), ...pins.containerAssets.items.map((a) => a.name), ...(g.publication.kind === "release-asset" ? [g.archiveName] : [])];
  const seen = new Set();
  for (const name of names) {
    if (seen.has(name)) refuse(`two release files would be named ${name}`);
    seen.add(name);
  }

  const manifest = {
    schema: MANIFEST_SCHEMA,
    ...(draft ? { status: "DRAFT-NOT-A-RELEASE-MANIFEST" } : {}),
    release: { version, tag: `v${version}`, commit, tree },
    npmTarballs: npm,
    publicVerifierComponents: components.map(({ name, bytes, sha256 }) => ({ name, path: `${VK_DIR}/${name}`, bytes: bytes.length, sha256 })),
    guestSource: g,
    containerAssets: { status: pins.containerAssets.status, items: [...pins.containerAssets.items].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) },
    expectedIdentityValues: pins.expectedIdentityValues,
    statement: STATEMENT,
  };
  return { text: canonicalJson(manifest), components };
}

/** A file's hash, read in chunks (a container part can be close to 2 GiB). */
function hashFile(path, algorithm) {
  const hash = createHash(algorithm), buffer = Buffer.alloc(8 << 20), fd = openSync(path, "r");
  try {
    for (let n; (n = readSync(fd, buffer, 0, buffer.length, null)) > 0;) hash.update(buffer.subarray(0, n));
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

/**
 * Checks a whole release as published (see --verify-release). Returns { problems, lines, notes }: `problems` empty means
 * verified. Never throws for a release problem (a Refusal while regenerating the manifest is reported as a problem).
 */
export function verifyRelease({ repo, dir }) {
  const problems = [], lines = [], notes = [];
  let given;
  try {
    given = readFileSync(join(dir, MANIFEST_NAME), "utf8");
  } catch {
    return { problems: [`${MANIFEST_NAME} is not in ${dir}`], lines, notes };
  }
  try {
    const built = buildManifest({ repo, tarballs: dir });
    if (built.text !== given) problems.push(`${MANIFEST_NAME} does not regenerate byte for byte from this checkout (run --check for the first difference)`);
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    problems.push(`the manifest cannot be regenerated from this checkout: ${error.message}`);
  }
  let m;
  try {
    m = JSON.parse(given);
  } catch {
    return { problems: [...problems, `${MANIFEST_NAME} is not JSON`], lines, notes };
  }
  /** name -> what the release says about it */
  const expected = new Map();
  const expect = (name, entry) => {
    if (expected.has(name)) problems.push(`the manifest names ${name} twice`);
    expected.set(name, entry);
  };
  for (const t of m.npmTarballs ?? []) expect(t.name, { role: "npm tarball", bytes: t.bytes, algorithm: "sha512", digest: t.sha512 });
  for (const c of m.publicVerifierComponents ?? []) expect(c.name, { role: "public verifier component", bytes: c.bytes, algorithm: "sha256", digest: c.sha256 });
  for (const a of m.containerAssets?.items ?? []) expect(a.name, { role: "container part", bytes: a.bytes, algorithm: "sha256", digest: a.sha256 });
  const g = m.guestSource ?? {};
  if (g.publication?.kind === "release-asset") expect(g.archiveName, { role: "guest-source archive", bytes: g.archiveBytes, algorithm: "sha256", digest: g.archiveSha256 });
  else if (g.publication?.kind === "repository") notes.push(`SEPARATE STEP: the guest source is published as a repository (${g.publication.url}); fetch commit ${g.commit} there and check that its tree is ${g.tree} (not checked here)`);
  expect(MANIFEST_NAME, { role: "release manifest" });
  expect("SHA512SUMS", { role: "fingerprints of the workflow's files" });

  const present = new Set();
  for (const name of readdirSync(dir)) {
    present.add(name);
    if (!expected.has(name)) { problems.push(`${name}: not a file of this release (extra)`); continue; }
    const path = join(dir, name), info = lstatSync(path);
    if (!info.isFile()) { problems.push(`${name}: not a regular file`); continue; }
    const want = expected.get(name);
    if (want.algorithm === undefined) continue;
    if (info.size !== want.bytes) { problems.push(`${name} (${want.role}): ${info.size} bytes, the release names ${want.bytes}`); continue; }
    const digest = hashFile(path, want.algorithm);
    if (digest !== want.digest) { problems.push(`${name} (${want.role}): ${want.algorithm} ${digest}, the release names ${want.digest}`); continue; }
    lines.push(`ok  ${name} (${want.role}, ${info.size} bytes, ${want.algorithm} ${digest.slice(0, 16)}…)`);
  }
  for (const name of expected.keys()) if (!present.has(name)) problems.push(`${name} (${expected.get(name).role}): missing`);
  // SHA512SUMS: every line well formed, naming a file of this release whose real sha512 it gives.
  if (present.has("SHA512SUMS") && lstatSync(join(dir, "SHA512SUMS")).isFile()) {
    const text = readFileSync(join(dir, "SHA512SUMS"), "utf8");
    const seen = new Set();
    text.split("\n").filter((line) => line.length > 0).forEach((line, i) => {
      const match = /^([0-9a-f]{128}) {2}([A-Za-z0-9][A-Za-z0-9._-]{0,127})$/.exec(line);
      if (match === null) { problems.push(`SHA512SUMS line ${i + 1} is malformed`); return; }
      if (seen.has(match[2]) || !expected.has(match[2]) || match[2] === "SHA512SUMS") { problems.push(`SHA512SUMS line ${i + 1}: ${match[2]} is listed twice, is not a file of this release, or is SHA512SUMS`); return; }
      seen.add(match[2]);
      const path = join(dir, match[2]);
      if (present.has(match[2]) && lstatSync(path).isFile() && hashFile(path, "sha512") !== match[1]) problems.push(`SHA512SUMS line ${i + 1}: ${match[2]} does not match`);
    });
    if (!text.endsWith("\n")) problems.push("SHA512SUMS must end with a newline");
    for (const name of [MANIFEST_NAME, ...(m.npmTarballs ?? []).map((t) => t.name), ...(m.publicVerifierComponents ?? []).map((c) => c.name)]) {
      if (!seen.has(name)) problems.push(`SHA512SUMS does not list ${name} (a file the release workflow attaches)`);
    }
  }
  return { problems, lines, notes };
}

function main(argv) {
  const options = { repo: resolve(dirname(fileURLToPath(import.meta.url)), ".."), draft: false };
  const valued = { "--tarballs": "tarballs", "--out": "out", "--check": "check", "--copy-assets": "copyAssets", "--repo": "repo", "--verify-release": "verifyRelease" };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "--draft") options.draft = true;
    else if (Object.hasOwn(valued, flag) && i + 1 < argv.length) options[valued[flag]] = argv[++i];
    else {
      console.error(`usage: release-manifest.mjs --tarballs <dir> (--out <file> [--copy-assets <dir>] | --check <file>) [--repo <dir>] [--draft]\nunknown or incomplete argument: ${flag}`);
      return 2;
    }
  }
  if (options.verifyRelease !== undefined) {
    if (options.tarballs !== undefined || options.out !== undefined || options.check !== undefined || options.copyAssets !== undefined || options.draft) {
      console.error("usage: release-manifest.mjs --verify-release <dir> [--repo <dir>]");
      return 2;
    }
    let result;
    try {
      result = verifyRelease({ repo: options.repo, dir: options.verifyRelease });
    } catch (error) {
      console.error(`release-manifest: ${error instanceof Error ? error.message : error}`);
      return 2;
    }
    for (const line of result.lines) console.log(line);
    for (const note of result.notes) console.log(note);
    if (result.problems.length > 0) {
      for (const problem of result.problems) console.error(`release-manifest: NOT VERIFIED: ${problem}`);
      return 1;
    }
    console.log(`release-manifest: VERIFIED ${result.lines.length} files and the manifest (equal hashes show these are the files the release names; they bind no source to an executable)`);
    return 0;
  }
  if (options.tarballs === undefined || (options.out === undefined) === (options.check === undefined) || (options.copyAssets !== undefined && options.out === undefined)) {
    console.error("usage: release-manifest.mjs --tarballs <dir> (--out <file> [--copy-assets <dir>] | --check <file>) [--repo <dir>] [--draft]");
    return 2;
  }
  let built;
  try {
    built = buildManifest({ repo: options.repo, tarballs: options.tarballs, draft: options.draft });
  } catch (error) {
    if (error instanceof Refusal) {
      console.error(`release-manifest: REFUSED: ${error.message}`);
      return 1;
    }
    console.error(`release-manifest: ${error instanceof Error ? error.message : error}`);
    return 2;
  }
  if (options.check !== undefined) {
    let given;
    try {
      given = readFileSync(options.check, "utf8");
    } catch (error) {
      console.error(`release-manifest: ${error instanceof Error ? error.message : error}`);
      return 2;
    }
    if (given === built.text) {
      console.log(`release-manifest: MATCH ${options.check} (sha256 ${sha("sha256", Buffer.from(given))})`);
      return 0;
    }
    const a = given.split("\n"), b = built.text.split("\n");
    const at = a.findIndex((line, i) => line !== b[i]);
    console.error(`release-manifest: DIFFERS from the regenerated manifest at line ${(at < 0 ? a.length : at) + 1}:\n  given:       ${a[at] ?? "(end)"}\n  regenerated: ${b[at] ?? "(end)"}`);
    return 1;
  }
  try {
    writeFileSync(options.out, built.text, { flag: "wx" });
    if (options.copyAssets !== undefined) for (const c of built.components) writeFileSync(join(options.copyAssets, c.name), c.bytes, { flag: "wx" });
  } catch (error) {
    console.error(`release-manifest: ${error instanceof Error ? error.message : error} (an existing file is never overwritten)`);
    return 2;
  }
  console.log(`release-manifest: wrote ${options.out} (sha256 ${sha("sha256", Buffer.from(built.text))})`);
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main(process.argv.slice(2));
