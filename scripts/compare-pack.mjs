#!/usr/bin/env node
/**
 * Compare a local pack of each publishable package with the tarball npm serves for a version.
 *
 *   node scripts/compare-pack.mjs [--version <v>] [--hooks] [--json] [package-dir ...]
 *   node scripts/compare-pack.mjs --local <a.tgz> --published <b.tgz> [--json]
 *
 * In the first form it packs each package (`pnpm pack`, as release.yml does) and fetches
 * `<name>@<version>` with `npm pack` (default version: the one in the package's package.json;
 * npm checks the download against the registry's integrity). Run `pnpm -r build` first. --hooks packs with
 * `--config.pnpmfile=scripts/pack-hooks.cjs`, as release.yml's pack step does with that hook.
 *
 * The two tarballs are compared entry by entry after gunzip:
 *  - package/package.json: parsed and compared with object keys sorted at every level, so a
 *    difference in key order only is reported as "key order only", not as a difference;
 *  - every other file: byte for byte (the first differing offset, with a hex excerpt);
 *  - the tar headers of every entry (type, link target, mode, mtime, uid, gid, uname, gname) and the order of the entries.
 * A tarball that is not gzip, not a tar this tool fully parses (see readTar), or holds a path twice is an error (exit 2),
 * never a match.
 * It also says whether the .tgz files and the uncompressed tar streams are identical.
 *
 * Exit 0 when every package matches (key order in package.json aside), 1 on any other difference, 2 on usage or I/O errors.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** A tar stream this tool does not accept: malformed, truncated, or using a feature it does not parse. */
export class TarFormatError extends Error {
  constructor(message) { super(message); this.name = "TarFormatError"; this.code = "TAR_FORMAT"; }
}

/** The entry types compared: a regular file ("0", or NUL in old archives), a hard link, a symbolic link, a directory. */
const ENTRY_TYPES = new Set(["0", "\0", "1", "2", "5"]);
/** PAX keys this tool reads; any other key is refused rather than ignored. */
const PAX_KEYS = new Set(["path", "linkpath", "size", "mtime", "atime", "ctime", "uid", "gid", "uname", "gname"]);

/**
 * Read a tar stream into [{ path, type, linkpath, mode, mtime, uid, gid, uname, gname, data }], in stream order, failing
 * closed (TarFormatError) on anything it does not fully parse. Supported: ustar and GNU headers with octal numbers,
 * PAX extended headers (`x`, the keys in PAX_KEYS), GNU long names and long link names (`L`, `K`), and the entry types
 * in ENTRY_TYPES. Checked: every header's checksum and magic, octal numeric fields, data and padding inside the stream,
 * PAX record lengths, and the end of the archive (two zero blocks, then only zero bytes).
 */
export function readTar(tar) {
  const fail = (offset, why) => { throw new TarFormatError(`tar at byte ${offset}: ${why}`); };
  if (tar.length % 512 !== 0) fail(tar.length, `the stream is ${tar.length} bytes, not a whole number of 512-byte blocks`);
  const entries = [];
  const text = (buf, start, len) => {
    const field = buf.subarray(start, start + len);
    const end = field.indexOf(0);
    return field.subarray(0, end === -1 ? len : end).toString("utf8");
  };
  const octal = (header, at, start, len, name) => {
    const raw = header.subarray(start, start + len);
    if (raw[0] & 0x80) fail(at, `${name}: base-256 numbers are not supported`);
    const value = raw.toString("latin1").replace(/[\0 ]+$/, "").replace(/^ +/, "");
    if (!/^[0-7]*$/.test(value)) fail(at, `${name}: ${JSON.stringify(value)} is not an octal number`);
    return value === "" ? 0 : parseInt(value, 8);
  };
  const decimal = (at, key, value) => {
    if (!/^\d+$/.test(value)) fail(at, `PAX ${key}: ${JSON.stringify(value)} is not a whole number`);
    // Above 2^53 a Number rounds, and two different values would compare equal: refused, never rounded.
    if (!Number.isSafeInteger(Number(value))) fail(at, `PAX ${key}: ${value} is beyond the exact integer range this tool compares`);
    return Number(value);
  };
  let offset = 0;
  let pending = {};
  for (;;) {
    if (offset + 512 > tar.length) fail(offset, "the stream ends without the two zero blocks that end an archive");
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) {
      if (offset + 1024 > tar.length || !tar.subarray(offset + 512, offset + 1024).every((byte) => byte === 0)) fail(offset, "a zero block not followed by a second one");
      if (!tar.subarray(offset + 1024).every((byte) => byte === 0)) fail(offset + 1024, "data after the end of the archive");
      if (Object.keys(pending).length > 0) fail(offset, "an extended header with no entry after it");
      return entries;
    }
    const magic = header.subarray(257, 265).toString("latin1");
    if (magic !== "ustar\u000000" && magic !== "ustar  \u0000") fail(offset, `not a ustar or GNU tar header (magic ${JSON.stringify(magic)})`);
    const stored = octal(header, offset, 148, 8, "checksum");
    let unsigned = 0, signed = 0;
    for (let i = 0; i < 512; i++) { const byte = i >= 148 && i < 156 ? 0x20 : header[i]; unsigned += byte; signed += byte > 127 ? byte - 256 : byte; }
    if (stored !== unsigned && stored !== signed) fail(offset, `header checksum ${stored} does not match the header (${unsigned})`);
    const type = String.fromCharCode(header[156]);
    let size = octal(header, offset, 124, 12, "size");
    const dataStart = offset + 512, next = dataStart + Math.ceil(size / 512) * 512;
    if (next > tar.length) fail(offset, `the entry's ${size} bytes of data run past the end of the stream`);
    const body = tar.subarray(dataStart, dataStart + size);
    const at = offset;
    offset = next;
    if (type === "x") {
      let rest = body;
      while (rest.length > 0) {
        const space = rest.indexOf(0x20);
        const lengthText = space > 0 ? rest.subarray(0, space).toString("latin1") : "";
        if (!/^[1-9]\d*$/.test(lengthText)) fail(at, "a PAX record without a valid length");
        const length = Number(lengthText);
        if (length > rest.length || rest[length - 1] !== 0x0a) fail(at, `a PAX record whose length ${length} does not end at its newline`);
        const record = rest.subarray(space + 1, length - 1).toString("utf8");
        const eq = record.indexOf("=");
        if (eq <= 0) fail(at, "a PAX record without key=value");
        const key = record.slice(0, eq), value = record.slice(eq + 1);
        if (!PAX_KEYS.has(key)) fail(at, `PAX key ${JSON.stringify(key)} is not supported`);
        pending[key] = value;
        rest = rest.subarray(length);
      }
      continue;
    }
    if (type === "L" || type === "K") {
      const name = body.toString("utf8").replace(/\0+$/, "");
      if (name === "" || name.includes("\0")) fail(at, `a GNU long ${type === "L" ? "name" : "link name"} that is empty or holds a NUL`);
      pending[type === "L" ? "path" : "linkpath"] = name;
      continue;
    }
    if (!ENTRY_TYPES.has(type)) fail(at, `entry type ${JSON.stringify(type)} is not supported (only files, links and directories)`);
    if (pending.size !== undefined) {
      size = decimal(at, "size", pending.size);
      if (dataStart + Math.ceil(size / 512) * 512 > tar.length) fail(at, `the entry's ${size} bytes of data (PAX size) run past the end of the stream`);
      offset = dataStart + Math.ceil(size / 512) * 512;
    }
    if ((type === "1" || type === "2" || type === "5") && size !== 0) fail(at, `a ${type === "5" ? "directory" : "link"} entry with ${size} bytes of data`);
    const prefix = text(header, 345, 155);
    const name = text(header, 0, 100);
    const path = pending.path ?? (prefix ? `${prefix}/${name}` : name);
    if (path === "") fail(at, "an entry without a path");
    const linkpath = pending.linkpath ?? text(header, 157, 100);
    if ((type === "1" || type === "2") && linkpath === "") fail(at, `a link entry (${path}) without a target`);
    for (const key of ["mtime", "atime", "ctime"]) if (pending[key] !== undefined && !/^\d+(\.\d+)?$/.test(pending[key])) fail(at, `PAX ${key}: ${JSON.stringify(pending[key])} is not a time`);
    entries.push({
      path, type: type === "\0" ? "0" : type, linkpath,
      mode: octal(header, at, 100, 8, "mode"),
      uid: pending.uid !== undefined ? decimal(at, "uid", pending.uid) : octal(header, at, 108, 8, "uid"),
      gid: pending.gid !== undefined ? decimal(at, "gid", pending.gid) : octal(header, at, 116, 8, "gid"),
      // The time as an exact decimal string (a PAX time may carry more digits than a Number holds; the header's is octal).
      mtime: pending.mtime !== undefined ? pending.mtime : String(octal(header, at, 136, 12, "mtime")),
      uname: pending.uname ?? text(header, 265, 32), gname: pending.gname ?? text(header, 297, 32),
      data: tar.subarray(dataStart, dataStart + size),
    });
    pending = {};
  }
}

/** The paths that occur more than once in `entries` (a later entry would hide an earlier one in a comparison by path). */
const duplicatePaths = (entries) => {
  const seen = new Set(), twice = new Set();
  for (const { path } of entries) (seen.has(path) ? twice : seen).add(path);
  return [...twice];
};

/** JSON.stringify with object keys sorted at every level (array order is kept: it is meaningful). */
export function canonicalJson(value) {
  const sort = (v) => (Array.isArray(v) ? v.map(sort) : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sort(v[k])])) : v);
  return JSON.stringify(sort(value));
}

/** The JSON paths (a.b.c) where two parsed values differ, ignoring key order. */
function jsonDiffPaths(a, b, path = "") {
  if (canonicalJson(a) === canonicalJson(b)) return [];
  const isObj = (v) => v && typeof v === "object" && !Array.isArray(v);
  if (!isObj(a) || !isObj(b)) return [`${path || "(root)"}: ${JSON.stringify(a)} != ${JSON.stringify(b)}`];
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((k) => jsonDiffPaths(a[k], b[k], path ? `${path}.${k}` : k));
}

/** The indent and line ending with which `raw` is exactly JSON.stringify(parsed, null, indent) + eol, or null. */
function jsonLayout(raw, parsed) {
  const text = raw.toString("utf8");
  for (const indent of [2, 4, "\t", 0]) for (const eol of ["\n", "\r\n", ""]) {
    const out = JSON.stringify(parsed, null, indent);
    if ((eol === "\r\n" ? out.replace(/\n/g, "\r\n") : out) + eol === text) return `${JSON.stringify(indent)}|${JSON.stringify(eol)}`;
  }
  return null;
}

/** Where two byte strings first differ, with a short hex excerpt of each. */
function byteDiff(a, b) {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  const hex = (buf) => buf.subarray(Math.max(0, i - 8), i + 24).toString("hex").replace(/(..)/g, "$1 ").trim();
  return `first difference at byte ${i} (sizes ${a.length} / ${b.length}; sha256 ${sha256(a).slice(0, 16)} / ${sha256(b).slice(0, 16)})\n      local     @${Math.max(0, i - 8)}: ${hex(a)}\n      published @${Math.max(0, i - 8)}: ${hex(b)}`;
}

/** Compare two .tgz buffers. Returns { identicalTgz, identicalTar, keyOrderOnly, differences: string[] }. */
export function compareTarballs(localTgz, publishedTgz) {
  const localTar = gunzipSync(localTgz);
  const publishedTar = gunzipSync(publishedTgz);
  const local = readTar(localTar);
  const published = readTar(publishedTar);
  for (const [which, entries] of [["local pack", local], ["published tarball", published]]) {
    const twice = duplicatePaths(entries);
    if (twice.length > 0) throw new TarFormatError(`the ${which} holds ${twice.length === 1 ? "a path" : "paths"} more than once (${twice.join(", ")}): one entry would hide another`);
  }
  const differences = [];
  let keyOrderOnly = false;
  const byPath = (entries) => new Map(entries.map((e) => [e.path, e]));
  const L = byPath(local);
  const P = byPath(published);
  for (const path of L.keys()) if (!P.has(path)) differences.push(`only in the local pack: ${path}`);
  for (const path of P.keys()) if (!L.has(path)) differences.push(`only in the published tarball: ${path}`);
  const common = local.map((e) => e.path).filter((p) => P.has(p));
  const publishedOrder = published.map((e) => e.path).filter((p) => L.has(p));
  if (common.join("\n") !== publishedOrder.join("\n")) differences.push("entries are in a different order in the tar stream");
  for (const path of common) {
    const a = L.get(path);
    const b = P.get(path);
    for (const field of ["type", "linkpath", "mode", "mtime", "uid", "gid", "uname", "gname"]) {
      if (a[field] !== b[field]) differences.push(`${path}: tar header ${field} ${JSON.stringify(a[field])} != ${JSON.stringify(b[field])}`);
    }
    if (Buffer.compare(a.data, b.data) === 0) continue;
    if (path === "package/package.json") {
      let pa, pb;
      try { pa = JSON.parse(a.data.toString("utf8")); pb = JSON.parse(b.data.toString("utf8")); } catch (error) {
        differences.push(`${path}: not JSON (${error.message}); ${byteDiff(a.data, b.data)}`);
        continue;
      }
      const paths = jsonDiffPaths(pa, pb);
      if (paths.length) { differences.push(...paths.map((p) => `${path}: ${p}`)); continue; }
      // Same JSON. Key order differs only if both files are the plain serialization of their parse with one layout;
      // anything else (indent, line endings, escapes) is a formatting difference, reported byte for byte.
      const layoutA = jsonLayout(a.data, pa);
      if (layoutA && layoutA === jsonLayout(b.data, pb)) keyOrderOnly = true;
      else differences.push(`${path}: same JSON, different formatting; ${byteDiff(a.data, b.data)}`);
      continue;
    }
    differences.push(`${path}: content differs; ${byteDiff(a.data, b.data)}`);
  }
  return { identicalTgz: Buffer.compare(localTgz, publishedTgz) === 0, identicalTar: Buffer.compare(localTar, publishedTar) === 0, keyOrderOnly, differences };
}

function packInto(cwd, args, dest) {
  // npm/pnpm are .cmd files on Windows, which Node runs only through a shell (fixed arguments, nothing to quote).
  execFileSync(args[0], [...args.slice(1), "--pack-destination", dest], { cwd, stdio: ["ignore", "pipe", "pipe"], shell: process.platform === "win32" });
  const files = readdirSync(dest).filter((f) => f.endsWith(".tgz"));
  if (files.length !== 1) throw new Error(`expected one .tgz in ${dest}, found ${files.length}`);
  return readFileSync(join(dest, files[0]));
}

function main(argv) {
  const opts = { dirs: [], json: false, hooks: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") opts.json = true;
    else if (arg === "--hooks") opts.hooks = true;
    else if (arg === "--version" || arg === "--local" || arg === "--published") opts[arg.slice(2)] = argv[++i];
    else if (arg.startsWith("-")) { console.error(`unknown option ${arg}`); return 2; }
    else opts.dirs.push(resolve(arg));
  }
  const results = [];
  if (opts.local || opts.published) {
    if (!opts.local || !opts.published) { console.error("--local and --published go together"); return 2; }
    try {
      results.push({ name: opts.local, ...compareTarballs(readFileSync(opts.local), readFileSync(opts.published)) });
    } catch (error) {
      results.push({ name: opts.local, error: error.message }); // unreadable, not gzip, or not a tar this tool accepts: exit 2
    }
  } else {
    const dirs = opts.dirs.length ? opts.dirs : readdirSync(join(ROOT, "packages")).map((d) => join(ROOT, "packages", d)).filter((d) => existsSync(join(d, "package.json")));
    const work = mkdtempSync(join(tmpdir(), "compare-pack-"));
    try {
      for (const dir of dirs) {
        const manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
        if (manifest.private === true) continue;
        const version = opts.version ?? manifest.version;
        const tag = `${manifest.name}@${version}`;
        try {
          const local = packInto(dir, ["pnpm", "pack", ...(opts.hooks ? [`--config.pnpmfile=${join(ROOT, "scripts", "pack-hooks.cjs")}`] : [])], mkdtempSync(join(work, "local-")));
          const published = packInto(work, ["npm", "pack", tag, "--silent"], mkdtempSync(join(work, "published-")));
          results.push({ name: tag, ...compareTarballs(local, published) });
        } catch (error) {
          results.push({ name: tag, error: String(error.stderr ?? error.message).trim() });
        }
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
  if (opts.json) console.log(JSON.stringify(results, null, 2));
  else for (const r of results) {
    if (r.error) { console.log(`ERROR ${r.name}: ${r.error}`); continue; }
    const status = r.differences.length ? "DIFF " : r.identicalTgz ? "SAME " : r.identicalTar ? "SAME*" : "MATCH";
    const note = r.identicalTgz ? "identical .tgz" : r.identicalTar ? "identical tar, gzip bytes differ" : r.keyOrderOnly && !r.differences.length ? "package.json key order only" : "";
    console.log(`${status} ${r.name}${note ? `  (${note})` : ""}`);
    for (const d of r.differences) console.log(`    ${d}`);
  }
  return results.some((r) => r.error) ? 2 : results.some((r) => r.differences.length) ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main(process.argv.slice(2));
