// Records test/fixtures/local-rekor-v2.json from a LOCAL rekor-tiles server (POSIX backend). Loopback only: the client
// refuses any other host and every public Sigstore log. Usage:
//   node tools/record-fixture.mjs --url http://127.0.0.1:3003 --tiles <storage-dir> --log-pub <log-pub.pem> --origin <hostname> [--out <file>]
import { readFileSync, writeFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { parseArgs } from "node:util";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { submitStatement } from "../src/client.mjs";
import { makeScenario, rawEd25519FromPem } from "../test/scenario.mjs";

const { values: a } = parseArgs({ options: { url: { type: "string" }, tiles: { type: "string" }, "log-pub": { type: "string" }, origin: { type: "string" },
  out: { type: "string", default: new URL("../test/fixtures/local-rekor-v2.json", import.meta.url).pathname } } });
const logPublicKey = rawEd25519FromPem(readFileSync(a["log-pub"]));
const sc = makeScenario({ origin: a.origin, logPublicKey });

const noise = async (label) => { // a foreign entry from another key, so proofs are not trivial
  const k = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const artifact = Buffer.from(`noise ${label} ${Date.now()}`);
  const body = { hashedRekordRequestV002: { digest: createHash("sha256").update(artifact).digest("base64"), signature: { content: sign("sha256", artifact, k.privateKey).toString("base64"),
    verifier: { publicKey: { rawBytes: k.publicKey.export({ type: "spki", format: "der" }).toString("base64") }, keyDetails: "PKIX_ECDSA_P256_SHA_256" } } } };
  const r = await fetch(`${a.url}/api/v2/log/entries`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error(`noise ${r.status}`);
};
const submit = (statement) => submitStatement({ trustRoot: sc.t, statement, publisherKey: sc.publisher.privateKey, writeUrl: a.url });

await noise(1); await noise(2);
const e0 = await submit(sc.s0);
await noise(3);
const e1 = await submit(sc.s1);
await noise(4);
const e1x = await submit(sc.s1x);
await new Promise((r) => setTimeout(r, 2500)); // let the server publish a checkpoint covering everything
const files = {};
const walk = (dir) => { for (const n of readdirSync(dir)) { const p = join(dir, n); if (statSync(p).isDirectory()) walk(p); else files[relative(a.tiles, p)] = readFileSync(p).toString("base64"); } };
walk(join(a.tiles, "tile"));
const size = Number(readFileSync(join(a.tiles, "checkpoint"), "utf8").split("\n")[1]);
for (const k of Object.keys(files)) if (!(k.endsWith(`.p/${size % 256}`) || !k.includes(".p/"))) delete files[k]; // only the final tree's tiles
const fixture = { note: "Recorded from a local rekor-tiles POSIX server by tools/record-fixture.mjs; never a public log.",
  recordedAt: new Date().toISOString(), trustRoot: sc.trustRoot,
  statements: { s0: sc.s0, s1: sc.s1, s1x: sc.s1x },
  entries: { s0: e0.entry, s1: e1.entry, s1x: e1x.entry },
  latestCheckpoint: readFileSync(join(a.tiles, "checkpoint"), "utf8"), tiles: files };
writeFileSync(a.out, `${JSON.stringify(fixture, null, 1)}\n`);
console.log(`wrote ${a.out}: entries ${e0.entry.logIndex}, ${e1.entry.logIndex}, ${e1x.entry.logIndex}; checkpoint size ${fixture.latestCheckpoint.split("\n")[1]}`);
