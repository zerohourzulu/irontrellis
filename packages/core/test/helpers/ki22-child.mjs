// Known issue 22 crash tests: a separate process that starts a co-signed write whose `authorize` never answers, writes
// `marker` once it is waiting, and is then killed (SIGKILL) by the parent. Never used outside the tests.
//   node --experimental-strip-types ki22-child.mjs <bind|succeed> <historyFile> <domain JSON> <marker> [witnessUrl witnessKey]
import { writeFileSync } from "node:fs";
const core = await import("../../src/index.ts");
const { keyPairFromPrivateKey } = await import("../../src/crypto/suites.ts");
const { signerFromKeyPair } = await import("../../src/signer.ts");

const [mode, historyFile, domainJson, marker, witnessUrl, witnessKey] = process.argv.slice(2);
setInterval(() => {}, 1000); // keeps the process alive while it waits (a never-settled top-level await alone exits with code 13)
const seed = (n) => `0x${n.toString(16).padStart(64, "0")}`;
const O1 = keyPairFromPrivateKey("ed25519", "owner:1", seed(0x7001)), O2 = keyPairFromPrivateKey("ed25519", "owner:2", seed(0x7002));
let tick = Date.now();
const owner = core.openLocalOwner({ historyFile, domain: JSON.parse(domainJson), owner: "operations", controller: "operator", now: () => (tick += 1), signer: signerFromKeyPair(O1) });
const waitForever = () => { writeFileSync(marker, "WAITING\n"); return new Promise(() => {}); };
if (mode === "bind") {
  await owner.addWitness({ url: witnessUrl, verifierKey: witnessKey }, {}, { authorize: waitForever });
} else if (mode === "succeed") {
  const succession = { id: "h:1", rule: "rule:1", fromAgent: "bea", fromTenure: "shift:1", toAgent: "cal", toTenure: "shift:2", role: "reviewer", number: 2 };
  await owner.succeed(succession, {
    authorize: async (prepared) => prepared.event.id.endsWith(":transfer") ? waitForever() : [await core.authorizeControlEvent(signerFromKeyPair(O2), prepared)],
  });
}
process.exit(3); // never reached: the parent kills this process while it waits
