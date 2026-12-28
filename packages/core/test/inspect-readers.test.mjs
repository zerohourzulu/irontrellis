// A read-only owner handle (inspect: true) answers a reader the way the interface says. runtimeSession promised a view or null
// and gave a rejected promise, which is truthy: "if (owner.runtimeSession(id))" passed for a session that does not exist.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { types } from "node:util";
import ts from "typescript";
import { tracked } from "./support/tmp.mjs";
const { createLocalDomain, createLocalOwner, generateKeyPair, openLocalOwner } = await import("../dist/index.js");

async function handles(t) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "inspect-readers-")))), key = generateKeyPair("ed25519", "key:bea");
  const options = { historyFile: join(dir, "history.jsonl"), domain: createLocalDomain(), owner: "ops", controller: "operator", now: Date.now, witness: false };
  const writer = await createLocalOwner(options);
  await writer.createAgent({ id: "bea" });
  await writer.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: key.credential, expiresAt: Date.now() + 3_600_000 });
  const reader = openLocalOwner({ ...options, inspect: true });
  t.after(() => { reader.close(); writer.close(); });
  return { writer, reader };
}

test("runtimeSession on a read-only handle: null for a session that does not exist, and the same view as the writing handle", async (t) => {
  const { writer, reader } = await handles(t);
  assert.equal(reader.runtimeSession("session:nobody"), null);
  assert.deepEqual(reader.runtimeSession("session:bea"), writer.runtimeSession("session:bea"));
});

test("no method that the interface declares without a promise answers with one on a read-only handle", async (t) => {
  const file = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "owner.d.ts");
  const program = ts.createProgram([file], { module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, target: ts.ScriptTarget.ES2023, strict: true, skipLibCheck: true, noEmit: true, types: [] });
  const checker = program.getTypeChecker(), exported = checker.getExportsOfModule(checker.getSymbolAtLocation(program.getSourceFile(file)));
  const owner = checker.getDeclaredTypeOfSymbol(exported.find((s) => s.name === "LocalOwner"));
  const direct = owner.getProperties().filter((p) => checker.getTypeOfSymbol(p).getCallSignatures().some((s) => !/^Promise</.test(checker.typeToString(s.getReturnType())))).map((p) => p.name).filter((name) => name !== "close");
  assert.ok(direct.includes("runtimeSession") && direct.includes("authorize") && direct.length > 12, direct.join(" "));
  const { reader } = await handles(t), wrong = [];
  for (const name of direct) {
    let answer;
    try { answer = reader[name]("x"); } catch { continue; } // a refusal of the made-up argument is an answer too
    if (types.isPromise(answer)) { answer.catch(() => {}); wrong.push(name); }
  }
  assert.deepEqual(wrong, []);
});
