// Two witnesses recorded an owner key change that this copy lost. "witness remove <one> --accept-loss" is refused because of the other
// one, and the other way round: the refusal's step names both in one command, and that command, run as printed, goes on. While the
// witnesses are away, the refusal says that they did not answer.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, rmSync } from "node:fs";
import { cliFor, diskHead, scratch, startProxy, startWitnessServer } from "./e2e-harness.mjs";

for (const all of [false, true]) {
  test(`two witnesses hold a key change that is lost here (${all ? "nothing of it is left" : "a new key file is gone"}): the printed step names both, and it works`, { timeout: 300_000 }, async (t) => {
    const space = scratch();
    t.after(() => space.cleanup());
    const history = space.path("history.jsonl"), cli = cliFor(history), sides = [];
    for (const name of ["ahead-1.witness", "ahead-2.witness"]) { const server = await startWitnessServer(space, { name }); sides.push({ server, proxy: await startProxy(space, server), held: [] }); }
    const [one, two] = sides, args = ({ server, proxy }) => [proxy.url, "--verifier-key", server.verifierKey, "--token", server.token];
    await cli.ok(["init", "--owner", "ops", "--witness", ...args(one)]);
    await cli.ok(["witness", "add", ...args(two)]);
    await cli.ok(["agent", "create", "agent:1"]);
    await cli.ok(["witness", "sync"]);
    const before = diskHead(history);
    for (const side of sides) side.proxy.before = (request) => {
      if (request.method !== "POST" || !request.path.endsWith("/key-events")) return undefined;
      side.held.push(request);
      return { status: 504, headers: { "content-type": "text/html" }, body: "late" };
    };
    const rotated = await cli(["owner", "rotate-key"], { json: true });
    assert.deepEqual([rotated.json.error?.context?.reason, diskHead(history)], ["ROTATION_OUTCOME_UNKNOWN", before], rotated.stdout);
    for (const { server, held } of sides) assert.equal((await fetch(new URL(held[0].url, server.url), { method: "POST", headers: { "content-type": "application/json" }, body: held[0].body })).status, 201);
    const staged = ["owner-key", "rotation", "owner-next-key"].map((name) => history + "." + name + ".pending.json");
    for (const path of all ? staged : staged.slice(0, 1)) rmSync(path);

    const remove = (urls) => cli(["witness", "remove", ...urls, "--accept-loss", "--reason", "the new key is lost"], { json: true });
    for (const { proxy } of sides) proxy.before = () => ({ status: 503, headers: {}, body: "" });
    const away = await remove([one.proxy.url]);
    assert.deepEqual([away.code, away.json.error.context.reason, away.json.error.context.cause], [1, "NO_LOSS", "NO_ANSWER"], away.stdout);
    assert.match(away.json.error.message, /^The witness gave no usable answer/);
    for (const { proxy } of sides) proxy.before = undefined;

    let step;
    for (const [first, other] of [[one, two], [two, one]]) {
      const refused = await remove([first.proxy.url]);
      step = refused.json.error?.nextStep ?? "";
      assert.deepEqual([refused.code, refused.json.error?.code], [1, "ROLLBACK_DETECTED"], refused.stdout);
      assert.ok(step.endsWith(`irontrellis witness remove ${first.proxy.url} ${other.proxy.url} --accept-loss --reason <text>.`), step);
    }
    assert.deepEqual(diskHead(history), before, "nothing was written");
    const words = /irontrellis (witness remove .*)\.$/.exec(step)[1].split(" ").map((word) => word === "<text>" ? "the new key is lost" : word);
    await cli.ok(words);
    await cli.ok(["agent", "create", "agent:after"]);
    assert.ok(!existsSync(staged[1]), "nothing of the key change is left");
  });
}
