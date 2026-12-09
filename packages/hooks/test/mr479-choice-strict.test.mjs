// MR-479 item 1 (Astra HIGH at 62a18e8c, named): route.ts writeChoice rewrites the WHOLE route choice file from what it read, so
// it reads it STRICTLY (paths.ts readPrivateJsonStrict): missing (ENOENT) starts empty; a file that could not be loaded (unreadable
// after a successful lstat, not JSON, not a route choice file) refuses, named, with the next step, before anything is written.
// Red at 62a18e8c: the lenient readPrivateJson answered undefined, writeChoice took that as an empty (corrupt) map and replaced the
// file, losing every other project's choice. The open/read failure is made by a stand-in on node:fs after the real lstat
// (openSync of the choice file, or readFileSync of its descriptor), synced into the ESM exports; no product seam.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { tracked } from "./support/tmp.mjs";

const route = await import("../dist/route.js");
const { choiceFile, STATE_HOME_ENV } = await import("../dist/paths.js");
const OTHER = { "/elsewhere": { choice: "declined", at: "2026-12-01T00:00:00.000Z" } };

function scratch(t, text) {
  const root = fs.realpathSync(tracked(fs.mkdtempSync(join(tmpdir(), "it-mr479-"))));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const env = { [STATE_HOME_ENV]: join(root, "state") };
  fs.mkdirSync(join(root, "state"), { recursive: true, mode: 0o700 });
  const file = choiceFile(env);
  if (text !== undefined) fs.writeFileSync(file, text, { mode: 0o600 });
  return { root, env, file, project: join(root, "project") };
}
const listing = (dir) => fs.readdirSync(dir).sort();
/** Runs `run` with `name` (openSync of `target`, or readFileSync of a descriptor) throwing `code`; the thrown error. */
function failing(target, name, code, run) {
  const real = fs[name], abs = resolve(target), state = { hits: 0 };
  fs[name] = function (p, ...rest) {
    const hit = name === "openSync" ? typeof p === "string" && resolve(p) === abs : typeof p === "number";
    if (hit) { state.hits += 1; throw Object.assign(new Error(code + ": stand-in, " + name), { code, errno: -1, syscall: name === "openSync" ? "open" : "read" }); }
    return real.call(this, p, ...rest);
  };
  syncBuiltinESMExports();
  let thrown;
  try { run(); } catch (error) { thrown = error; } finally { fs[name] = real; syncBuiltinESMExports(); }
  assert.ok(state.hits > 0, "premise: the read met the stand-in after a successful lstat (" + name + " " + code + ")");
  return thrown;
}
const refusedWith = (thrown, why) => {
  assert.equal(thrown?.name, "HookError", "a named refusal: " + (thrown?.message ?? "nothing thrown"));
  assert.match(thrown.message, new RegExp("^the route choice file .* could not be loaded \\(" + why + "\\); nothing was written: fix it or move it aside, then choose again$"));
};
const VALID = JSON.stringify({ version: "irontrellis-route-choice/1", projects: OTHER }, null, 2) + "\n";

for (const [name, code, why] of [["openSync", "EACCES", "it cannot be opened \\(EACCES\\)"], ["openSync", "EIO", "it cannot be opened \\(EIO\\)"], ["readFileSync", "EIO", "it cannot be read \\(EIO\\)"]]) {
  test(`MR-479 writeChoice: a choice file whose ${name} fails with ${code} after a successful lstat is refused; every entry and the bytes are unchanged`, (t) => {
    const { root, env, file, project } = scratch(t, VALID);
    const before = fs.readFileSync(file), files = listing(join(root, "state"));
    const thrown = failing(file, name, code, () => route.writeChoice(env, project, "use-hook", Date.now()));
    refusedWith(thrown, why);
    assert.deepEqual(fs.readFileSync(file), before, "the file's bytes are unchanged (62a18e8c: it was replaced from an empty map)");
    assert.deepEqual(JSON.parse(fs.readFileSync(file, "utf8")).projects, OTHER, "the other project's choice is kept");
    assert.deepEqual(listing(join(root, "state")), files, "no temporary file left");
  });
}

for (const [label, text, why] of [["not JSON", "not json\n", "it is not valid JSON"], ["JSON that is not a route choice file", JSON.stringify({ version: "something-else/1", projects: OTHER }) + "\n", "it is not a route choice file"]]) {
  test(`MR-479 writeChoice: a choice file that is ${label} is refused, unchanged`, (t) => {
    const { env, file, project } = scratch(t, text);
    let thrown; try { route.writeChoice(env, project, "use-hook", Date.now()); } catch (error) { thrown = error; }
    refusedWith(thrown, why);
    assert.equal(fs.readFileSync(file, "utf8"), text, "unchanged");
  });
}

test("MR-480 writeChoice: a choice file that parses only PARTLY (one entry is not a route choice) is refused; the bytes are unchanged", (t) => {
  // Red at ee58edb3: the bad entry was dropped silently and the file written back without it.
  const text = JSON.stringify({ version: "irontrellis-route-choice/1", projects: { ...OTHER, "/bad": { choice: "maybe", at: 5 } } }, null, 2) + "\n";
  const { env, file, project } = scratch(t, text);
  let thrown; try { route.writeChoice(env, project, "use-hook", Date.now()); } catch (error) { thrown = error; }
  refusedWith(thrown, "it holds 1 entry that is not a route choice");
  assert.equal(fs.readFileSync(file, "utf8"), text, "unchanged");
});

test("MR-479 writeChoice contrast: a missing file starts empty; a loaded one keeps the other projects' choices", (t) => {
  const fresh = scratch(t);
  route.writeChoice(fresh.env, fresh.project, "use-hook", Date.now());
  assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(fresh.file, "utf8")).projects), [fresh.project]);
  const kept = scratch(t, VALID);
  route.writeChoice(kept.env, kept.project, "declined", Date.now());
  const projects = JSON.parse(fs.readFileSync(kept.file, "utf8")).projects;
  assert.deepEqual(projects["/elsewhere"], OTHER["/elsewhere"], "the other project's choice is kept");
  assert.equal(projects[kept.project].choice, "declined");
});
