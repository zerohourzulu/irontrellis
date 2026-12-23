// Ordinary package layouts only. The source, npm dry run and pnpm
// verification call these same functions. No installation or compilation.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { hooksPackage, hooksRelease, shipNativeLauncher, sibling } from "./hooks-release.mjs";

const manifest = JSON.parse(readFileSync(new URL("../packages/hooks/package.json", import.meta.url)));
const publicFiles = ["hook-launch.mjs", "bin/guard-events.mjs", "bin/guard-events.d.mts",
  "bin/irontrellis-hook.mjs", "bin/irontrellis-hook-client.mjs"];

test("the Hooks manifest agrees with the release choice", () => {
  assert.equal(shipNativeLauncher, false);
  assert.deepEqual(hooksPackage.files, publicFiles);
  assert.deepEqual(hooksPackage.manifestProblems(manifest), []);
  assert.equal(manifest.files.includes(sibling), shipNativeLauncher);
  assert.equal(manifest.publishConfig.executableFiles?.includes("./" + sibling) ?? false, shipNativeLauncher);
});

for (const enabled of [false, true]) {
  const policy = hooksRelease(enabled);
  for (const includes of [false, true]) {
    test(`Hooks packaging with native scope ${enabled} and native member ${includes}`, () => {
      const files = includes ? [...publicFiles, sibling] : publicFiles;
      const declaration = {
        files, bin: manifest.bin,
        publishConfig: includes ? { executableFiles: ["./" + sibling] } : {},
      };
      const members = new Map(files.map(path => [path, { mode: 0o755 }]));
      const reason = enabled ? "required for this release" : "excluded from this release";
      const expected = enabled === includes ? [] : [`packed ${sibling} is ${reason}`];
      const problems = enabled ? ["No native Hooks launcher is qualified for this release."] : [];
      if (enabled !== includes) problems.push(
        `files: ${sibling} is ${reason}`,
        `publishConfig.executableFiles: ${sibling} is ${reason}`,
      );
      assert.deepEqual(policy.manifestProblems(declaration), problems);
      assert.deepEqual(policy.memberProblems(members, manifest.version, false), expected);
      if (includes) {
        const data = readFileSync(new URL("../packages/hooks/" + sibling, import.meta.url));
        members.set(sibling, { mode: 0o755, data });
      }
      assert.deepEqual(policy.memberProblems(members, manifest.version, true), expected);
    });
  }
}
