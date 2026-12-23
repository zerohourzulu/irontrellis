// pnpm hooks for release packing only: `pnpm pack --config.pnpmfile=<this file>` (release.yml).
//
// pnpm 11 rewrites dependency specs concurrently (p-map-values) and inserts each key into the packed map when its
// lookup finishes. Plain specs finish at once; each `workspace:*` spec waits for a read of that package's
// package.json, and those reads finish in any order. So two packs of one package can list its workspace
// dependencies in a different order: a different package.json, tarball and sha512.
//
// `beforePacking` runs after that rewrite and fixes the order: the specs that were plain in the source first, then
// the ones that were `workspace:`, each group in source order. That is the order pnpm writes when the reads finish in
// source order, so the published layout is kept; only the run-to-run variation goes.
//
// It is passed with --config.pnpmfile instead of living in a root .pnpmfile.cjs, so installs, and the lockfile's
// pnpmfileChecksum, are unaffected.
"use strict";
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

/** `manifest` with each dependency map in a fixed order derived from `source` (keys `source` lacks go last, sorted). */
function restoreDependencyOrder(manifest, source) {
  for (const field of FIELDS) {
    const deps = manifest[field];
    if (!deps || typeof deps !== "object") continue;
    const sourceDeps = source?.[field] ?? {};
    const order = Object.keys(sourceDeps);
    const rank = (key) => {
      if (!order.includes(key)) return [2, 0];
      return [String(sourceDeps[key]).startsWith("workspace:") ? 1 : 0, order.indexOf(key)];
    };
    const keys = Object.keys(deps).sort((a, b) => {
      const [ga, ia] = rank(a);
      const [gb, ib] = rank(b);
      return ga - gb || ia - ib || (a < b ? -1 : a > b ? 1 : 0);
    });
    manifest[field] = Object.fromEntries(keys.map((key) => [key, deps[key]]));
  }
  return manifest;
}

// Development condition maps belong to the checkout. In the release archive
// both Node and TypeScript resolve only the compiled inert module. Reject a
// changed map rather than silently discarding any new public export.
function releaseManifest(manifest) {
  const condition = "irontrellis-test";
  const map = manifest.imports?.["#test-seams"];
  if (map !== undefined) {
    if (Object.keys(map).join(",") !== "types,irontrellis-test,default" ||
        !["./src/seams-inert.ts", "./dist/seams-inert.d.ts"].includes(map.types) ||
        map[condition] !== "./test/support/seams-live.mjs" || map.default !== "./dist/seams-inert.js") {
      throw new Error("Unexpected checkout test import in " + manifest.name);
    }
    manifest.imports = { ...manifest.imports, "#test-seams": { types: "./dist/seams-inert.d.ts", default: map.default } };
  }
  if (manifest.name === "@ramex-labs/irontrellis") {
    const kept = { ...manifest.exports };
    for (const [key, target] of [["./internal-format1", "./dist/internal-format1.js"], ["./test-seams", "./test/support/seams-live.mjs"]]) {
      if (JSON.stringify(kept[key]) !== JSON.stringify({ [condition]: target })) throw new Error("Unexpected checkout export " + key);
      delete kept[key];
    }
    manifest.exports = kept;
  }
  if (JSON.stringify(manifest).includes(condition)) throw new Error("Unexpected test condition in " + manifest.name);
  // These commands refer to checkout files. A release is the verified
  // archive itself. Never leave a relative checkout hook in an archive.
  for (const event of ["prepublishOnly", "prepack"]) {
    if (!Object.hasOwn(manifest.scripts ?? {}, event)) continue;
    if (manifest.scripts[event] !== "node ../../scripts/require-release-archive.cjs") {
      throw new Error("Unexpected release lifecycle in " + manifest.name);
    }
    delete manifest.scripts[event];
  }
  if (["./test-seams", "./internal-format1"].some(key => Object.hasOwn(manifest.exports ?? {}, key)) ||
      /seams-live|account-preload|test\/support/.test(JSON.stringify(manifest))) {
    throw new Error("Unexpected test binding in " + manifest.name);
  }
  return manifest;
}

module.exports = {
  hooks: {
    beforePacking(manifest, dir) {
      return restoreDependencyOrder(releaseManifest(manifest), JSON.parse(readFileSync(join(dir, "package.json"), "utf8")));
    },
  },
  restoreDependencyOrder,
};
