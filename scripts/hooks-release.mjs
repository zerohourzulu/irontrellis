// One build-time choice shared by the source, npm and release-tar checks.
// After changing the choice, regenerate the two manifest fields with
// node scripts/hooks-release.mjs --sync and review the source inventory.
// There is no runtime or environment override. This does not qualify C.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const shipNativeLauncher = false;
const nodeFiles = ["hook-launch.mjs", "bin/guard-events.mjs", "bin/guard-events.d.mts", "bin/irontrellis-hook.mjs", "bin/irontrellis-hook-client.mjs"];
export const sibling = "bin/irontrellis-hook-c-v2.mjs";
export const header = version => `#!/usr/bin/env node\n// framed stdin input2\nconst clientBuild = "${version}";\n`;

export function hooksRelease(includeNative) {
  const files = Object.freeze(includeNative ? [...nodeFiles, sibling] : [...nodeFiles]);
  const executableFiles = includeNative ? ["./" + sibling] : undefined;
  const why = includeNative ? "required for this release" : "excluded from this release";
  // No native build has qualified for this release. Checking paths and
  // executable modes alone cannot qualify a launcher. All three release
  // checks validate the manifest before accepting a layout.
  const qualification = includeNative ? ["No native Hooks launcher is qualified for this release."] : [];
  function manifestProblems(manifest) {
    const problems = [...qualification];
    const listed = (manifest.files ?? []).map(path => path.replace(/^\.\//, ""));
    const bin = listed.filter(path => path === "hook-launch.mjs" || path === "bin" || path.startsWith("bin/"));
    for (const path of nodeFiles) if (!bin.includes(path)) problems.push(`files must list ${path}`);
    if (bin.includes(sibling) !== includeNative) problems.push(`files: ${sibling} is ${why}`);
    if (bin.some(path => !nodeFiles.includes(path) && path !== sibling) || new Set(bin).size !== bin.length) {
      problems.push("files must list individual Hooks launcher paths exactly once");
    }
    if (JSON.stringify(manifest.publishConfig?.executableFiles) !== JSON.stringify(executableFiles)) {
      problems.push(`publishConfig.executableFiles: ${sibling} is ${why}`);
    }
    const targets = typeof manifest.bin === "string" ? [manifest.bin] : Object.values(manifest.bin ?? {});
    if (targets.some(target => target.replace(/^\.\//, "") === sibling)) problems.push(`${sibling} must stay private`);
    return problems;
  }
  // npm supplies paths and modes. The release verifier additionally has
  // the bytes from the pnpm archive and checks the exact version marker.
  function memberProblems(members, version, archive) {
    const problems = [];
    for (const path of nodeFiles) if (!members.has(path)) problems.push(`missing Node file: ${path}`);
    if (members.has(sibling) !== includeNative) problems.push(`packed ${sibling} is ${why}`);
    const entry = members.get(sibling);
    if (entry) {
      if (archive && !entry.data.toString("utf8").startsWith(header(version))) {
        problems.push(`${sibling} lacks the marker for ${version}`);
      }
      const required = archive ? 0o111 : process.platform === "win32" ? 0 : 0o100;
      if ((entry.mode & required) !== required) problems.push(`${sibling} is mode ${entry.mode.toString(8)}, not executable`);
    }
    return problems;
  }
  return Object.freeze({ files, manifestProblems, memberProblems });
}

export const hooksPackage = hooksRelease(shipNativeLauncher);

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url && process.argv[2] === "--sync") {
  const path = new URL("../packages/hooks/package.json", import.meta.url);
  const source = readFileSync(path, "utf8");
  const original = JSON.parse(source);
  const files = original.files.filter(name => name !== sibling && name !== "./" + sibling);
  if (shipNativeLauncher) files.push(sibling);
  const publish = { ...original.publishConfig };
  if (shipNativeLauncher) publish.executableFiles = ["./" + sibling];
  else delete publish.executableFiles;
  const updated = source.replace(/"files":\s*\[[^\]]*\]/, '"files": ' + JSON.stringify(files))
    .replace(/"publishConfig":\s*\{[^{}]*\}/, '"publishConfig": ' + JSON.stringify(publish));
  const problems = hooksPackage.manifestProblems(JSON.parse(updated));
  if (problems.length) throw new Error(problems.join("\n"));
  if (JSON.stringify(JSON.parse(updated)) !== JSON.stringify({ ...original, files, publishConfig: publish })) {
    throw new Error("unexpected Hooks manifest layout");
  }
  if (JSON.stringify(original) !== JSON.stringify(JSON.parse(updated))) writeFileSync(path, updated);
}
