# Release assets

The release workflow copies the three public verifier components from this folder. It uses `pins.json` to build
`irontrellis-release-manifest.json`, which records the release commit and tree, npm tarballs, verifier components,
container parts and guest source.

## What is here

- **`verifier-keys/`**: three public verifier components (`app.vk`, `leaf.vk`, `internal-for-leaf.vk`) and their
  `SHA256SUMS`. They come from the earlier proof work on the proved program. They are kept here unchanged, so the
  release can publish them and the proof container can check its identity values against them. This folder records
  where they were used and kept. It does not say who generated them.
- **`pins.json`**: the fixed values a release names:
  - the guest source the proof container rebuilds (its own commit, tree and source archive). That is a separate
    repository, not this one;
  - the container's files;
  - the five expected identity values.

## What the files claim, and what they don't

- The verifier components are verifier files published with the release.
- The VM commitment among the expected identity values is evidence about them. It does not bind them to the rebuilt
  executable.
- The container rebuilds the program from source and checks its identity values. Nothing here makes a claim about
  proofs.

## Checking a release

The files arrive in two stages.

- **During publication.** The workflow attaches the npm tarballs, the three verifier components, the manifest and
  `SHA512SUMS`. The checksum list covers the tarballs, components and manifest. It excludes itself.
- **After publication.** The publisher attaches the container parts and, when published as a release file, the
  guest-source archive. The manifest records their sizes and SHA-256 hashes. These later files are outside `SHA512SUMS`.

To check a release:
1. Check the npm packages' signatures (`npm audit signatures`). The command checks that the registry's signatures and
   the provenance statements it finds are valid, and prints how many packages have them. It names no repository, workflow or
   commit, and compares none with this release. Compare those yourself in the provenance shown on the version's npm page.
2. Download every file of the release into one empty folder.
3. In a clone of the release tag, check them all:

   ```sh
   node scripts/release-manifest.mjs --verify-release <folder>
   ```

   - The manifest in the folder must regenerate byte for byte from the tag.
   - Every file the manifest names must be there, with its real size and hash.
   - `SHA512SUMS` must match the files it lists.
   - A missing, extra or altered file fails, and every problem is listed.
   - When the guest source is published as a repository, the command names that as a separate step: fetch the pinned
     commit there and check its tree.

Equal hashes show that these are the files the release names. They do not bind any source to an executable.

### For the publisher

Once all files are attached, start [Release assets check](../.github/workflows/release-assets-check.yml) manually
on `main` and enter the release tag, including the initial `v`. The run and the tag must point to the same commit.
The workflow downloads every release file and runs the command above.

Before accepting the release, confirm that the run passed. Open `binding.json` in the current attempt’s
`release-assets-binding-<attempt>` artifact. A failed check can also produce a record. Verify all three items.

1. `runId` and `runAttempt` match the run and its current attempt, and `verdict` is `passed`.
2. `tag` is the release tag, and both `headSha` and `tagCommit` equal the release commit.
3. `files` matches the complete set of attached files by name, byte count and SHA-256 hash.

`scripts/release-manifest.mjs` describes every check it makes and every refusal.
