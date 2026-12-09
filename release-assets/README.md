# Release assets

The files here are published with a release, next to the npm packages. Each release also carries
`irontrellis-release-manifest.json`, which lists every release file with its fingerprint.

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

A release has two kinds of files:
- **Files the release workflow attaches:** the npm tarballs, the verifier components, the manifest and `SHA512SUMS`.
  `SHA512SUMS` lists all of them.
- **Files uploaded after the workflow:** the container parts, and the guest-source archive when it is published as a
  release file. `SHA512SUMS` was written before these existed. The manifest names each of them by size and sha256.

To check a release:
1. Check the npm packages' provenance (`npm audit signatures`). It ties each package to this repository, the release
   workflow and the release's commit.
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

The project runs the same check as the "Release assets check" workflow, after the later files are uploaded. A release
counts as accepted only when that check passes.

`scripts/release-manifest.mjs` describes every check it makes and every refusal.
