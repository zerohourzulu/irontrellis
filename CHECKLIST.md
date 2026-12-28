# Release checklist

Follow this checklist to publish IronTrellis (formerly Continuity) 1.0.0-rc.5. The eleven npm packages, witness container image and two MCP Registry entries share the release version. The Python verifier keeps its own version, `1.0.0rc1`. Section D covers the later move to 1.0.0.

Pushing a version tag starts two GitHub workflows. `release.yml` publishes the npm packages and a GitHub release. `docker-witness.yml` publishes the witness image. After the remaining files are uploaded, start **Release assets check** manually (step 12). The other manual steps cover decisions (section 0), identity and accounts (sections A and B), checks before tagging, local Python packaging, MCP Registry uploads and cleanup (section C).

## Why the order matters

Two things can't be taken back once they are published:

- **Names.** A published npm name cannot be taken back. If the name has to change, it changes before the first publish (section 0, item 1).
- **The history format.** Format 2 was released with 1.0.0-rc.2. Histories written by 1.0.0-rc.2 keep their verdicts: later versions read them exactly as 1.0.0-rc.2 does, or refuse them, and rule fixes after 1.0.0-rc.2 come as a new format.

Two of the items fix problems the September 2026 evaluation found in the Continuity repository and its npm packages: commits under nine author identities (section A), and a `latest` tag that pointed at an old preview, so the quickstart failed when followed literally (section B). They come first because they are cheap, and because first impressions happen once.

```mermaid
flowchart TD
  decide["0 · Make the decisions before the first publish"] --> identity["A · Set one git identity"]
  identity --> checks["C · Steps 1 to 11, before tagging"]
  checks --> tag["C · Step 12: push the tag v<version>"]
  tag --> npmrel["release.yml sets both npm tags and creates a GitHub pre-release"]
  tag --> img["docker-witness.yml: the witness image, built, pushed and signed"]
  npmrel --> uploads["Attach the remaining release files"]
  uploads --> assets["Run Release assets check manually and confirm it passed for this release"]
  assets --> cleanup["C · Step 13: after publishing (commands in section B)"]
  img --> cleanup
  cleanup --> promote["D · From the release candidate to 1.0.0"]
  classDef default fill:#F3F2EE,stroke:#15181C,color:#15181C
  classDef forge fill:#F3F2EE,stroke:#E8692A,stroke-width:3px,color:#15181C
  class tag forge
```

## 0. Decisions before the first publish

1. **Name clearance.** `IronTrellis` has not been cleared against trademark registers (`brand/README.md` says so). Search USPTO, EUIPO and WIPO for `IronTrellis` and `Iron Trellis` in classes 9 and 42, and check the npm scope and unscoped names, the PyPI name, the GitHub name and the domains. If the name fails, the rename is mechanical (package names, commands, `server.json`, the brand kit), but it must happen before the first publish: a published npm name cannot be taken back.

2. **npm scope and publishing.** Confirm that RAmEx Labs owns `@ramex-labs` and controls the unscoped `irontrellis` CLI package. Check the trusted publisher settings for each package against section B.

3. **Repository.** Create `zerohourzulu/irontrellis`, or transfer and rename `zerohourzulu/continuity` and make this tree its new default branch (the redirect from the old name is then automatic). Either way, archive the Continuity history:
   - a final tag;
   - a one-paragraph notice at the top of its README, pointing at IronTrellis and docs/MIGRATION.md;
   - the archived flag on GitHub.

   Do not delete it: it is the provenance of the reference engine and the legacy vectors.

4. **Older deployments.** New histories are format 2. Existing `continuity-event/0.2` and format-1 files open read only: every question and `verify` works, and every write is refused with `FORMAT_READ_ONLY`. Migrate each one (`irontrellis migrate <source> <target>`, with `--accept-unpinned-source` for a Continuity file, after checking the source against a copy you trust), and point hooks, gateways and scripts at the target. Write the plan for each deployment into its runbook.

5. **Rekor.** The Rekor anchor now speaks Rekor v2 and has run against local rekor-tiles servers (Ed25519 and ECDSA log keys) and the public Sigstore staging log (recorded test data in `packages/core/test/fixtures/rekor-staging-20261104/`). Decide whether to exercise it against the public production instance, and keep or drop the experimental label for 1.0.0 (section D). Chain anchoring has its own limit: this release's `verify` checks Rekor receipts offline and local anchor-log entries, but not anchors on a public chain (the anchor outbox's check produces no report), and the separate tools used for the demonstration anchoring records report `TRUSTED_NODE` only ([known issues 54 and 71](docs/records/KNOWN-ISSUES-r4.md)).

6. **Codex ask semantics.** Codex CLI does not honor `permissionDecision: "ask"`, so the hook turns an ask into `askFallback` (deny by default). Decide whether that default stays, and whether to report the gap upstream.

7. **The hook's boundary.** On one OS user the hook is a tripwire, not a boundary ([docs/SECURITY.md](docs/SECURITY.md) §2). Decide whether to automate and test the separate-OS-user or signer set-up ([docs/CUSTODY.md](docs/CUSTODY.md) §8), or to keep documenting it as the operator's job. Two more limits of the hook in this release bear on this:
   - it needs the single owner key beside the history (`<history>.owner-key.json`), so it can't yet be used with multi-signature or offline owner keys;
   - its protective rules, which guard IronTrellis's own files and commands, deny a call before the history is opened, so this release neither records nor counts those refusals.

8. **Witness defaults per deployment.** At least one remote witness must run in a trust domain the agent hosts cannot write (docs/WITNESS.md §4: DNS and TLS, backups, the checkpoint key offline, monitoring), with its verifier key and registration tokens distributed out of band. Choose each binding's policy: `quorum`, `maxUnwitnessedEvents` and `requireOnOpen` are signed into the binding, and `mode` is kept beside it. `init --witness` takes only `--mode` and `--no-require-on-open` (quorum 1 and at most 1,000 unwitnessed events by default); `witness add` also takes `--quorum` and `--max-unwitnessed`.

   When you set `maxUnwitnessedEvents`, know that hook and gateway writes (refusals and effects) neither count toward it nor are refused by it. They are appended without an owner attestation or a witness statement, and stay unattested and unwitnessed until the owner's next write or checkpoint.

9. **The playground and website.** They are not in this repository. Decide where they live, and point them at `@ramex-labs/irontrellis`.

## A. One git identity

**The problem.** The Continuity repository's 31 commits were made under nine author identities:

- four placeholder addresses: `Continuity contributors <staging@continuity.invalid>`, `RAmEx Labs <development@continuity.invalid>`, `Continuity Root Developer <continuity@local.invalid>` and `Continuity staging <staging@continuity.invalid>`;
- a personal name with a local machine hostname (`USER@MACHINE.lan`);
- two `users.noreply.github.com` addresses;
- and two others.

Placeholder `.invalid` addresses cannot be signed or verified, a hostname leaks the machine, and a personal name contradicts the intent to publish as RAmEx Labs. Open-source maintainers read this as a repository that is not looked after.

**The solution.** If the public repository starts from a fresh history, its first commit can already be right. Use one identity for every commit: `RAmEx Labs <EMAIL>`, where the owner fills in the address. The history already contains `opensource@ramex.com` as one candidate. Whichever address is chosen must be one the organization controls and can add to a GitHub account, so that commits are attributed and signatures verify.

Set it for this repository, not globally, so personal work elsewhere is unaffected:

```sh
cd irontrellis
git config user.name  "RAmEx Labs"
git config user.email "EMAIL"
```

Sign every commit. SSH signing is the least setup if the key already exists; GPG works the same way, with `gpg.format` unset and `user.signingkey` set to the key id.

```sh
git config gpg.format ssh
git config user.signingkey ~/.ssh/irontrellis-release.pub     # add the same public key to GitHub as a *signing* key
git config commit.gpgsign true
git config tag.gpgsign true
```

If Continuity's history is ever imported (for example, to keep the reference engine's provenance in one place), unify the old identities with a `.mailmap` at the repository root. It rewrites how `git log` and `git shortlog` display them, without rewriting the commits:

```
RAmEx Labs <EMAIL> Continuity contributors <staging@continuity.invalid>
RAmEx Labs <EMAIL> Continuity staging <staging@continuity.invalid>
RAmEx Labs <EMAIL> RAmEx Labs <development@continuity.invalid>
RAmEx Labs <EMAIL> Continuity Root Developer <continuity@local.invalid>
RAmEx Labs <EMAIL> Continuity Release Preparation <continuity@users.noreply.github.com>
RAmEx Labs <EMAIL> Continuity <continuity@users.noreply.github.com>
RAmEx Labs <EMAIL> RAmEx Labs <zerohourzulu@users.noreply.github.com>
RAmEx Labs <EMAIL> RAmEx Labs <opensource@ramex.com>
RAmEx Labs <EMAIL> <USER@MACHINE.lan>
```

**Configure the commit identity check.** List each approved identity on a separate line in `.github/allowed-identities.txt`. Replace `EMAIL` with the approved address.

```
RAmEx Labs <EMAIL>
```

The `commit-identity` job in [CI](.github/workflows/ci.yml) runs on pull requests and pushes to `main` or `master`. A manual CI run skips this job. A version tag does not start this workflow.

If the identity file is missing, the job fails. If the file contains only comments or blank lines, the job succeeds with a notice that it skipped the check. Look for the commit count in the job output before reporting that CI checked the addresses.

| Event | Commits checked with a populated list |
|---|---|
| Pull request | `base..head` |
| Push when the runner has the previous commit | `before..after`, including on a force push |
| Push that creates a branch or whose previous commit is unavailable to the runner | All commits reachable from `after` |

The job compares both the author and committer addresses with the list, ignoring case. It uses Git’s raw `%ae` and `%ce` fields, so a `.mailmap` does not change the result. Either address outside the list fails the check.

The job checks identities, not signatures. Signing is still recommended: turn on the branch protection rules "Require signed commits" and "Require linear history" on the default branch, which GitHub enforces on push. If you want CI to check signatures as well, add a step like this to the `commit-identity` job. It needs the signers' public keys to be known to git on the runner for `G`; `U` means a good signature whose key git has no trust information for.

```yaml
      - name: every commit is signed
        run: |
          set -euo pipefail
          range="${{ github.event.pull_request.base.sha || github.event.before }}..${{ github.event.pull_request.head.sha || github.event.after }}"
          if git log --format='%H %G?' "$range" | grep -v ' [GU]$'; then echo "unsigned commits above"; exit 1; fi
```

Squash-merging through the GitHub UI produces commits authored by the PR author and committed by GitHub. So either merge with fast-forward from a signed local branch, or list `GitHub <noreply@github.com>` in `.github/allowed-identities.txt` and accept that merge commits carry the GitHub-verified identity of the merger.

## B. npm dist-tags, deprecation and provenance

**The problem.** At the time of the evaluation, `latest` for `@ramex-labs/continuity`, `@ramex-labs/continuity-mcp` and `@ramex-labs/continuity-mcp-gateway` pointed at `0.3.0-preview.6`, and for `@ramex-labs/continuity-remote` at `0.3.0-preview.1`. The documentation described preview.8 and preview.9, and only the `preview` tag was current. A plain `npm install @ramex-labs/continuity` therefore gave a package without the `/attempts` entry point the examples used, and the quickstart failed when followed literally. The packages carried registry signatures but no provenance attestations.

**How the tags move.** The release workflow publishes each new tarball under the initial tag below. After checking the bytes served by npm, it points both `latest` and `next` at the release and checks both tags for every package. A default npm install can therefore select a pre-release. The witness image has its own tags.

| Version | Initial npm tag | Witness image tags | GitHub release |
|---|---|---|---|
| With a hyphen, such as `1.0.0-rc.3` | `next` | `<version>` and `next` | Pre-release |
| Stable, such as `1.0.0` | `latest` | `1.0.0`, `1.0` and `latest` | Release |

`release.yml` packs every publishable package once, checks exactly those tarballs, and publishes those same files. It never rebuilds or repacks:

```mermaid
flowchart TD
  tag["Push the tag v<version>"]
  subgraph sgVerify["verify job"]
    v1["The tag's commit is on main. One version everywhere, matching the tag, with complete release notes"] --> v2["Build, lint and check-pack"]
    v2 --> v3["Pack every publishable package once, and record SHA512SUMS"]
    v3 --> v4["verify-install installs and runs exactly those tarballs"]
    v4 --> v5["Generate and check the manifest, then add its checksum and the verifier checksums to SHA512SUMS"]
  end
  t1["test job: Node 24 and 22, with the conformance runs"]
  subgraph sgPublish["publish job, in the npm environment"]
    p1["The tarballs still match SHA512SUMS"] --> p2["npm publish each tarball with provenance, under next or latest, the core first"]
    p2 --> p3["Verify the served bytes, then set and check both npm tags"]
  end
  g1["GitHub release with the CHANGELOG entry, tarballs, verifier components, manifest and SHA512SUMS"]
  tag --> v1
  v5 --> t1
  t1 --> p1
  p3 --> g1
  classDef default fill:#F3F2EE,stroke:#15181C,color:#15181C
  classDef forge fill:#F3F2EE,stroke:#E8692A,stroke-width:3px,color:#15181C
  class tag forge
```

The install check in the verify job is `scripts/verify-install.mjs --tarballs`. The publish step runs `npm publish <file>.tgz --provenance --access public --tag …`, after checking each tarball's sha512 against the verified list. Provenance needs `id-token: write` (already in the workflow) and a public repository. Publishing uses npm trusted publishing (OIDC): each package's trusted publisher on npmjs.com names this repository, `release.yml` and the `npm` environment, and no npm token is stored or used. The attestation links the tarball to the exact commit and workflow run, and `npm audit signatures` verifies it on the consumer's side. Publishing from a laptop would produce no attestation; do not.

Tag the release commit on `main`. Keep `main` at that commit until you start **Release assets check** in step 12. The verify job of `release.yml` and the publish job of `docker-witness.yml` stop if the tag's commit is not on `main`. This catches a mistake. It doesn't stop someone who may create `v*` tags, because GitHub runs the workflow file of the tagged commit.

```sh
node scripts/check-versions.mjs            # <version> everywhere
node scripts/release-notes.mjs --check    # finish all draft notes before tagging
git tag -s v<version> -m "IronTrellis <version>"
git push origin v<version>                # starts both tag workflows
```

Then verify what the registry serves, for every package:

```sh
for p in @ramex-labs/irontrellis irontrellis @ramex-labs/irontrellis-hooks @ramex-labs/irontrellis-mcp-gateway @ramex-labs/irontrellis-mcp @ramex-labs/irontrellis-witness @ramex-labs/irontrellis-agent-shims @ramex-labs/irontrellis-anchor-outbox @ramex-labs/irontrellis-managed-agents @ramex-labs/irontrellis-remote @ramex-labs/irontrellis-remote-tools; do
  npm view "$p" dist-tags
done
```

`npm audit signatures` checks the packages installed in the current project, not one named on its command line, so check the signatures and provenance from a scratch project:

```sh
mkdir irontrellis-sigcheck && cd irontrellis-sigcheck && npm init -y
npm install @ramex-labs/irontrellis@<version> irontrellis@<version> @ramex-labs/irontrellis-hooks@<version> @ramex-labs/irontrellis-mcp-gateway@<version> @ramex-labs/irontrellis-mcp@<version> @ramex-labs/irontrellis-witness@<version> @ramex-labs/irontrellis-agent-shims@<version> @ramex-labs/irontrellis-anchor-outbox@<version> @ramex-labs/irontrellis-managed-agents@<version> @ramex-labs/irontrellis-remote@<version> @ramex-labs/irontrellis-remote-tools@<version>
npm audit signatures
```

Check that both `next` and `latest` point to `<version>` on all eleven packages. If either differs, review the workflow’s tag update and its verification before proceeding. Never republish a version to move a tag.

**Deprecate the old packages,** so that every install and every `npm view` says where to go. Deprecating a whole package (no version range) marks every version, and the message is shown on install:

```sh
npm deprecate @ramex-labs/continuity             "Continuity is now IronTrellis: npm install @ramex-labs/irontrellis — see https://github.com/zerohourzulu/irontrellis/blob/main/docs/MIGRATION.md"
npm deprecate @ramex-labs/continuity-mcp         "Continuity is now IronTrellis: npm install @ramex-labs/irontrellis-mcp — see https://github.com/zerohourzulu/irontrellis/blob/main/docs/MIGRATION.md"
npm deprecate @ramex-labs/continuity-mcp-gateway "Continuity is now IronTrellis: npm install @ramex-labs/irontrellis-mcp-gateway — see https://github.com/zerohourzulu/irontrellis/blob/main/docs/MIGRATION.md"
npm deprecate @ramex-labs/continuity-remote      "Continuity is now IronTrellis: npm install @ramex-labs/irontrellis-remote — see https://github.com/zerohourzulu/irontrellis/blob/main/docs/MIGRATION.md"
```

Do not unpublish them: existing installs and the evaluation's reproduction script depend on the exact versions. Leave the old `preview` tags where they are; after deprecation they are documentation, not a path anyone should take.

**Reserve the unscoped names the docs mention.** The commands `irontrellis-hook`, `irontrellis-witness`, `irontrellis-mcp-gateway` and `irontrellis-evidence` are bins of scoped packages. A plain `npx irontrellis-hook` outside a project therefore resolves to an unscoped npm package of that name, which anyone could register. The docs recommend `npx --no-install …` or `npx -p @ramex-labs/irontrellis-hooks …`, but reserve the four names before or with the release: a placeholder package under each, owned by the same account, whose README and `npm deprecate` message point at the scoped package. (`irontrellis` itself is the CLI's real package.)

**The witness container image.** The same `v*` tag starts the [witness image workflow](.github/workflows/docker-witness.yml).

1. The workflow builds `ghcr.io/zerohourzulu/irontrellis-witness` for `linux/amd64` and `linux/arm64`. It loads the `linux/amd64` image locally for a smoke test.
2. The publish job pushes both builds with SLSA provenance and an SBOM. It runs in the `ghcr` environment with `packages: write` and `id-token: write`. It builds without the caches that other runs can write.
3. The job signs the image index by digest with cosign (keyless, GitHub OIDC) and verifies the signature.
4. It pulls the `linux/amd64` image by the published index digest and smoke-tests it. The workflow does not smoke-test `linux/arm64`.

Use the witness image column in the table above. Before the tag, create the `ghcr` environment (add protection rules if a release needs an approval), and pin the base image by digest (`NODE_IMAGE` in the workflow; the header of `packages/witness/deploy/Dockerfile` gives the procedure). After the first push, make the package public in the organization's GitHub Packages settings and link it to the repository. Then verify what was pushed:

```sh
cosign verify ghcr.io/zerohourzulu/irontrellis-witness:<version> \
  --certificate-identity https://github.com/zerohourzulu/irontrellis/.github/workflows/docker-witness.yml@refs/tags/v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker buildx imagetools inspect ghcr.io/zerohourzulu/irontrellis-witness:<version>
```

## C. Before tagging

In this order. Each step is a command or a yes/no; a "no" stops the release.

1. **Version.** Run `node scripts/check-versions.mjs`. Check the release version in each publishable `package.json`, both `server.json` files and their npm references, and the newest changelog entry. Check the shared Node engine requirement, license and shipped files. Keep `python/pyproject.toml` and `python/src/irontrellis/__init__.py` at `1.0.0rc1`, the frozen version expected by both the version and install checks.

   Two kinds of entry name the version of the tree being prepared, because a check refuses any other release name before the bump: an `ACCEPTED-CHANGES.json` entry added since the last release (`conformance/history-corpus`) names it in `since`; set it to the new version. A `packages/core/src/format-releases.ts` entry first read by this release names `IRONTRELLIS_RELEASE`, which then becomes the new version by itself; at the next bump, write this release's version into it first, so it keeps naming the release that introduced the label.

2. **CHANGELOG.** Put a single `## [<version>] — <title>` entry first. Finish the heading and body, including every field marked with ⟦ and ⟧. Run `node scripts/release-notes.mjs --check`. Both tag workflows check the current entry for draft markers and a nonempty body. Preview the exact GitHub release body with `node scripts/release-notes.mjs --print` and review the text against the release evidence. Account for any new root exports, including `currentAdmittedDenial`, `visibleAdmissionLapses` and `hasAdmissionDispatchEvidence`, in the release's API surface and version assessment when this change is accepted.

   **Release links.** Use full URLs with the release tag for repository files in the release notes. Check the paths and section headings against the release commit. Open the links from the release page after publication.

   **Commissioning documents.** Check that the [disclosure](docs/COMMISSIONING-DISCLOSURE.md), its acknowledgement, the [install checklist](docs/INSTALL-CHECKLIST.md) and the packages name the same release. Check the hook examples against the [operator guide](docs/OPERATOR.md#reinstall-coding-agent-hooks). Compute the disclosure’s SHA-256 fingerprint from the exact file included in the release.

   **Test results.** For each result quoted in the README or release notes, identify the tested commit, platform and runtime. Keep package and fresh-install counts separate. Include failures and skips. Label results from earlier releases with their own versions.

   **Session timing for 1.0.0-rc.4.** We omitted the session timing run. Check that the release notes say session timing was not measured on Linux or macOS and that Cursor was not timed. Keep the two earlier Linux measurements with their original commits. Include no timing table or figures from the trial.

   Compare the release changes with the approved list and check that package contents are unchanged. Rerun the documentation, pin and coherence checks and the full script tests on both Node.js versions.

   **Hook advisories for 1.0.0-rc.4.** Check the frozen packages and installed entries for each claim. Compare the changelog with the draft release notes extracted by the workflow. Verify each link and affected range separately. Record assigned CVE IDs, or “not yet assigned” for each pending request. Resolve all draft markers before tagging.

   - [ ] [GHSA-r8xw-h3x4-5hfh](https://github.com/zerohourzulu/irontrellis/security/advisories/GHSA-r8xw-h3x4-5hfh) covers the Codex timeout. Verify the guard’s deadline and wrapper behavior. Retain the host timeout limits in the release notes and advisory.
   - [ ] [GHSA-685h-9qrp-wq44](https://github.com/zerohourzulu/irontrellis/security/advisories/GHSA-685h-9qrp-wq44) covers the resident guard. Verify that it makes no decisions and that the ordinary hook enforces the witness policy.
   - [ ] [GHSA-4689-4f48-89rw](https://github.com/zerohourzulu/irontrellis/security/advisories/GHSA-4689-4f48-89rw) covers hook startup. Verify the installed commands, plugin and reinstall instructions. Preserve the exact release wording and its Windows, shell, loader and Cursor limits.
   - [ ] [GHSA-7gwr-6823-7wvq](https://github.com/zerohourzulu/irontrellis/security/advisories/GHSA-7gwr-6823-7wvq) covers command arguments. Verify unknown argument handling for every command, preview behavior and target selection. Explain the limits on what we verified for this release.
   - [ ] [GHSA-x4m3-qq67-j4q9](https://github.com/zerohourzulu/irontrellis/security/advisories/GHSA-x4m3-qq67-j4q9) covers project configuration. Verify both scopes, project approval, reinstallation and the change to `failOpen`. Keep the Windows exception explicit.

3. **Packing.** Run `node scripts/check-pack.mjs` after the build. Compare each `npm pack --dry-run --json --ignore-scripts` path list with the corresponding archive packed once by the release workflow using `pnpm pack` and `scripts/pack-hooks.cjs`. Expect `dist/`, `README.md`, `LICENSE`, `NOTICE` and `package.json`, with the following package-specific entries.

   - The CLI and witness ship files in `bin/`. The CLI also ships `known-issues.json`.
   - Hooks ships `hook-launch.mjs` at the package root. Its `bin/` contains only `guard-events.mjs`, `guard-events.d.mts`, `irontrellis-hook.mjs` and `irontrellis-hook-client.mjs`. The private C launcher stays out of the archive.
   - Both MCP packages ship `server.json`. The gateway also ships `docs/`.
   - `remote` and `remote-tools` ship root `*.mjs` and `*.d.mts` modules, `LICENSING.md` and `THIRD-PARTY-NOTICES.md` in place of `dist/`.

   Check executable modes, source maps and resolved workspace dependencies in the actual release archives. Exclude tests, fixtures, `.tsbuildinfo` and history scratch files.

   For each archive, sum the unpacked file sizes in bytes. Compare the total with the package's `SIZE_BUDGET` entry in `scripts/verify-install.mjs` or the verifier's default of 1,500,000 bytes if the package has no entry. For any overage, identify the files that grew or were added since the last release. Verify the final archives with `scripts/verify-install.mjs --tarballs` and recheck their SHA-512 hashes.

   Run `node scripts/check-release-seams.mjs <tarball-directory>` on the same release archives. The five packages with test bindings must contain only their inactive defaults. Verify that the two private Core exports remain unavailable in all three modes and that the client gives the same version and refusal bytes. The installer verifier also checks the public imports in npm and pnpm installations. Keep the plain npm checkout pack checks separate. An archive made without the release hook must fail release verification.

   On macOS or Linux, run `node packages/hooks/test/support/account-start-pack.mjs <hooks.tgz>` on the release archive. Verify that the checkout account helpers and preload are absent and the default account lookup uses the operating system's home directory.

4. **Clean clone and CI.** On a clean clone, verify that these commands pass.

   ```sh
   pnpm install --frozen-lockfile && pnpm -r build && pnpm -r lint && pnpm -r test
   pnpm test:async-signers
   pnpm verify:install
   node scripts/check-coherence.mjs
   ```

   Before the push, check that `NPM_INTEGRITY` in the publish job of [`release.yml`](.github/workflows/release.yml) holds the sha512 of the npm version named beside it. `scripts/require-ci-result.mjs` (below) refuses a missing or malformed value. It can't recognize a wrong one, which makes the publish job refuse after the tag is already public. Take the value from `npm view npm@<that version> dist.integrity` and compare it with the hash of the tarball, downloaded on a second machine: `openssl dgst -sha512 -binary <file> | openssl base64 -A`. Change both values together.

   Before the push, run `pnpm check:workflows` on a machine whose `python3` has PyYAML. GitHub does not start a workflow file it cannot read.

   On a stock Ubuntu 24.04 machine, `pnpm verify:install` first needs the `python3.12-venv` package: run `apt install python3.12-venv` as root, or with `sudo` ([docs/PLATFORMS.md](docs/PLATFORMS.md), section 1).

   Wait for [CI](.github/workflows/ci.yml) and the three macOS workflows beside it (`ci-macos-24.yml`, `ci-macos-22.yml` and `ci-macos-install.yml`) to finish on the release commit pushed to `main`. Then run `node scripts/require-ci-result.mjs --commit <the full commit id>` in a clone. It reads all four results from GitHub and exits 0 only if every required job and step passed on that commit and `NPM_INTEGRITY` is a well-formed sha512. Do not tag the release if it exits with anything else. Check every job and matrix combination. Only `windows (node 24)` and `windows (node 22)` may report `failure`. Record the reason for each failure. Every other job must succeed. A missing, skipped, canceled or still waiting job or workflow stops the release. The overall result of `ci.yml` must be `failure` if either Windows job fails and `success` otherwise. The macOS workflows must each end in `success`.

   - Check the Node 24 and 22 suites on Linux, macOS and Windows. On Linux, verify the steps for asynchronous-only signers and two OS users on both Node versions.
   - Check `verify install` on Linux and macOS with Node 24 and 22.18.0. On macOS, one job runs both versions one after the other.
   - On Linux, check both Python-only jobs (3.11 and 3.13), Vault Transit, the full-scale Core test, the quick benchmark and commit identity. For commit identity, record the number of commits checked or the reason the check was skipped (section A).

   The `engines` field is `>=22.18.0`. Do not claim Node 26 support until it is in the matrix.

5. **Conformance matrix.** Run `pnpm test:conformance:all`. The Node.js and Python adapters must each match every legacy and format-1 vector. The reference adapter must match every legacy vector. Check the counts in the [conformance guide](conformance/README.md).

   The `all` selector covers legacy and format 1 only. CI runs a separate legacy runner for the frozen reference engine and selects the five standard format-2 suites by name for the Node.js adapter. Check those results separately.

   Run `node conformance/transparency/generate.mjs --check` to confirm that the transparency vectors are current. Run `pnpm conformance:check` to verify the frozen format-1 bytes and regenerate them with edition 2 ([known issue 19](docs/records/KNOWN-ISSUES-r4.md)). Run `node scripts/check-frozen-vectors.mjs` and `node scripts/check-suite-index.mjs` to verify the frozen files and the indexed format-2 suites. All four checks must pass.

6. **Python.** Use Python 3.11 or later in a clean checkout. Run the [Python tests](python/README.md) from the repository root in a separate environment.

   ```sh
   python3 -m venv .py-tests
   .py-tests/bin/python -m pip install -e "./python[test]"
   .py-tests/bin/python -m pytest python/tests -ra
   ```

   Build the source distribution and the wheel with the pinned release tools. Start with an empty `python/dist` or a fresh checkout.

   ```sh
   python3 -m venv .rel
   .rel/bin/python -m pip install --require-hashes --only-binary :all: -r scripts/requirements-release.txt
   .rel/bin/python -m build --no-isolation python
   .rel/bin/python -m twine check --strict python/dist/irontrellis-1.0.0rc1.tar.gz python/dist/irontrellis-1.0.0rc1-py3-none-any.whl
   ```

   Check the wheel in a fresh environment using only the local build directory.

   ```sh
   python3 -m venv .wheel-check
   .wheel-check/bin/python -m pip install --no-index --find-links python/dist --only-binary :all: irontrellis==1.0.0rc1
   .wheel-check/bin/python -m pip check
   .wheel-check/bin/python -m pip show irontrellis
   ```

   Confirm that `pip show` reports `1.0.0rc1`. Keep the full `pnpm verify:install` check in step 4, including the source distribution. These local checks do not publish Python packages. Handle any future PyPI release separately from 1.0.0-rc.5. For a separately approved Python release, verify the SHA-256 hashes of both artifacts before upload, use a trusted publisher or project-scoped credentials and try TestPyPI first. The clean-machine check in section D still applies.

7. **MCP Registry.** Before tagging, check both entries against the table. `check-versions` compares each server name and version with its package manifest and checks the npm references it finds. Confirm that each `server.json` includes the npm package below at the release version, uses `stdio` and requires `--config` with a file path.

   | Server file | Registry name | npm package |
   | --- | --- | --- |
   | [Gateway](packages/mcp-gateway/server.json) | `io.github.zerohourzulu/irontrellis-gateway` | `@ramex-labs/irontrellis-mcp-gateway` |
   | [Evidence](packages/mcp-evidence/server.json) | `io.github.zerohourzulu/irontrellis-evidence` | `@ramex-labs/irontrellis-mcp` |

   After npm publication, compare each packed `server.json` with the file at the release tag. Publish both entries with `mcp-publisher` using GitHub authentication for the `io.github.zerohourzulu` namespace. Verify the names and versions in the registry. Keep the old `continuity-gateway` and `continuity-evidence` entries listed and update their descriptions to point to the new entries if the registry allows it.

8. **Domains and DNS.** Register `irontrellis.dev`, `irontrellis.io` and `irontrellis.ai`, whichever are available; `.dev` first, since it forces HTTPS and is the developer convention. Point them at the site once it exists; until then, a redirect to the GitHub repository is enough. Add the chosen primary domain to the npm package `homepage` fields and to `brand/`.

9. **GitHub.** Set up the repository (section 0, item 3) with the description "Authority, duties and succession for AI agents. Agents change. The structure holds." Then:
   - enable Discussions, if RFCs are to live there;
   - enable private vulnerability reporting (SECURITY.md relies on it);
   - turn on signed-commit and linear-history protection on the default branch;
   - create the `npm` environment (no secret: npm trusted publishing) and the `ghcr` environment (section B);
   - confirm that `id-token: write` is allowed for provenance.

10. **Social preview.** Upload `brand/social/irontrellis-social-card.png` (1280 × 640) as the repository's social preview in Settings. The README already shows `brand/social/irontrellis-readme-banner.png` (and `@2x`) at the top; check that it renders on the public repository.

11. **Name clearance.** Section 0, item 1, is done and recorded. The npm scope, the unscoped `irontrellis` and the four reserved names (section B), and PyPI `irontrellis`, are confirmed available or owned. This is the last gate before the first publish: a rename after publishing cannot be undone on npm.

12. **Tag, publish and check the release files.** Publish only the release archives built with `scripts/pack-hooks.cjs` through the release workflow. Never run `npm publish` from a package folder. Follow section B. Watch `release.yml` publish all eleven packages, verify the tarballs served by npm, set both dist-tags and create the GitHub pre-release. Check both platform builds in `docker-witness.yml`, the GHCR push, signature verification and both amd64 smoke tests. Run the `npm view` loop and `cosign verify` yourself.

    Attach the container parts and, if the manifest names it as a release file, the guest-source archive. Follow the [release asset instructions](release-assets/README.md#checking-a-release). Start **Release assets check** on `main` with the release tag while both point to the same commit. Accept the release only after the check passes and you confirm that the current attempt covers this release and all its files.

13. **After publishing.** Deprecate the old packages and reserve the unscoped names (section B). Update the MCP Registry (step 7). Archive the Continuity repository with a pointer (section 0, item 3). Announce nothing until `npx irontrellis demo` works from a clean machine against the published package. Then add to the release notes the core tarball's sha256 (known only once the verify job has packed it), the hash of the Lean proof edition and the identity of the separately written checker, so the launch pin is complete.

    Once `@ramex-labs/irontrellis-hooks` is available from npm, compare the published release with each advisory. Verify the patched field, release link and affected versions separately. Record the result of each check.

    - [ ] GHSA-r8xw-h3x4-5hfh — Leave the patched field empty. On Windows the host timeout still applies. Set the affected range to `>= 1.0.0-rc.2, <= 1.0.0-rc.4`.
    - [ ] GHSA-685h-9qrp-wq44 — Set the patched version to `1.0.0-rc.4` once the resident guard change is verified. Keep the affected range unchanged.
    - [ ] GHSA-4689-4f48-89rw — Leave the patched field empty. Windows remains affected. Set the affected range to `>= 1.0.0-rc.2, <= 1.0.0-rc.4`.
    - [ ] GHSA-7gwr-6823-7wvq — Leave the patched field empty and keep the affected range unchanged. Explain the limits on verifying previews and target selection.
    - [ ] GHSA-x4m3-qq67-j4q9 — Leave the patched field empty. Windows remains affected. Set the affected range to `>= 1.0.0-rc.2, <= 1.0.0-rc.4`.
    - [ ] [GHSA-jgqj-cr82-x9j9](https://github.com/zerohourzulu/irontrellis/security/advisories/GHSA-jgqj-cr82-x9j9) — Keep the patched version at `1.0.0-rc.3.2` and the affected range unchanged.

## D. From the release candidate to 1.0.0

The release candidate exists to find out what the published packages do on machines that are not ours. Promote to 1.0.0 when all of these hold:

- [ ] The eleven `next` packages, the PyPI pre-release and the witness image have been installed and run from a clean machine, by someone other than the person who published them.
- [ ] The Rekor anchor has been exercised against a live public log, or stays explicitly experimental (section 0, item 5). It has run against local rekor-tiles servers and the public Sigstore staging log.
- [ ] At least one remote witness has run in another trust domain, for real histories.
- [ ] The untested signer backends (1Password, gpg-agent with a YubiKey, the cloud KMS examples) have been tried, or stay documented as untested.
- [ ] The hook has been used through a real Claude Code, Codex and Cursor session, on the published wire formats.
- [ ] No issue affecting revocation, rollback detection or a conformance vector is open.

Then:

1. bump every version to `1.0.0` (Python `1.0.0`);
2. write the CHANGELOG entry;
3. tag `v1.0.0`;
4. verify both npm tags at `1.0.0` and the witness image tags `1.0.0`, `1.0` and `latest`.

*Last reviewed: 24 October 2026. This page is revisited at each release.*
