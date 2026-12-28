# IronTrellis Install Checklist

*RAmEx Labs · IronTrellis 1.0.0-rc.5 · 29 December 2026*

---

Use this checklist before, during and after commissioning IronTrellis. Match the [Commissioning Disclosure](COMMISSIONING-DISCLOSURE.md) and its acknowledgement to your release. D6 means disclosure section 6. Substitute your history file for `<history>`.

- **Light path:** one person, a home lab, nothing important at stake. You still read and sign the disclosure.
  *What this path gives up:* with no witness and no independent publication of your keys, nothing outside your machine shows which copy of the history is the latest or which keys are real. With no trusted time source, every time is only your machine's claim. With no coverage table, the record shows what passed through IronTrellis, not what your agents did. That is why it is for experiments only.
- **Standard path:** an organization, or anything touching money, customers, safety or legal duties. The signed disclosure is kept under your own operating rules.
- **Optional external pre-commission audit:** an outside party checks your plan first.

Read every **Not in this release** line in the disclosure before you start: each is a protection your installation has to supply, or knowingly go without.

---

## Light path (single experimenter)

### Before
- [ ] Read the disclosure in full. Record its release version and fingerprint. From the release checkout, run `shasum -a 256 docs/COMMISSIONING-DISCLOSURE.md` (Before you sign).
- [ ] Use a separate machine or virtual machine, not your everyday computer (D9).
- [ ] Decide what the agents may touch. Keep real payment cards and production passwords away from them (D10).
- [ ] Use Node 22.18.0 or later. Run `npm install -g irontrellis@1.0.0-rc.5`. For coding agents, also run `npm install -g @ramex-labs/irontrellis-hooks@1.0.0-rc.5`.

### During
- [ ] Create one experimental history. Run `irontrellis init --history <history>` for the CLI alone. For a new Claude Code project, run `irontrellis-hook init --agent claude-code --dir /work/app` instead, using your project path. Both examples keep the owner key on disk (experiments only, D3).
- [ ] For Claude Code, follow the [direct hook](../packages/hooks/README.md#upgrade) or [plugin](../plugins/irontrellis/README.md#install) guide. Skip any setup step already completed. [Preview and confirm the installation](OPERATOR.md#reinstall-coding-agent-hooks) separately. On Windows use the direct hook.
- [ ] Move the next owner key off the machine straight away (`<history>.owner-next-key.json`), even if only to a USB stick in a drawer (D2).
- [ ] Keep a second copy of the owner key itself (`<history>.owner-key.json`), protected, not on this machine and not beside the next key. A next key replaces it only with recovery (D2).
- [ ] Label this history "experimental, untrusted" (D3).
- [ ] Optionally record a local anchor now and then: `irontrellis --history <history> anchor`. It protects against accidents, not against whoever runs the machine (D7).
- [ ] Keep session expiry short (D5).
- [ ] Sign the disclosure (Acknowledgement section).

### After
- [ ] Save the signed disclosure, the history identifier (`historyId`, printed by `init`) and your owner public keys somewhere off the machine (D4).
- [ ] Run `irontrellis --history <history> verify` once, and read what it says it cannot establish (D11).
- [ ] Run `irontrellis --history <history> doctor` and read its warnings about key files (D3).
- [ ] Run `irontrellis --history <history> brief --ack` once, so that later sign-in briefings start from here.
- [ ] Before using the setup for anything real, move to the standard path with a new history (D3).

---

## Standard path (organization)

### Before
- [ ] Name an installation owner and an incident lead.
- [ ] From the release tag, run `node scripts/release-manifest.mjs --verify-release <dir>` with all release files in `<dir>` (D1).
- [ ] Install the published packages on the production machine, from npm or from the release's package files. Do not run production from a source checkout: only the published packages ship with their test hooks inert, and in a checkout a Node option can switch them on.
- [ ] Send every signatory the disclosure by your deadline. Record its release version and SHA-256 fingerprint (Before you sign).
- [ ] **Keys.** Decide the number of owner keys, their custodians, and the signing rule (how many signatures for which actions) (D2).
- [ ] Choose the signer that will hold each owner key from the very first command: an SSH agent (a hardware key works through gpg-agent's SSH support; FIDO `sk-` keys are refused), a Vault Transit key, or a command signer (D3).
- [ ] Create the next owner key away from the IronTrellis machine, so that only its public key is ever on the machine (D2).
- [ ] Read the disclosure's limits on signing rules: under a rule needing two signatures, each owner command needs `--cosign-dir` and waits for the co-signers (`irontrellis cosign`), and the coding-agent hook's owner-signed records are refused. Decide your signing rule with that in mind (D2).
- [ ] Arrange separate custody for each next key, for example a safe or law-firm escrow, and guard it as a current key (D2).
- [ ] Where two signatures are needed to change keys, the two keys have two different custodians (D2).
- [ ] Owner keys are used for nothing else (D2).
- [ ] **Host.** Prepare a minimal, patched machine used only for IronTrellis, with named administrators (D9).
- [ ] Decide which operating-system controls enforce who may uninstall, upgrade or delete files (D9).
- [ ] **Time.** Choose a trusted time source that never runs backward, and document it (D6).
- [ ] Confirm that agent records will be accepted only through your own writer (D6).
- [ ] Decide whether to set a session-time horizon, and if so, how owner records (for example checkpoints) will be scheduled so agents can keep recording (D6).
- [ ] **Witnesses.** Arrange at least one witness run by a different administrator, with its URL and verifier key (D8).
- [ ] Decide how many unwitnessed events you will tolerate during an outage (`--max-unwitnessed` on `witness add`, default 1,000) (D8). The count starts at the last witnessed event, so part of it can be used up before an outage begins.
- [ ] **Anchoring.** Decide whether you need anything beyond the witness and the local anchor log. Public-chain anchoring in this release is a test-network profile for host software. The one mainnet example so far, the chapter 1 record, was written with an experimental tool that is not in the repository. If you integrate anchoring, describe it as what it is (D7).
- [ ] **Coverage.** List every way agents can cause effects, and mark each as enforced, recorded or open; record scope, version, period, assessor and known unknowns (D10).
- [ ] Move credentials from agents to the decision point where possible (D10).
- [ ] **Privacy.** Agree naming rules that keep secrets and personal data out of records; treat what the witness learns as public; consult counsel (D8, D13).
- [ ] **Stopping.** Set up an independent way to stop agents' effects (D14).
- [ ] Plan how the history will end and what succeeds it, well before the format's limits (D14).
- [ ] Choose the electronic-signature protocol and where the signed disclosure will be kept (Acknowledgement).

### During (the ceremony)
- [ ] Confirm every signatory is present or authenticated remotely.
- [ ] Check the disclosure shown against the fingerprint recorded for the release (Before you sign).
- [ ] Each signatory signs the disclosure.
- [ ] Create the history with the owner key in its signer, the next key's public key only, and the witness bound from the first write, for example:
  `irontrellis init --history <history> --signer ssh-agent --public-key <owner key> --next-public-key <next key> --witness <url> --verifier-key <key> --token <token>`
  Leave `--token` out only if the witness registers histories without one. [How to give the token](WITNESS.md#5-connect-a-history-and-choose-policy).
  Add `--session-time-horizon <ms>` if you chose one (D2, D3, D6, D8).
  Add `--for gateway` if an MCP gateway will use this history. It cannot be changed later.
- [ ] Run `irontrellis --history <history> doctor` and confirm it reports no owner key file beside the history (D3, D9).
- [ ] If you chose a limit other than 1,000 unwitnessed events, set it now, before any multi-signature rule: `irontrellis --history <history> witness add <url> --verifier-key <key> --token <token> --max-unwitnessed <n>` (it rebinds the same witness with the new limit) (D8).
- [ ] Set the signing rule. The command line creates and rotates one owner key at a time, so a second owner key, and a rule needing its signature, are added through the programming interface (`coOwnerKeys`, or a key rotation that keeps the current key). After that, every owner command collects the other signatures with `--cosign-dir <dir>`, and each co-signer runs `irontrellis cosign` (D2). For a one-key rule: `irontrellis --history <history> owner rotate-key --owner-policy <file> --next-key-ref <file> --new-next-public-key <key>`, so that the new next key is also created off the machine (D2).
- [ ] Set session expiry (D5) and the clock source (D6).
- [ ] Record the history identifier.

### After
- [ ] Publish the history identifier and owner public keys through a channel the operator does not control, and tell auditors where to find them (D4).
- [ ] File the signed disclosure under your operating rules.
- [ ] Run `irontrellis --history <history> verify` and read its limits (D11). Then check it against the history identifier and first owner keys its owner published: `irontrellis --history <history> verify --expect-history-id <0x…> --expect-owner-key <0x…>` (or `--expect-owner-keys <file>`), which refuses a history that does not match them (D4).
- [ ] Run `irontrellis --history <history> witness status` and confirm the witness holds the latest owner-signed head (D8).
- [ ] Publish the coverage table with date and assessor (D10).
- [ ] Test the stop channel (D14) and advancing an agent's epoch (retiring its sessions) on a test agent: `irontrellis --history <history> epoch advance <agent> --from <n> --to <n+1>` (D5).
- [ ] Rehearse key changes on a disposable history. Schedule the first real rotation as a ceremony (D2). Recovery requires version set 2.3 or later. While you still have owner keys, check that every reader supports 2.4. Run `irontrellis --history <history> upgrade --to 2.4` with the current owners’ approval before enabling `COMMITTED_NEXT_KEYS` or using `owner commit-next-key`. The upgrade is one-way.
- [ ] For the rehearsal, check both policies’ disposition thresholds, including any increase for that event. Follow the [recovery procedure](OPERATOR.md#43-recovering-lost-or-stolen-owner-keys) for multiple signatures. If both policies permit one signature and a recovered signing key is local, preview on the disposable history with `irontrellis --history <history> owner recover --next-key <file> --new-next-public-key <key> --dry-run`.
- [ ] [Reinstall existing hooks](OPERATOR.md#reinstall-coding-agent-hooks) when upgrading. Keep your history and configuration. Skip `init`. Review the preview in your own terminal and check host settings before starting a new session (D3).
- [ ] On Windows, approve the rotation helper (PLATFORMS section 3). The approval is a record that an administrator knew about and allowed the helper, not a security control: the helper runs with the user's own rights and does only what that user could do.
- [ ] Upgrade every remote witness to this release before the programs that use it (D8).
- [ ] On Linux or macOS, if more than one account (a service account included) works on a history, have an administrator run `sudo irontrellis operator-store init --shared --group <group>` once, so their sign-in briefings show each other's records; members see each other's names and refusals ([sign-in briefings](reference/operator-briefings.md#a-shared-store-for-several-accounts-linux-and-macos)).
- [ ] Each operator runs `irontrellis --history <history> brief --ack` once, so that later sign-in briefings start from here.
- [ ] If a history was created by 1.0.0-rc.2.3 or earlier, upgrade every machine that reads it first, then run `irontrellis --history <history> upgrade --to 2.4 --dry-run` and repeat with `--yes` to reach the current default. Select 2.2 for signed refusal counts alone or 2.3 to add signed override dispositions. It is one-way (D10).
- [ ] Schedule reviews of release notes and known issues, verify's time listings, witness status, and the coverage table (D1, D6, D8, D10).
- [ ] Write the incident plan: who advances epochs, who changes keys, who reviews the affected period (D2, D5).
- [ ] Agree the reporting rule: every report says which conclusions rest on replay and which on outside evidence (D11).
- [ ] Do not describe the installation as federated (D12).
- [ ] Set up backups of the history, stored apart from every key. Compare a restored history with independent head records and the witness. A reachable witness can detect a rollback only to the extent of its evidence. Stop on any gap or disagreement and follow [witness operations, section 6.2](reference/witness-operations.md#62-recovering-from-a-detected-rollback) before writing (D8, D14).
- [ ] Give the auditor the history or an export view ([both ways side by side](OPERATOR.md#let-somebody-else-check-it)), and the published keys and the witness's public key by a route independent of the operator, and write down which rollback gaps remain (D4, D8).

---

## Optional external pre-commission audit

**Who might do it.** An independent security firm, an audit team inside the organization, separate from the people running the host, a law firm with technical support, or a qualified reviewer from the IronTrellis community. They should not administer the host or hold an owner key.

**What they check.**
- [ ] The release version and disclosure fingerprint match what will be installed, and the installation has a plan for every "Not in this release" line (Before you sign, D1).
- [ ] Key custody: signers, custodians, next-key separation, signing rule and its key-change limit; owner keys used for nothing else; next keys guarded as current keys (D2).
- [ ] No owner key has ever existed as a file on the machine: `irontrellis doctor` shows none beside the history now, and the ceremony record (the `init` command and its output) shows the key was in a signer from the start; or the reason is documented (D3).
- [ ] The publication channel for owner keys is outside the operator's control, and auditors know to compare against it (D4).
- [ ] Session expiry and the epoch-advance procedure (D5).
- [ ] The time source, any session-time horizon, and that agent records go only through the installation's writer (D6).
- [ ] What anchoring is used, and that it is described accurately (D7).
- [ ] Witness independence, the unwitnessed-event limit, and the written list of remaining rollback gaps (D8).
- [ ] Host hardening, administrator list and operating-system controls (D9).
- [ ] The coverage table: completeness of effect paths, credential placement (D10).
- [ ] Any planned public claims, against what replay can prove (D11, D12).
- [ ] Privacy and naming rules (D13).
- [ ] The stop channel, backups and end-of-history plan (D14).

**What they hand back.**
- [ ] A dated report naming the scope, version and evidence examined.
- [ ] Findings ranked by severity, each tied to a disclosure number.
- [ ] A list of what was not checked.
- [ ] A signed statement of their independence from the host and the key holders.
- [ ] Optionally, the report's fingerprint, to be filed with the signed disclosure.

An audit of your installation's plan is not an audit of IronTrellis's code (D1).