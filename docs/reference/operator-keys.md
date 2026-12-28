# Owner-key CLI contracts

This page is the exact reference for the owner-key commands: rotating keys and committing the next key, keeping the owner key in a signer, and the earlier legacy-to-format-1 migration. Decide on custody and recovery with [the key runbook](../OPERATOR.md#4-owner-keys-what-is-and-is-not-supported) first; [API rotation contracts](api-owner.md) give staging, crash recovery and result fields. A format-2 history with an owner approval policy also follows the [owner-policy reference](owner-policy.md): these commands are not a general way around it for recovery. The commands were not run again for this page.

**Formats.** This release writes control events only to format-2 histories. It reads legacy and format-1 histories but refuses to write to them (`FORMAT_READ_ONLY`). Where a page shows how histories were once created or migrated from legacy to format 1, that is the earlier way, not how to set up a history today: use `irontrellis init` and `irontrellis migrate` ([MIGRATION](../MIGRATION.md)).

## Rotation and commitment options

| Command / input | Contract |
|---|---|
| `irontrellis owner status [--json]` | Current keys, rotation counts, commitment and pending files; `commitment.nextKeyDigests` is the committed digest; `KEY_FILE_PENDING` identifies staged files |
| `irontrellis owner rotate-key [--reason <text>] [--key-id <id>]` | Records `OWNER_KEYS_ROTATED`; new set applies from the following position; a commitment requires its key via `--next-key` / API `nextSigner` |
| `--next-key <file>` | Promotes the committed next key; missing or wrong key is `KEY_UNAVAILABLE` before writing |
| API `newSigner`, `retire: [...]` | Select another signer, or add/drop individual keys subject to current rules; a newly generated replacement cannot overwrite a file whose key remains in force |
| `irontrellis owner commit-next-key` | Commitment-only rotation: current keys remain; existing commitment is `TRANSITION_REJECTED` |
| `irontrellis init --no-next-key` | Creates without the default commitment; `commit-next-key` can add one later |
| `irontrellis init --next-public-key "ssh-ed25519 AAAA…"` | Commits by public key without placing its private half on the host |
| `irontrellis owner commit-next-key --public-key <key>` | Same public-key commitment option for an existing uncommitted epoch |
| API `nextSigner`, `nextPublicKey`, `nextKeyReference` | Alternative custody inputs, with exclusions and possession rules in the API contract |

The file workflow uses `<history>.owner-key.pending.json`, `<history>.owner-next-key.pending.json`, `<history>.owner-key.<keyId>.retired.json`, and `<history>.rotation.pending.json`. An unreadable pending file is not discarded automatically: a key file blocks rotation with `KEY_EXISTS`, and a rotation record that this release can't read blocks every write with `READ_UNAVAILABLE` (reason `ROTATION_RECORD_UNKNOWN`). Once a key is promoted, the external copy holds the current key but is still a next-key file: it is neither a reusable next key nor, as it stands, a backup that can be put back. The backup is a copy of `<history>.owner-key.json`. `irontrellis --history <history> signer to-ssh --from <that copy>` prints the way to use its key through an ssh-agent. Pins/anchors from earlier epochs continue to verify under the keys then in force.

### A key change that can't be finished

Three states of an interrupted key change don't end by themselves:

* **The record is damaged.** `READ_UNAVAILABLE` with reason `ROTATION_RECORD_UNKNOWN` says that this release can't read `<history>.rotation.pending.json`. If a later release may have written it, update every IronTrellis package that uses this history and delete nothing. If the file really is damaged (empty, cut off, a disk fault), put a trusted copy of it back.
* **A new key file is gone and a witness never answers again.** `ROTATION_PENDING` names the file. If you have a trusted copy of it, put it back.
* **No witness ever decides, and the key change needs more than one signature or the owner key is lost.** Then `irontrellis owner rotate-key --emergency` can't record the prepared change without a witness, and revocations are refused meanwhile. Wait for a witness. If a revocation can't wait, stop the agent outside IronTrellis. If the owner key is lost, the steps below need an answer from every bound witness. If one never answers again, they can't help: keep every file.

If the owner key is lost, a witness keeps refusing the change and checks before reads are enabled, stop all writers, leave the files in place and ask us privately because recovery is uncertain.

If a staged key file is gone, run `irontrellis witness sync`. It drops the pending change only when every bound witness answers and none holds the prepared head. If a witness holds it, keep the files and seek help privately.

Without a copy, or if no witness will ever decide, the steps below give the key change up. A witness that doesn't answer may have accepted it: silence never proves that it didn't. If anything here is uncertain, leave every file as it is and ask for help privately (the repository's Security tab), without your history or any key.

1. Stop every program that uses the history.
2. Run `irontrellis witness status --json`. For every witness in `bound`, `latest.position` and `latest.hash` in `remote` must equal `head.position` and `head.hash`. If one shows another head, stop: it may hold the key change. If one doesn't answer, wait for it. Go on without it only if you know from somewhere else that it can't come back with another head, for example from its operator, who confirms that its log and its key are destroyed. This look doesn't prove that no request is still on its way.
3. Copy the whole case to a private folder: the history and every file beside it whose name begins with the history's name, key files and pending files included. Compare each copy with its original.
4. Check that enough witnesses answer for the next owner write: if the history asks them before every read (`requireOnOpen`), step 5 is refused without them. Then move only the record, `<history>.rotation.pending.json`, to a private folder. Leave the two pending key files where they are: the next owner command puts them in place if the history holds the key change, and removes them if it doesn't.
5. If the owner key is lost, run `irontrellis owner recover --emergency` first and put the new owner key in place. Remove a witness that is lost for good: `irontrellis witness remove <url>`. Otherwise run any owner command that writes. Then run `irontrellis witness sync` and step 2's command again, and compare position and hash at every witness that stays. A successful sync alone doesn't show that each of them has the new head.
6. Check `irontrellis owner status` and `irontrellis verify`. Keep the copies.

A witness that you removed may still record the old key change if a late delivery reaches it. If a witness reports `WITNESS_AHEAD` in step 5 or later, it holds a head that this copy lacks, perhaps the old key change. That doesn't say when it accepted it. The copies then hold what is left of the new keys: keep them, stop, and ask for help as above. A history without a bound witness needs steps 1, 3, 4 and 6 only.

## After `owner recover`

After `irontrellis owner recover` no owner key file lies beside the history. Run the commands it prints for one of the new keys. Then run `irontrellis signer test --key current`. If a coding-agent hook uses this history, run `irontrellis-hook install` again.

An OpenSSH key as next key needs a reference first: `irontrellis signer ref --next --signer ssh-agent --public-key <key> --key-id <new id> --out <file>`. Give that file to `--next-key`.

## Several signatures for a commitment

For a commitment with `--emergency` or `--reset-policy` that needs multiple signatures, pass `--cosign-dir <private-directory>`. Each co-signer opens the first required request with `irontrellis cosign <request> --key <owner-key> --trusted-history <independent-history>`. The outgoing policy governs the commitment. The incoming policy governs each disposition. The writer stages the next key after signature collection and appends the complete batch together. A timeout or a change to the original head ends the attempt. If a witness may already have accepted the sealed batch, reconciliation uses the original signatures.

## How many lost owner keys a set survives

Count beforehand how many lost keys your set survives. The owner keys that are left and the next keys you reveal must together reach the number of signatures that a key change needs, and at least one committed next key must be left. With three owner keys, one next key and `threshold` 2, two owner keys may be lost. If all three are lost, nobody can change the keys again.

### A thief reached the witness first and recovery is off

`owner recover` refuses with `RECOVERY_NOT_ENABLED`. Keep work stopped. One way remains for a history whose witness policy does not ask for a check on open (`--no-require-on-open`). It needs the owner key and the committed next key:

1. Make sure that your copy holds everything every owner did, on every machine. From an older copy the next steps would supersede your own later events, revocations included.
2. While none of its witnesses is reachable from this machine, run `irontrellis owner rotate-key --next-key <file> --emergency --reason "key stolen"`. If only one of several witnesses is away, it refuses with `ROLLBACK_DETECTED`.
3. Restore the connection. Run `irontrellis witness sync`, then `irontrellis verify`. It notes `REMOTE_WITNESS_SUPERSEDED`.

With the check on open, the default of `init --witness`, step 2 refuses with `WITNESS_UNAVAILABLE` about a minute after the last good answer. Then this release has no way that keeps the witness: contact the maintainers. To be prepared, [turn recovery on](../OPERATOR.md#43-recovering-lost-or-stolen-owner-keys) while you still hold the owner key.

## The checkpoint after a key change

A key change writes one checkpoint signed by this host's owner key, and an open holding a key that signed a checkpoint resumes from it instead of replaying the whole history. Each owner key still without such a root (for example a recovered key on another machine, or every key when the policy needs co-signers for a checkpoint) is named on a `ROTATION_CHECKPOINT_MISSING` line: run `irontrellis checkpoint create` with that key signing, as the owner key or as a co-signer (`--cosign-dir <dir>`). `status`, `verify` and the coding-agent hook's session-start message show the same notice until each named key has a root. Nothing is invalid meanwhile; an open holding such a key is only slower.

## The upgrade offer

A history at version set 2.0, 2.1 or 2.2 can't record a key recovery ([when to upgrade](../OPERATOR.md#43-recovering-lost-or-stolen-owner-keys)). Owner-keyed commands offer the upgrade on a terminal and print the warning in scripts. You can decline and continue an ordinary write. For a script that runs in a pseudo-terminal, pass `--no-upgrade-offer` or set `IRONTRELLIS_NO_UPGRADE_OFFER=1`. The warning still goes to stderr. An explicit `--upgrade-offer` restores the prompt for that invocation.

## Earlier releases: legacy-to-format-1 migration

This section describes `irontrellis migrate` as earlier releases ran it. To migrate a history today, follow [MIGRATION](../MIGRATION.md). `irontrellis migrate <legacy.jsonl> <new.jsonl>` re-records legacy into format 1 with `migratedFrom`, default next-key commitment, same decisions and preserved source. `--no-next-key` omits that commitment. The source must have pinned status `MATCHES`; otherwise `MIGRATION_UNSUPPORTED` names `SOURCE_UNPINNED` or `SOURCE_PIN_MISMATCH`, unless `--accept-unpinned-source` is explicitly selected after independent checking. A refused migration removes files it created. A format-1 source is unsupported. Existing target key files are `KEY_EXISTS`; `--reuse-existing-key` is deliberate adoption, not automatic recovery. See [complete migration API](api-migration-store.md).

## Signer-reference options

| Command / option | Contract |
|---|---|
| `irontrellis init --signer ssh-agent --public-key "<public key>" --next-public-key "<next public key>"` | Uses selected external keys; `ssh-add -L` lists candidate SSH public keys |
| `irontrellis init --owner-key-ref <file>` | Uses a reference produced by `irontrellis signer ref` |
| `irontrellis init --signer vault-transit --vault-addr https://vault.example:8200 --vault-key <name> --vault-token-file <file>` | Reads the public key and pins its latest version; token is not stored in the reference |
| `irontrellis signer to-ssh` | Existing-history migration described in [CUSTODY](../CUSTODY.md) |
| `irontrellis signer test --key current` | Produces and verifies one signature |
| `irontrellis doctor <history> [--as-agent]` | Run the read-only audit as the actual agent OS user. A FAIL or `HOOKS_FAIL_OPEN` gives [exit 1](custody-diagnostics.md#doctor-exit-status). |
| `irontrellis owner rotate-key --next-key-ref <file> --new-next-public-key <key after it>` | Reveals the committed reference-backed key and selects the following commitment |

`OWNER_KEY_FILE_ON_HOST`, `NEXT_KEY_ON_HOST` and `NEXT_KEY_SAME_SIGNER` are custody warnings. Vault token lookup is `--vault-token-file`, `VAULT_TOKEN`, then `~/.vault-token`; the reference pins a key version. Cloud command-signer examples use Google `EC_SIGN_ED25519` and AWS `ECC_NIST_EDWARDS25519`, but are not live-service-tested.

A missing selected key/version/public-key match yields `KEY_UNAVAILABLE`; an unavailable, declined, timed-out or wrong-signature backend yields `SIGNER_FAILED`. Before signing the control event those failures append nothing. A later pin-attestation failure leaves the event recorded; `repin` repairs attestation after the signer recovers. Each ordinary owner write asks the signer twice, with additional witness statements/cache seals when applicable.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
