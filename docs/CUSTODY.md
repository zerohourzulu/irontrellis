# Owner-key custody

IronTrellis (formerly Continuity) records every change of an AI agent's authority, such as a grant, a revocation or a new session, as an event signed with the history's owner key. Whoever can make that key sign can change what an agent may do, and the history still verifies. IronTrellis verifies signatures and owner-policy requirements; it cannot distinguish the owner's intention from an attacker using the same authorized signer.

So custody comes down to one question: **who can ask the key to sign?** Keep both the key material and the ability to request signatures outside the agent's reach.

## Why it matters: an example

Your coding agent runs as your own OS user, and the owner key is a file in your home directory. The agent's shell can read that file, sign a grant to itself and append it. Replay accepts the grant, because the signature is valid.

The signer can sign without handing the private key to IronTrellis. Protect any remaining key files and restrict who can request signatures. With an ssh-agent, your coding agent can still ask it to sign, unless each use needs your approval or the agent cannot reach the socket.

**Established:** this release supports key files, ssh-agent, Vault Transit, command and programmatic signers. A signature returned through a key reference is verified locally before use. A programmatic signer's control signatures are checked before the append, but its pin attestation is written as returned: the next open refuses a bad one, and `verify` reports it (`PIN_ATTESTATION_INVALID`).

**Not covered:** a guarantee that your OS accounts, approval settings, IAM, hardware or signer service are secure. Hooks are tripwires, not an OS boundary.

**A limit today:** the coding-agent hook signs each new session start with the single owner key held beside the history, so it cannot yet be used with multi-signature owner policies or offline owner keys (§9).

The [diagnostic reference](reference/custody-diagnostics.md) lists the exact codes and outcomes.

## 1. Three custody decisions

An agent can execute code with its OS user's permissions, read that user's files and contact reachable sockets and services. Decide three things before the first write:

| Decision | What goes wrong otherwise |
|---|---|
| Who can read the key material | Theft: a readable key can be copied and used anywhere |
| Who can ask the signer to sign | Use: a key moved into a signer still signs for anything that can reach the signer |
| Where the next key lives | Recovery: a next-key commitment loses its recovery advantage when the same attacker can use both keys |

Protect against both theft and use: put the agent under another OS account or on another host, require explicit human approval, or both. Keep the **next key** separate from the current signer.

Format-2 owner, session and counterparty keys must be dedicated to this protocol: a service that signs arbitrary 32-byte hashes for other protocols can become a signing oracle. FROST share and nonce safety belongs to custody, not to the IronTrellis library.

## 2. Choose a holder

| Holder | Boundary to arrange |
|---|---|
| Local key file | Another OS user cannot read it; the same user usually can |
| OpenSSH agent | Protect its socket; confirmation needs a working askpass |
| 1Password agent | Separate vault access and an appropriate approval window |
| gpg-agent with a YubiKey | Protect the socket and configure the touch policy |
| Vault Transit | Separate signing tokens, pinned key versions and TLS trust |
| Command or application signer | Restrict the credentials and execution identity that invoke it |

The next key can be an offline file, a public-key-only commitment, or a reference to an independently protected signer. `NEXT_KEY_SAME_SIGNER` warns when the references identify the same holder. The signer contracts below define the supported interfaces; their security still depends on the holder's boundary.

## 3. Use a reference safely

A key reference is a small file that holds the public key and how to reach the signer, not the secret. Owner and next-key references have different versions. On POSIX the loaders require mode 0600 and ownership by the user running the loader, and never open key and reference files through symbolic links. When an existing key is explicitly reused during creation, the checked parent directories and directory symlinks must be owned by that user or root, and not writable by others without the sticky bit. These checks resolve directory symlinks but are path-based, not atomic: protect the whole path from replacement by other users.

```mermaid
sequenceDiagram
    participant I as IronTrellis
    participant R as Key reference
    participant S as Signer
    I->>R: Load it (the signer is not contacted)
    I->>S: Sign these 32 hash bytes
    S-->>I: Signature
    I->>I: Verify it against the reference's public key
    Note over I: Only a verified signature is used
```

Loading a reference does not contact the signer. Every returned signature is checked locally against its public key before use. To check a signer on purpose:

```sh
irontrellis signer test --ref /absolute/path/owner.owner-key-ref.json
irontrellis --history h.jsonl signer test --key current
```

A test deliberately requests a signature. `KEY_UNAVAILABLE` means the signer does not hold the required key; other signer failures are `SIGNER_FAILED`. The [reference schema, commands and reason codes](reference/custody-signers.md#3-key-references) keep the exact distinctions.

## 4. SSH-agent choices

IronTrellis requests a plain Ed25519 signature over the 32 hash bytes, not an SSH login signature, and does not accept FIDO `sk-` keys. The socket configured in the reference takes precedence over `SSH_AUTH_SOCK`; Windows has its named-pipe path. Destination-constrained SSH keys cannot sign these requests.

Plan for several approvals. One write may request a control approval, a pin attestation and witness statements; a rotation adds proofs and seals. The [SSH contract](reference/custody-signers.md#4-the-ssh-agent-signer) covers the supported key types, socket selection, refusal codes, approval behavior and test limitations.

## 5. Keep recovery separate

When you create the history, commit an offline public key with `--next-public-key`, or use `--next-key-ref` for a signer the agent cannot use. Rotate with the next key's signer:

```sh
irontrellis owner rotate-key --next-key-ref <file>
```

Rotation promotes the incoming reference, archives the outgoing one and commits a fresh successor. By default that successor is a newly generated next-key file on this host; `--new-next-public-key` or `--new-next-key-ref` commits to one held elsewhere instead. Staged references follow the same recovery procedure as key files.

**Whoever holds the next key can become the owner.** If recovery is enabled and a key change needs one signature, the next key alone replaces the owner keys, and the old owner key no longer counts. With committed-key recovery, count every eligible current and next credential held by the same person. If that person meets the threshold and the other policy conditions, they can replace the other owners alone. Plan for the day [an owner leaves](reference/owner-leaves.md).

Do not remove a retired signer until every required witness has received its rotation; a witness added later may need it too. See [pre-rotation](reference/custody-signers.md#5-pre-rotation-with-keys-held-elsewhere), [owner policies](reference/owner-policy.md) and [witness rotation](WITNESS.md#7-owner-key-rotation).

## 6. Command signers

A command signer is a program that IronTrellis starts to produce a signature, for example a script that asks a cloud KMS to sign.

| Property | How the command signer behaves |
|---|---|
| Start | No shell; it runs from the filesystem root, with absolute executable and file arguments |
| Environment | Restricted; `PATH` is not inherited |
| Timeout | Kills the process group (the process tree on Windows, best effort) |
| Error text | Standard error is cut to three lines and redacted; an error the program reports itself is redacted and bounded the same way |
| Result | Verified locally before use |

The request's `purpose` and `historyId` are advisory and must not authorize a signing decision. The [request and response contract](reference/custody-signers.md#6-the-command-signer) includes the environment rules and failure handling. The Google Cloud KMS and AWS KMS scripts are examples tested with fake CLIs, not against the live services.

## 7. Vault Transit

Transit references pin both a public key and a key version, so a Vault-side rotation does not silently change the IronTrellis owner key. The token is read separately at signing time and is never stored in the reference. Give the current and next keys separate signing access: two keys available through one token are one holder.

The [Vault reference](reference/custody-signers.md#7-hashicorp-vault-transit) keeps the HTTP requests, PureEdDSA parameters, token precedence, TLS rules, least-privilege policies and version-loss recovery. Tests run this signer against a real Vault 1.20 dev server, and skip, saying why, without Docker's Vault image or a configured Vault address.

## 8. Separate OS users

**In 1.0.0-rc.3 the coding-agent hook runs in the single-account setup only:** as the account that runs the agent's host ([separate OS users](reference/custody-separate-users.md)). Keeping the owner key under a separate OS account is supported for the MCP gateway (§9), and for the hook in a later release.

Never run the agent as root. Container UID separation and unmounted signer credentials matter as on a host.

Run `doctor` twice; neither run alone proves separation:

| Run | As | To see |
|---|---|---|
| `irontrellis doctor h.jsonl` | The owner | Which signers hold the keys |
| `irontrellis doctor h.jsonl --as-agent` | The agent's actual account, in its environment | What the agent can reach |

On POSIX, keep key and reference files at mode 0600. On Windows, set explicit ACLs: POSIX modes prove nothing there.

## 9. Hooks and gateways

**The coding-agent hook needs the owner key beside the history.** At each new session it signs control events (the agent if needed, the session, a fence of an earlier one) with `<history>.owner-key.json`: the key itself, or a reference to its signer. It cannot collect co-signatures, and `irontrellis-hook init` refuses an existing history whose owner key is missing.

Unlike the command line and API, the hook cannot use:

- **a multi-signature owner policy** (two or more signatures);
- **offline owner keys.**

No session is admitted, so the hook refuses the calls it decides, usually with `SESSION_NOT_FOUND`. On macOS and Linux, the installation check refuses an unreadable or invalid key file or changed reference. Plan for signer approvals at each session start (§4).

Tool decisions request no owner signature. The protective rules catch named key and reference paths, reference and version literals, signer commands, sockets, token paths and some aliases. They miss computed strings and programs that open sockets without naming them, and do not stop a program from using a reachable signer. Never rely on a hook to hide a token.

The MCP gateway serves calls with session keys and needs no owner key. Keep that key out of the case (its history file and private record directory) and bring it back only for owner writes such as revoke. Tested on Linux with real accounts. In 1.0.0-rc.3 the case belongs to one account; an owner write from a separate account needs an administrator to hand the case over, which this release does not automate or document.

No value from a key file or key reference is shown in a refusal, except a key's id or public key, which are not secret: don't put secret text in a key id. The owner-run diagnostics (doctor, signer test) show signer paths and the signer's own output on purpose. In the single-account setup, the hook refuses them to the agent.

## 10. Recover according to what was written

A signer failure means different things before and after the event is appended:

```mermaid
flowchart TD
    A["A write fails at a signature"] --> B{"Was the event appended?"}
    B -->|No| C["The control signature failed.<br/>Nothing was written.<br/>Fix the signer and retry."]
    B -->|Yes| D["The pin attestation failed after the append.<br/>WRITTEN_UNATTESTED, exit 4.<br/>The event is durable."]
    D --> E["Do not repeat the write.<br/>Restore signer access, then run irontrellis repin."]
    classDef recorded stroke:#E8692A,stroke-width:2px
    class D,E recorded
```

Lost-key recovery depends on the epoch's commitment and policy: not every next key can bypass current-owner authorization. The [failure contract](reference/custody-diagnostics.md#signer-failures-and-recorded-writes) distinguishes missing keys, version loss and recorded writes; the [owner-policy reference](reference/owner-policy.md) gives the format-2 recovery conditions. With no permitted recovery left, keep the history as an archive.

## 11. Audit with `doctor`

```sh
irontrellis doctor h.jsonl
irontrellis doctor h.jsonl --as-agent
```

The second command must run as the agent's user, in its environment. `doctor` is read-only: it makes no signature, no history write and no cache update.

| `doctor` may | `doctor` never |
|---|---|
| List SSH identities | Executes a command signer |
| Read Vault key metadata | Requests a signature |
| Contact a bound witness | Writes to the history or a cache |

`--offline` contacts nothing. An unreadable reference prevents an all-clear claim about its signer. The [finding table](reference/custody-diagnostics.md#11-irontrellis-doctor) explains the exit statuses and the fail-open warning.

## 12. Move an existing key carefully

Moving a key into a signer leaves its identity unchanged and does not undo a prior copy: if theft was possible, rotate instead. `irontrellis signer to-ssh` exports a current key for an SSH holder (protect that export at once); a reference then selects the same public key. When the old file's secrecy is uncertain, rotate onto a new signer key.

## 13. Add a backend

A backend validates references, describes and identifies the holder, and returns a raw signature or a mapped failure; the wrapper performs the local verification. See the [backend interface](reference/custody-signers.md#13-adding-a-signer-backend). Registering a backend does not establish its custody security.

*Last reviewed: 09 December 2026. This page is revisited at each release.*