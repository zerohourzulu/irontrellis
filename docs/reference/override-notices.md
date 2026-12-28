# Override notices: the exact texts

When an IronTrellis CLI command records an override, it displays its notice and asks the operator
for a disposition comment (one line, up to 200 characters, at the prompt or with `--reason`). The disposition records
the notice's id and the sha256 of its exact text, so an auditor can see which words the operator was shown.

The history format also registers `hook init --allow run-shell`. Its notice is available by path and ID.
Hook init does not yet record a disposition for this path.

- **The hash** is sha256 over the exact text below as UTF-8, with LF line endings and exactly one trailing LF.
- **Catalog history.** Fifteen proposed notice IDs were withdrawn during 1.0.0-rc.3 development. The hook init notice
  was restored before publication because the history format already registers its path.
- **After publication, the catalog is append-only.** Each entry keeps its published text, including after retirement.
  A wording change gets a new edition (`/2`), so earlier records still resolve to the words shown.
- **An id this release does not know** (a newer release, or a fork) resolves to: "notice text not in this
  release's catalog; the signed hash identifies which text was shown, but not what it said".

The catalog is `OVERRIDE_NOTICES` in `packages/core/src/notices.ts`, exported by `@ramex-labs/irontrellis`. This page
is generated from it by `node scripts/generate-override-notices.mjs`.

| Notice | Path | sha256 |
|---|---|---|
| `questions.allow-unpinned/1` | `status --allow-unpinned`, `authorize --allow-unpinned`, `why --allow-unpinned`, `survives --allow-unpinned`, `handover --allow-unpinned`, `export --allow-unpinned` | `0x5f5da048bcd3b1c448583bde75df1dd0c02c0429e7ab3a6bf6ae49a8214e5370` |
| `questions.no-witness/1` | `status --no-witness`, `authorize --no-witness`, `why --no-witness`, `survives --no-witness`, `handover --no-witness`, `export --no-witness` | `0x027ed0a0cf637d119a4f27566729726c05df4a09149a5e2c175a939f9bb24101` |
| `verify.allow-unpinned/1` | `verify --allow-unpinned` | `0xf310a43f52b1a1baf791ea479c6929ebfee43f58a9df20137024c8ed2aef0a49` |
| `verify.no-remote/1` | `verify --no-remote` | `0xb4bc4bef8957ce8569a879f23d8e2d1bb0c0e4f527fcf4976a7d5d753d5bd780` |
| `verify.allow-unreachable-witness/1` | `verify --allow-unreachable-witness` | `0xdd07019bf0e257237d240478edd368c9541fff06fe868b99027f98724e5baa4c` |
| `verify.accept-missing-anchor-entries/1` | `verify --accept-missing-anchor-entries` | `0x4f2484850bb594d1ace109555eb02fd82d2727a17d5bc4ad444f6214e3e7460d` |
| `export.verify.allow-unauthenticated-start/1` | `export verify --allow-unauthenticated-start` | `0x91607668e9a71ad192f41e36f541ed58cf8a2a76e0c7403c6aae33fc70fef493` |
| `verify.accept-rollback/1` | `verify --accept-rollback` | `0x496566a33c321390da9732ca1f6ae25c3fd0e843cddc30e75c5953a0c01c7eab` |
| `repin.accept-rollback/1` | `repin --accept-rollback` | `0x15df3afd45b076acfa0f681a1b405c6c9659a8fb5c9539e51c2611bbfd5761ad` |
| `migrate.accept-unpinned-source/1` | `migrate --accept-unpinned-source` | `0xafdfa3e83d63f347e524808f28a21a62096fd24252d4ed1ae67526cf5d8d4c4c` |
| `new-history.reuse-existing-key/1` | `init --reuse-existing-key`, `migrate --reuse-existing-key` | `0x19450fee30b52ac5ace892c21b521038d9da384ba2ac42dc6276bdda39380b20` |
| `new-history.no-next-key/1` | retired: no path shows it | `0x24b466a4f1d28f9455112606efd9855ef24cbe2031ec69e60b3c0eef514c8a8d` |
| `new-history.no-next-key/2` | `init --no-next-key`, `migrate --no-next-key` | `0xe39ef89ac94e225e725520d0a0d26c7efcb8cfd8f74fff750aead9e582713e89` |
| `init.no-require-on-open/1` | `init --no-require-on-open` | `0xc697e73e0d1155d0b61937f494e02085b1e8ec3456d80e071cecfe20d97fab1e` |
| `witness.allow-insecure-http/1` | `init --allow-insecure-http`, `witness add --allow-insecure-http` | `0x3adeebb5886f4d7f42262519356af44548cd122b124ed9ff8263670b8c5930af` |
| `witness.add.allow-offline/1` | `witness add --allow-offline` | `0x7955035362d8a886de0194bebf63f5d3a1989f18656b99575ae82982679c37a3` |
| `witness.remove.accept-loss/1` | `witness remove --accept-loss` | `0xe5c103cacc89e60078444b6772912e79ccfe0f8a9bc810568d18da3f9c1312eb` |
| `owner.emergency/1` | `owner rotate-key --emergency`, `owner commit-next-key --emergency`, `owner recover --emergency` | `0x316ac1c865d37cf57da7995140412206e2172d91b73909d9806e595b7686eb71` |
| `owner.reset-policy/1` | `owner rotate-key --reset-policy`, `owner commit-next-key --reset-policy`, `owner recover --reset-policy` | `0x9aeb9996c1065ac2c94ec9abd10afc2680f56ce461ec3021161d1fa5f4e6fc40` |
| `owner.recover/1` | `owner recover` | `0x79deee1bb3a4db93828821038df13ab95b22e1a1f289e7c3bdb5aef4435a3005` |
| `counterparty.allow-key-rebind/1` | `counterparty register --allow-key-rebind`, `counterparty rotate --allow-key-rebind` | `0xf25774853b365995ce89eea337bca2f0fee89d349b716accd89b81781eeed879` |
| `anchor.allow-remote/1` | `anchor --allow-remote` | `0x195d5d6f523f5c8fcf556751688be8de4a99bbdb2311d494b23202cb7cbaf922` |
| `anchor.allow-public-log/1` | `anchor --allow-public-log` | `0x94533dd462c20b23b12e93cb35f0a82713e31d8307aabf828cc9e450b479ee24` |
| `hook.init.allow-run-shell/1` | retired: no path shows it | `0x13677388a4e4bb26bc9cfac3c2c16313fcbfd37655b5b48d0da25e6b12b7d720` |
| `hook.init.allow-run-shell/2` | `hook init --allow run-shell` | `0xd6353f0d7e60743f7e5544753649792dcd4d6bfcb22113ab222ec21e1d07833f` |

## `questions.allow-unpinned/1`

First shipped in 1.0.0-rc.3. sha256 `0x5f5da048bcd3b1c448583bde75df1dd0c02c0429e7ab3a6bf6ae49a8214e5370`.

```text
--allow-unpinned: read this history without its pin check

What happened: the pin, the owner-signed record of the latest head kept beside
the history, is missing or unsigned. Likely causes: the file was copied
without its pin, a backup was restored, or the pin was deleted to hide events
cut from the end.

What this does: this one command reads the file as it is, and says so. Only
your comment is logged; the history is unchanged.

The trade-off: you get an answer, but it may come from a cut-back copy, where
a revoked grant looks active and spent budget unspent. Nothing to undo.

Look first (nothing has been done yet):
  irontrellis verify
  irontrellis witness status

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `questions.no-witness/1`

First shipped in 1.0.0-rc.3. sha256 `0x027ed0a0cf637d119a4f27566729726c05df4a09149a5e2c175a939f9bb24101`.

```text
--no-witness: answer without asking the remote witnesses

What happened: this history has remote witnesses, independent servers that
hold its latest head so that an older copy can be told apart from the latest.
One may be down, slow or gone.

What this does: this one command reads the file without asking any witness,
and says so. Only your comment is logged; the history is unchanged.

The trade-off: you get an answer, but not whether this copy is the latest. In
an older copy a revoked grant looks active and spent budget unspent. Nothing
to undo.

Look first (nothing has been done yet):
  irontrellis witness status

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `verify.allow-unpinned/1`

First shipped in 1.0.0-rc.3. sha256 `0xf310a43f52b1a1baf791ea479c6929ebfee43f58a9df20137024c8ed2aef0a49`.

```text
verify --allow-unpinned: let verify pass without a signed pin

What happened: the pin, the owner-signed record of the latest head, is missing
or unsigned. Likely causes: the file was copied without its pin, a backup was
restored, or the pin was deleted to hide removed events.

What this does: the missing or unsigned pin becomes a note instead of a
failure. A file behind its pin still fails. Only your comment is logged; the
history is unchanged.

The trade-off: verify can pass, but a pass no longer shows that this copy is
complete, so do not offer it as proof. Nothing to undo.

Look first (nothing has been done yet):
  irontrellis verify
  irontrellis witness status

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `verify.no-remote/1`

First shipped in 1.0.0-rc.3. sha256 `0xb4bc4bef8957ce8569a879f23d8e2d1bb0c0e4f527fcf4976a7d5d753d5bd780`.

```text
verify --no-remote: check the file alone, without the witnesses

What happened: this history has remote witnesses, independent servers that
hold its latest head, so they can show that this copy is not an older one
restored in place of the latest.

What this does: verify checks the file, its pin and its anchors, and asks no
witness. Only your comment is logged; the history is unchanged.

The trade-off: the check works offline. But then only evidence on this
machine, such as its pin or an anchor log, can catch a restored older copy,
and it may have been restored too. Nothing to undo: verify again with the
witnesses when they answer.

Look first (nothing has been done yet):
  irontrellis witness status

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `verify.allow-unreachable-witness/1`

First shipped in 1.0.0-rc.3. sha256 `0xdd07019bf0e257237d240478edd368c9541fff06fe868b99027f98724e5baa4c`.

```text
verify --allow-unreachable-witness: pass even if a witness does not answer

What happened: a remote witness may not answer. Likely causes: it is down, the
network is blocked, or its address changed. Someone who controls the network
can also make it look unreachable.

What this does: an unreachable witness becomes a note instead of a failure.
Witnesses that answer are still checked. Only your comment is logged; the
history is unchanged.

The trade-off: verify can pass while a witness is down, but if none answers, a
restored older copy is not ruled out. Nothing to undo: verify again once it
answers.

Look first (nothing has been done yet):
  irontrellis witness status

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `verify.accept-missing-anchor-entries/1`

First shipped in 1.0.0-rc.3. sha256 `0x4f2484850bb594d1ace109555eb02fd82d2727a17d5bc4ad444f6214e3e7460d`.

```text
verify --accept-missing-anchor-entries: skip anchors whose log entry is
missing

What happened: some local anchors in the history have no entry in their anchor
log. Likely causes: the log was archived or rotated, a different log was
given, or it was edited or deleted.

What this does: on this run only, those anchors count as not checked instead
of failing. An entry that differs still fails, and so does --require-anchor.
Only your comment is logged; the history is unchanged.

The trade-off: verify can pass, but those anchors prove nothing on this run.
Nothing to undo.

Look first (nothing has been done yet): find the archived log and pass it:
  irontrellis verify --anchors-file <archived log>

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `export.verify.allow-unauthenticated-start/1`

First shipped in 1.0.0-rc.3. sha256 `0x91607668e9a71ad192f41e36f541ed58cf8a2a76e0c7403c6aae33fc70fef493`.

```text
export verify --allow-unauthenticated-start: check a view whose start nobody
signed

What happened: this export view starts after the first event, and no owner
signature covers its state at that start. Likely causes: it was exported
without --attestations, or cut from a longer view.

What this does: every step from the start is still recomputed and checked. The
starting state is taken on trust. Only your comment is logged; the view is
unchanged.

The trade-off: you can check a partial view, but a view with a different start
would check just as well. Nothing to undo.

Look first (nothing has been done yet): get the view with its signatures, or
compare its start with a root you anchored:
  irontrellis export --view --from <n> --attestations

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `verify.accept-rollback/1`

First shipped in 1.0.0-rc.3. sha256 `0x496566a33c321390da9732ca1f6ae25c3fd0e843cddc30e75c5953a0c01c7eab`.

```text
verify --accept-rollback: accept this copy, as it is now, as the history

What happened: this copy is behind its pin, the pin is missing, damaged or
unsigned, or the anchor log holds a later head. Likely causes: a restored
backup, a copy without its pin, or events cut from the end.

What this does: re-pins the file as it is, signed with the owner key
(required). It asks no witness; repin --accept-rollback does.

The trade-off: the history works again, but later events, revocations
included, drop out. Undo: restore the newer copy before anything new is
written here; after that, the copies have split.

Look first (nothing has been done yet):
  irontrellis verify
  irontrellis witness status
and look for a newer copy in backups.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `repin.accept-rollback/1`

First shipped in 1.0.0-rc.3. sha256 `0x15df3afd45b076acfa0f681a1b405c6c9659a8fb5c9539e51c2611bbfd5761ad`.

```text
repin --accept-rollback: accept this copy, as it is now, as the history

What happened: this copy is behind its pin, the pin is missing or unsigned, or
the anchor log holds a later head. Likely causes: a restored backup, a copy
without its pin, or events cut from the end.

What this does: re-pins the file as it is, signed with the owner key. A
witness that holds a later head still refuses.

The trade-off: the history works again, but later events, revocations
included, drop out. Undo: restore the newer copy before anything new is
written here; after that, the copies have split.

Look first (nothing has been done yet):
  irontrellis verify
  irontrellis witness status
and look for a newer copy in backups.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is kept in the local disposition log with each notice's id,
the time, any key at hand, and the OS user and host as this machine reports
them (unverified); irontrellis dispositions record can import it into the
history. No secrets.
```

## `migrate.accept-unpinned-source/1`

First shipped in 1.0.0-rc.3. sha256 `0xafdfa3e83d63f347e524808f28a21a62096fd24252d4ed1ae67526cf5d8d4c4c`.

```text
migrate --accept-unpinned-source: migrate a source no pin vouches for

What happened: the source has no pin, or its pin does not match the file.
Continuity histories never have a pin. For others, likely causes: a restored
backup, a copy without its pin, or an edit.

What this does: migrates the source as it is, and the new owner key signs all
of it. The source itself is only marked as migrated.

The trade-off: you get a signed history, but if the source was cut back or
edited, your signature now vouches for it. Undo: none; if you doubt the source
later, stop using the new history.

Look first (nothing has been done yet): compare the source with a copy you
trust:
  irontrellis status --history <source> --allow-unpinned

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `new-history.reuse-existing-key/1`

First shipped in 1.0.0-rc.3. sha256 `0x19450fee30b52ac5ace892c21b521038d9da384ba2ac42dc6276bdda39380b20`.

```text
--reuse-existing-key: adopt the key file already in place

What happened: an owner key file, or a next-key file, already exists where the
new history's key would go. Likely causes: an interrupted earlier run, a key
you placed on purpose, or a planted one.

What this does: makes that file the owner key (and the next-key file the
committed next key). It does not check where the key came from, or who has
copies.

The trade-off: you can resume a setup, but anyone with a copy of that key can
sign as the owner from the first event. Undo: irontrellis owner rotate-key;
what this key signed stays signed.

Look first (nothing has been done yet): check who wrote the files, and when:
  ls -l <history>.owner-key.json <history>.owner-next-key.json

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `new-history.no-next-key/1`

First shipped in 1.0.0-rc.3. Retired: no path shows it; a recorded id still resolves to this text. sha256 `0x24b466a4f1d28f9455112606efd9855ef24cbe2031ec69e60b3c0eef514c8a8d`.

```text
--no-next-key: create the history without a committed next key

What happened: by default a new history commits to a next owner key that can
take it back if the owner key is lost or stolen (irontrellis owner recover).
Its file is written here; move it off this machine.

What this does: creates the history with no such commitment.

The trade-off: there is no next-key file to guard. But if the owner key is
lost, no next key can replace it; if it is stolen, you can rotate it, but so
can the thief. Undo, while you still hold the owner key:
  irontrellis owner commit-next-key

Look first (nothing has been done yet): decide where a next key could live,
such as another machine or a hardware key.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `new-history.no-next-key/2`

First shipped in 1.0.0-rc.4. sha256 `0xe39ef89ac94e225e725520d0a0d26c7efcb8cfd8f74fff750aead9e582713e89`.

```text
--no-next-key: create the history without a committed next key

What happened: by default a new history commits to a next owner key. Then a
planned change of the owner key needs both keys, so a thief who has only the
owner key can't make one. The next key replaces a lost owner key only if
recovery was enabled while you still held the owner key.

What this does: creates the history with no such commitment. The owner key
alone can then replace the owner key.

The trade-off: there is no next-key file to guard. But a thief who has the
owner key can replace it and shut you out. And a lost owner key can't be
replaced, so keep a second, protected copy of it. Undo, while you still hold
the owner key:
  irontrellis owner commit-next-key
To enable recovery in the same step, add --owner-policy <file>
(docs/OPERATOR.md 4.3).

Look first (nothing has been done yet): decide where a next key could live,
such as another machine or a hardware key.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `init.no-require-on-open/1`

First shipped in 1.0.0-rc.3. sha256 `0xc697e73e0d1155d0b61937f494e02085b1e8ec3456d80e071cecfe20d97fab1e`.

```text
init --no-require-on-open: no witness check before opening

What happened: you are binding a remote witness at creation. By default a
reader opens the history only with a witness answer up to a minute old: a copy
older than that answer is caught before anyone acts on it.

What this does: opening needs no witness answer. Writers still ask before
writing, as do verify and witness status.

The trade-off: reads work while the witness is down. But a reader handed an
older copy acts on it until the next write: a revoked grant looks active, and
spent budget comes back. Undo:
  irontrellis witness add <url> --verifier-key <key> --require-on-open

Look first (nothing has been done yet): ask whether this history's readers can
live with a stale answer.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `witness.allow-insecure-http/1`

First shipped in 1.0.0-rc.3. sha256 `0x3adeebb5886f4d7f42262519356af44548cd122b124ed9ff8263670b8c5930af`.

```text
--allow-insecure-http: talk to this witness over plain http

What happened: the witness URL starts with http://, and the host is not this
machine. Likely causes: a test server, a private network, or a typing mistake.

What this does: binds the witness at that URL and records that plain http was
allowed. Its answers are still signed and checked.

The trade-off: anyone on the network path can read the traffic, a registration
token included, and replay an older signed answer, so a rollback can go
unnoticed. Undo: bind it again at an https URL:
  irontrellis witness add https://<host> --verifier-key <key>

Look first (nothing has been done yet): ask the witness operator whether it
offers https.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `witness.add.allow-offline/1`

First shipped in 1.0.0-rc.3. sha256 `0x7955035362d8a886de0194bebf63f5d3a1989f18656b99575ae82982679c37a3`.

```text
witness add --allow-offline: bind a witness that cannot be reached now

What happened: the witness did not answer. Likely causes: it is down, the URL
or network is wrong, or it is not set up yet.

What this does: binds it without its signed registration receipt; the queue
registers the history later. The checks that it accepts this history and holds
no later head of it are not made now.

The trade-off: the binding is in place at once, but the witness vouches for
nothing until it answers, and writes may stall waiting for it. Undo:
irontrellis witness remove <url>.

Look first (nothing has been done yet): check the URL and the network, then:
  irontrellis witness status
  irontrellis witness sync

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `witness.remove.accept-loss/1`

First shipped in 1.0.0-rc.3. sha256 `0xe5c103cacc89e60078444b6772912e79ccfe0f8a9bc810568d18da3f9c1312eb`.

```text
witness remove --accept-loss: continue on this copy, without witnesses that
saw more

What happened: these witnesses hold a later head than this copy: they saw
events it lacks. Likely causes: an older backup, a lost latest copy, or a
cut-back copy someone handed you.

What this does: the owner key records that the history continues on this copy,
without those witnesses, and which heads were lost.

The trade-off: the history can be written again, but the lost events,
revocations included, are gone from it. Undo: none. Add a new witness
afterwards.

Look first (nothing has been done yet): look for a copy that holds the
witnesses' head:
  irontrellis witness status

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is also the reason for the loss. It is signed into this
history for good, readable by anyone who can read it, with each notice's id,
the time, the owner key, and the OS user and host as this machine reports them
(unverified). No secrets.
```

## `owner.emergency/1`

First shipped in 1.0.0-rc.3. sha256 `0x316ac1c865d37cf57da7995140412206e2172d91b73909d9806e595b7686eb71`.

```text
--emergency: change the owner keys here first, tell the witnesses later

What happened: a bound witness cannot be reached. Normally every bound witness
records a key change first. The usual reason not to wait: a leaked key.

What this does: records the change now, and queues it for the witnesses.

The trade-off: the new keys count here at once. But until a witness records
the change, it still accepts heads signed by the retired key, so whoever holds
that key can feed it a different history. Undo: none. Deliver it soon:
irontrellis witness sync, or the printed bundle.

Look first (nothing has been done yet):
  irontrellis witness status
and if they will be back soon, wait for them.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is also the key change's reason. It is signed into this
history for good, readable by anyone who can read it, with each notice's id,
the time, the owner key, and the OS user and host as this machine reports them
(unverified). No secrets.
```

## `owner.reset-policy/1`

First shipped in 1.0.0-rc.3. sha256 `0x9aeb9996c1065ac2c94ec9abd10afc2680f56ce461ec3021161d1fa5f4e6fc40`.

```text
--reset-policy: return to "any one owner key signs"

What happened: this history has an owner approval policy, so some control
events need several owner keys. A change of owner keys must say which policy
follows.

What this does: drops the policy, so afterwards any one owner key signs every
control event. This change itself still needs the signatures the current
policy asks for.

The trade-off: no waiting for co-signers, but one stolen or misused key is
then enough to act as the owner. Undo: a later key change with --owner-policy
<file>.

Look first (nothing has been done yet): see the policy in force; to keep or
adjust it, pass --owner-policy <file> instead:
  irontrellis owner status

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is also the key change's reason. It is signed into this
history for good, readable by anyone who can read it, with each notice's id,
the time, the owner key, and the OS user and host as this machine reports them
(unverified). No secrets.
```

## `owner.recover/1`

First shipped in 1.0.0-rc.3. sha256 `0x79deee1bb3a4db93828821038df13ab95b22e1a1f289e7c3bdb5aef4435a3005`.

```text
owner recover: replace the owner keys with the committed next keys

What happened: you are taking the history back, usually because an owner key
was lost or stolen, using the next keys committed in advance.

What this does: makes those next keys the owner keys, commits new next keys,
and retires the current owner keys at once, except any kept with
--keep-owner-key.

The trade-off: the old keys can no longer sign new events. But what they
signed stays, and a witness that has not recorded the recovery still accepts
their heads. Undo: none; a later key change can replace the keys again.

Look first (nothing has been done yet):
  irontrellis owner status
  irontrellis owner recover <same options> --dry-run

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is also the key change's reason. It is signed into this
history for good, readable by anyone who can read it, with each notice's id,
the time, the owner key, and the OS user and host as this machine reports them
(unverified). No secrets.
```

## `counterparty.allow-key-rebind/1`

First shipped in 1.0.0-rc.3. sha256 `0xf25774853b365995ce89eea337bca2f0fee89d349b716accd89b81781eeed879`.

```text
--allow-key-rebind: give a counterparty a key id or key it used before

What happened: this counterparty was retired, or rotate retires it now, and
the new keys reuse one of its old key ids with a different key, or an old key
under a different id. Likely causes: it reused a key, a correction, or a
typing mistake.

What this does: registers the keys anyway.

The trade-off: its receipts can be recorded again. But receipts are harder to
tie to a key when one id has named two keys, or one key two ids; and a
returning key retired because it leaked is trusted again. Undo: counterparty
rotate with fresh keys; receipts recorded meanwhile stay.

Look first (nothing has been done yet):
  irontrellis counterparty receipts <id>

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `anchor.allow-remote/1`

First shipped in 1.0.0-rc.3. sha256 `0x195d5d6f523f5c8fcf556751688be8de4a99bbdb2311d494b23202cb7cbaf922`.

```text
anchor --allow-remote: send this head to a Rekor log on another machine

What happened: the log you named is not on this machine. Anchoring puts the
current head on record outside your control, so the history is harder to
rewrite unnoticed.

What this does: allows the submission, over https only. It sends digests and
signatures, not the events.

The trade-off: you gain an outside record, but the log's operator sees the
digest, when you anchor, and your network address. Undo: none; you cannot
withdraw an entry from someone else's log.

Look first (nothing has been done yet): check who runs the log and what it
keeps. To stay on this machine:
  irontrellis anchor --kind local

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `anchor.allow-public-log/1`

First shipped in 1.0.0-rc.3. sha256 `0x94533dd462c20b23b12e93cb35f0a82713e31d8307aabf828cc9e450b479ee24`.

```text
anchor --allow-public-log: write this head to a public Sigstore log

What happened: you are anchoring to a public Sigstore transparency log, where
entries are public and permanent.

What this does: submits digests and signatures, not the events, with a fresh
signing key unless you pass --publisher-key. With --log sigstore, Sigstore's
timestamp service also time-stamps two digests.

The trade-off: a public, independent record that the head existed by a given
time. But anyone can see the digest and how often you anchor, and the log sees
your network address. Undo: none; public entries stay.

Look first (nothing has been done yet): a local log (--kind local), or a
private log whose access you control (--allow-remote), can limit who sees
this.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `hook.init.allow-run-shell/1`

First shipped in 1.0.0-rc.3. Retired: no path shows it; a recorded id still resolves to this text. sha256 `0x13677388a4e4bb26bc9cfac3c2c16313fcbfd37655b5b48d0da25e6b12b7d720`.

```text
irontrellis-hook init --allow run-shell: let the agent run shell commands

What happened: you are granting the agent run-shell while the agent, this hook
and the owner key share one OS user.

What this does: records the grant, signed by the owner key, for 30 days unless
you set --expires.

The trade-off: the agent's shell can read the owner key, or ask the signer
holding it, so it could sign grants you never made and the history would
verify clean: a tripwire, not a boundary. Undo: irontrellis revoke <grant id>
(shown with --verbose), and rotate the owner key if it may have been read.

Look first (nothing has been done yet): run the hook as a separate OS user, or
grant narrower actions.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```

## `hook.init.allow-run-shell/2`

First shipped in 1.0.0-rc.3. sha256 `0xd6353f0d7e60743f7e5544753649792dcd4d6bfcb22113ab222ec21e1d07833f`.

```text
irontrellis-hook init --allow run-shell: let the agent run shell commands

What happened: you are granting the agent run-shell while the agent, this hook
and the owner key share one OS user.

What this does: records the grant, signed by the owner key, for 30 days unless
you set --expires.

The trade-off: the agent's shell can read the owner key, or ask the signer
holding it, so it could sign grants you never made and the history would
verify clean: a tripwire, not a boundary. Undo: irontrellis revoke <grant id>
(shown with --verbose), and rotate the owner key if it may have been read.

Look first (nothing has been done yet): grant narrower actions, or keep the
owner key in a signer that asks a person to approve each signature
(docs/reference/custody-signers.md §4: ssh-add -c, or a hardware key with a
touch policy); on a host with no person to approve, such a signer refuses
every request.

Your comment is required: one line, up to 200 characters, at the prompt or
with --reason. It is signed into this history for good, readable by anyone who
can read it, with each notice's id, the time, the owner key, and the OS user
and host as this machine reports them (unverified). No secrets.
```
