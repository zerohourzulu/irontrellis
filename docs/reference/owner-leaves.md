# When an owner leaves

This page is for a history with several owners. Every command on it was run once, on macOS, before this release; what is marked *not run* is text only. The commands use the history that `IRONTRELLIS_HISTORY` names.

Your history has three owner keys, a `threshold` of 2, `recovery` switched on and one committed next key. Anna is `owner:1`, Ben `owner:ben`, Cora `owner:cora`. Before each step, stop everything that writes to the history, agents and gateways too: a record written meanwhile makes the signatures worthless.

## (a) Cora leaves on good terms

Cora hands over the next key (`next.json`), if she holds it. Dan, the new owner, makes a key. Somebody who is **not** an owner makes the new next key (`next2`).

Dan runs:

```sh
ssh-keygen -t ed25519 -f dan
ssh-add dan
irontrellis signer ref --next --signer ssh-agent --public-key "$(cat dan.pub)" --key-id owner:dan --out dan-next.json
```

The holder of the new next key runs:

```sh
ssh-keygen -t ed25519 -f next2
```

Before you meet, write down who holds which key. **Anna's key and the next key are two votes: she can do all of this alone, and watching gives Ben no right to approve.** Then meet at Anna's computer, with Dan's ssh-agent.

1. Preview. Everybody compares people, keys and policy.

```sh
irontrellis owner recover --next-key next.json --keep-owner-key owner:1,owner:ben --new-next-public-key "$(cat dan.pub)" --owner-policy policy.json --reason "Cora leaves" --dry-run
```

2. Ben watches. This makes the old next key an owner for a moment.

```sh
irontrellis owner recover --next-key next.json --keep-owner-key owner:1,owner:ben --new-next-public-key "$(cat dan.pub)" --owner-policy policy.json --reason "Cora leaves" --yes
irontrellis owner status
```

3. Step 4 is a decision of its own: preview and compare again.

```sh
irontrellis owner recover --next-key dan-next.json --keep-owner-key owner:1,owner:ben --new-next-public-key "$(cat next2.pub)" --owner-policy policy.json --reason "Dan joins" --dry-run
```

4. Ben watches.

```sh
irontrellis owner recover --next-key dan-next.json --keep-owner-key owner:1,owner:ben --new-next-public-key "$(cat next2.pub)" --owner-policy policy.json --reason "Dan joins" --yes
irontrellis owner status
```

After steps 2 and 4, check the owners and the head (`irontrellis status`), also after a warning such as `ROTATION_CHECKPOINT_MISSING`: the change is recorded. Never repeat it to get a checkpoint. The owners are now Anna, Ben and Dan.

## (b) Cora is gone or not trusted, and holds only her own key

Do (a) at once, without her. Until then she has one vote of two, and with the setting in (d) she can stop your agents alone.

## (c) The same, and she holds the only next key

She has two votes for a key change and can make herself the only owner. At once, Anna and Ben switch `recovery` off:

Anna runs this; `company` stands for your owner id:

```sh
node policy.mjs history.jsonl company policy-gone.json "Cora left"
```

Anna sends `request.json` to Ben, who puts it into a new private folder. Before he signs, he compares the head with his own copy (`irontrellis status`) and reads the policy. His `answer.json` goes into Anna's folder for this request.

Ben runs:

```sh
irontrellis cosign request.json --key ben.json --out answer.json
```

With a witness, prove that it has the change:

```sh
irontrellis witness sync
```

It must say `SYNCED` and `0 not yet witnessed`. Restart your agents only then.

**What a witness adds.** In a trial with one required witness, the witness accepted only the branch that reached it first. Once it had our change, it refused Cora's older copy. When hers came first, it refused ours. With no witness, both copies pass `verify`.

**What still works.** Anna and Ben can grant, withdraw and change the policy. Cora's key still counts as second signature on grants.

**What never works again,** unless Cora gives the next key back: adding, replacing or removing an owner key. The committed next key stays binding without `recovery`; otherwise a thief of two keys could choose the next one.

**So make a new history** (run once). A history with three owners needs a small program (see (d)). Settle open duties. Outside both histories, keep the old file, its witness evidence, and a statement signed by Anna and Ben, not with owner keys, that names both history ids and the old head. Grant every permission afresh.

## (d) At the very beginning

**If the only next key leaves with an owner, you need a new history. Now you can avoid that.**

The command line can't make a history with three owners. It needs a small program: `createLocalOwner` with `coOwnerKeys` (reference: `docs/reference/api-owner.md`), then `policy.mjs`.

Give the next key to somebody who is not an owner, and a sealed copy to a second place, also not an owner's. Then nobody has two votes. At first it lies beside the history (`.owner-next-key.json`): move it the same day, once you have checked that both copies can be read (*not run*).

`policy.json` lets one owner stop work, never widen it. Set it as in (c):

```json
{"threshold":2,"recovery":"COMMITTED_NEXT_KEYS","byType":{"AUTHORITY_REVOKED":1,"CONTROL_EPOCH_ADVANCED":1}}
```

One owner alone can then withdraw permissions and stop every agent, again and again. It takes two to grant, restart an agent, lift a prohibition, or withdraw a permission that a prohibition depends on. Leave `AGENT_TERMINATED` out: one owner could end agents for good, and their roles stay locked.

`policy-gone.json`, for (c):

```json
{"threshold":2,"keyClasses":{"owner:cora":"AGENT"},"byType":{"AUTHORITY_REVOKED":1,"CONTROL_EPOCH_ADVANCED":1}}
```

`policy.mjs`, for (c) and (d), beside your installed `node_modules`:

```js
import { openLocalOwner } from "@ramex-labs/irontrellis/local";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
const [historyFile, owner, policyFile, reason] = process.argv.slice(2);
const first = JSON.parse(readFileSync(historyFile, "utf8").split("\n")[0]);
const domain = first.event.data.domain;
const authorize = async ({ event, challenge, challengeHash, previousHead, required, signers }) => {
  const dir = mkdtempSync("request-"); // a new private folder for every request
  writeFileSync(dir + "/request.json", JSON.stringify({ version: "irontrellis-cosign-prepared/1", commandId: "change the owner policy",
    historyId: first.recordHash, domain, previousHead, event, challenge, challengeHash, required, signers,
    createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 3600000).toISOString() }), { flag: "wx", mode: 0o600 });
  console.log(dir + "/request.json is ready; waiting for " + dir + "/answer.json");
  while (!existsSync(dir + "/answer.json")) await new Promise((done) => setTimeout(done, 1000));
  const { keyId, signature } = JSON.parse(readFileSync(dir + "/answer.json", "utf8"));
  return [{ keyId, signature }];
};
const handle = openLocalOwner({ historyFile, domain, owner, controller: owner, now: () => Date.now(), authorize });
const answer = await handle.rotateOwnerPolicy({ ownerPolicy: JSON.parse(readFileSync(policyFile, "utf8")), reason });
console.log(answer);
if (answer.witness) console.log("witness:", answer.witness);
await handle.flush(); // sends the change to a bound witness before the program ends
handle.close();
```

*Last reviewed: 26 December 2026. This page is revisited at each release.*
