#!/bin/bash
# Writes one release's corpus with that release's own CLI (it produced corpus/irontrellis-1.0.0-rc.2/).
#
#   generate/release-corpus.sh <checkout of the release, built> <output dir> <this repository>
#
# Then copy the output into corpus/<release>/ without private keys (*owner-key*.json, *owner-next-key*.json,
# session-key.json: reading needs none), add the entries (generate/entries.mjs), record the release's verdicts with its
# own build (run.mjs --record <release> --cli <its bin> --core <its core dist>), and append the new files to FROZEN.sha256.
# Histories are written at the host clock with random ids: a corpus is written once and frozen, never regenerated.
#
# The witnessed history needs a running witness of the same release:
#   irontrellis-witness init --data <dir> --name witness.local; irontrellis-witness token create --data <dir>
#   irontrellis-witness serve --data <dir> --listen 127.0.0.1:8411
#   irontrellis init --history <out>/witnessed/h.jsonl --witness http://127.0.0.1:8411 --verifier-key <key> --token <token> --mode sync
#   irontrellis --history <out>/witnessed/h.jsonl agent create agent:alice
#   irontrellis --history <out>/witnessed/h.jsonl grant grant:1 --to agent:alice --actions pay --resources acct:1 --expires 2030-01-01T00:00:00Z
# (stop the witness afterwards: the corpus records how the history reads when its witness is gone).
set -u
RC=$1; OUT=$2; REPO=$3
IT="node $RC/packages/cli/bin/irontrellis.mjs"
rm -rf $OUT/native $OUT/rotated $OUT/mig-legacy $OUT/mig-v1 $OUT/session-tail; mkdir -p $OUT/session-tail $OUT/native $OUT/rotated $OUT/mig-legacy $OUT/mig-v1
run() { echo "+ $*" >&2; "$@" > /dev/null || echo "FAILED($?): $*" >&2; }
# ---- native: structure, grants, budget, checkpoint, local anchor, session, revoke
H=$OUT/native/h.jsonl
run $IT init --history $H
run $IT --history $H agent create agent:alice
run $IT --history $H agent create agent:bob
run $IT --history $H role create role:ops
run $IT --history $H appoint agent:alice --role role:ops --tenure tenure:1 --number 1
run $IT --history $H grant grant:1 --to agent:alice --actions pay,read --resources acct:1 --expires 2030-01-01T00:00:00Z
run $IT --history $H grant grant:2 --to agent:bob --actions read --resources acct:1 --expires 2030-01-01T00:00:00Z
run $IT --history $H budget declare budget:1 --count-cap 5 --actions pay
run $IT --history $H checkpoint create --id checkpoint:1
run $IT --history $H anchor --kind local
run $IT --history $H session admit session:1 --agent agent:alice --epoch 1 --key key:1 --expires $(date -u -d '+12 hours' +%Y-%m-%dT%H:%M:%SZ) --new-key $OUT/native/session-key.json
$IT --history $H authorize --actor agent:alice --action pay --resource acct:2 --record-refusal --session session:1 --session-key $OUT/native/session-key.json >/dev/null; echo "authorize exit $? (2 = DENY recorded)" >&2
run $IT --history $H revoke grant:2
run $IT --history $H succession declare succession:1 --from agent:alice --to agent:bob --role role:ops
run $IT --history $H checkpoint create --id checkpoint:2
$IT --history $H export --json > $OUT/native/export-events.json || echo "FAILED export" >&2
$IT --history $H export --view --records --attestations > $OUT/native/view-full.json || echo "FAILED view" >&2
N=$(( $(wc -l < $H) - 1 ))
$IT --history $H export --from 2 --to $N --records --attestations > $OUT/native/view-mid-unsigned-start.json || echo "FAILED view mid" >&2
# checkpoint:1 sits at position 9 -> a view from 8 starts at a signed state (checkpoint at from+1)
$IT --history $H export --from 8 --to $N --records --attestations > $OUT/native/view-mid-signed-start.json || echo "FAILED view mid2" >&2
# ---- rotated: owner key rotation through the committed next key
H=$OUT/rotated/h.jsonl
run $IT init --history $H
run $IT --history $H agent create agent:alice
run $IT --history $H grant grant:1 --to agent:alice --actions pay --resources acct:1 --expires 2030-01-01T00:00:00Z
run $IT --history $H owner rotate-key
run $IT --history $H grant grant:2 --to agent:alice --actions read --resources acct:1 --expires 2030-01-01T00:00:00Z
run $IT --history $H anchor --kind local
$IT --history $H export --view --records --attestations > $OUT/rotated/view-full.json || echo "FAILED view" >&2
N=$(( $(wc -l < $H) - 1 ))
$IT --history $H export --from 1 --to $N --records --attestations > $OUT/rotated/view-mid-unsigned-start.json || echo "FAILED view mid" >&2
# ---- migrations
cp $REPO/packages/reference-0.2/tests/fixtures/handover-history.jsonl $OUT/mig-legacy/source.jsonl
run $IT migrate $OUT/mig-legacy/source.jsonl $OUT/mig-legacy/target.jsonl --accept-unpinned-source
cp $REPO/conformance/v1/histories/handover-v1.jsonl $OUT/mig-v1/source.jsonl
run $IT migrate $OUT/mig-v1/source.jsonl $OUT/mig-v1/target.jsonl --accept-unpinned-source
# ---- session-tail: the last event is session-signed, so the pin is attested at an earlier head
H=$OUT/session-tail/h.jsonl
run $IT init --history $H
run $IT --history $H agent create agent:alice
run $IT --history $H grant grant:1 --to agent:alice --actions read --resources acct:1 --expires 2030-01-01T00:00:00Z
run $IT --history $H session admit session:1 --agent agent:alice --epoch 1 --key key:1 --expires $(date -u -d '+12 hours' +%Y-%m-%dT%H:%M:%SZ) --new-key $OUT/session-tail/session-key.json
$IT --history $H authorize --actor agent:alice --action pay --resource acct:1 --record-refusal --session session:1 --session-key $OUT/session-tail/session-key.json >/dev/null; echo "authorize exit $? (2 = DENY recorded)" >&2
