# Rebuild the proof program yourself

*RAmEx Labs. For IronTrellis 1.0.0-rc.3. Last reviewed: 23 November 2026.*

IronTrellis keeps a signed, tamper-evident history of what AI agents are allowed to do. Some of its checking is also built as a program for validity proofs: a proof shows that this exact program ran its checks correctly on given data. A proof like that is only as good as your knowledge of which program it was. So we publish the program's source, every input needed to build it, and a recipe that builds it with the network closed. This page shows how to run that recipe on your own machine and check that you get the same program we did.

You compare five identity values. The values we expect are in `release-assets/pins.json`, under `expectedIdentityValues`.

| Value | What it identifies |
|---|---|
| `elfSha256` | The compiled program that proofs are about (the "guest program") |
| `vmexeSha256` | Its executable form for the proof system |
| `executableCommitment`, `programPcsCommitment` | The proof system's two commitments for the program |
| `vmCommitment` | A commitment computed with the three published verifier-key files |

## 1. What you need

**Your own computer**, to check the download: git, Python 3 and Node.js 22.18 or later.

**A rebuild machine that you can delete afterwards.** Use a fresh virtual machine. The rebuild closes the machine's network with a firewall rule that lets through only your one open SSH connection, and it leaves that rule in place.

| Need | Detail |
|---|---|
| Processor and system | x86-64. We used Ubuntu 24.04 and have tried no other |
| Memory | 30 GiB or more, as the system reports it (a 32 GiB machine) |
| Free disk | 40 GiB in your home folder, and 30 GiB where Docker keeps its data if that is a different filesystem. Our own setup required 70 GiB free in all |
| Account | Not root, with `sudo` that asks for no password, logged in over SSH |
| Software | Docker Engine with the buildx plugin and its default `docker` driver, nftables, git, Python 3.11 or later, tmux |

If your provider gives you only root, make such an account first, as root. Give it only your own public key (not root's whole key file), keep any access restriction that key carries, and log in again as that account:

```sh
useradd -m -s /bin/bash rebuild
echo 'rebuild ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/rebuild && chmod 0440 /etc/sudoers.d/rebuild && visudo -c
install -d -m 0700 -o rebuild -g rebuild /home/rebuild/.ssh
echo 'ssh-ed25519 AAAA... you@example' > /home/rebuild/.ssh/authorized_keys    # your own public key line, nothing else
chown rebuild:rebuild /home/rebuild/.ssh/authorized_keys && chmod 0600 /home/rebuild/.ssh/authorized_keys
```

The rebuild refuses to start when the processor, account, memory, disk or Docker driver is wrong. We used Docker Engine 29.0.3 and buildx 0.37.2. On the rebuild machine:

```sh
grep VERSION_CODENAME /etc/os-release    # must show VERSION_CODENAME=noble (24.04): some images sold as 24.04 start 22.04
sudo apt-get update
sudo apt-get install -y git python3 nftables iptables tmux curl gpg
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
gpg --show-keys /etc/apt/keyrings/docker.asc    # must show 9DC8 5822 9FC7 DD38 854A  E2D8 8D81 803C 0EBF CD88
echo 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable' | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt-get update
V='5:29.0.3-1~ubuntu.24.04~noble'
sudo apt-get install -y --no-install-recommends docker-ce="$V" docker-ce-cli="$V" containerd.io='2.1.5-1~ubuntu.24.04~noble'
curl -fsSL -o buildx https://github.com/docker/buildx/releases/download/v0.37.2/buildx-v0.37.2.linux-amd64
echo '982ca20490b45ed1ec8d99795974d3d874a358f75938c9c237305010e6b7e548  buildx' | sha256sum --strict -c -
sudo install -D -m 0755 buildx /usr/local/lib/docker/cli-plugins/docker-buildx
sudo docker buildx inspect | grep Driver        # must show the docker driver
grep -q "$(hostname)" /etc/hosts || echo "127.0.1.1 $(hostname)" | sudo tee -a /etc/hosts
```

The last line matters: once the network is closed, the machine can look up its own name only in that file.

## 2. Download the release and check it

On your own computer:

```sh
git clone https://github.com/zerohourzulu/irontrellis
git -C irontrellis checkout v1.0.0-rc.3
mkdir release
```

Download every file of the [v1.0.0-rc.3 release](https://github.com/zerohourzulu/irontrellis/releases/tag/v1.0.0-rc.3) into `release`. Leave out the two "Source code" archives that GitHub adds to the page: they are not release files, and an extra file fails the check. Then:

```sh
node irontrellis/scripts/release-manifest.mjs --verify-release release
```

The command regenerates the release's manifest from the tag you checked out and compares it, byte for byte, with the one you downloaded. Then it checks the size and hash of every file the manifest names. Success prints a last line that starts with `release-manifest: VERIFIED`. A line that starts `release-manifest: NOT VERIFIED:` names a missing, extra or altered file. Stop if you see one.

Besides the npm packages, you now have the files for the rebuild: 22 files, about 2.32 GB in all. They are:

- the container's files;
- the guest-source archive `guest-source.tar`;
- the three verifier-key files.

Seven of them are the input archives, about 1.41 GB together: the host tree, the crate registry, the Rust toolchain and the others. The manifest, `irontrellis-release-manifest.json`, lists every file with its size and SHA-256. The files include an Ubuntu base image and packages, the Rust toolchain and the crates the build uses. Each comes with its own license, and the file `NOTICE` lists them all.

Set those files aside in a new folder, with a list of their sizes and hashes taken from the manifest you just checked. This copies about 2.32 GB, so allow room for it:

```sh
python3 - release rebuild <<'PY'
import hashlib, json, os, shutil, sys
src, dst = sys.argv[1:]
m = json.load(open(os.path.join(src, "irontrellis-release-manifest.json")))
g = m["guestSource"]
parts = [{"name": p["name"], "bytes": p["bytes"], "sha256": p["sha256"]}
         for p in m["containerAssets"]["items"] + m["publicVerifierComponents"]]
if g["publication"]["kind"] == "release-asset":
    parts.append({"name": g["archiveName"], "bytes": g["archiveBytes"], "sha256": g["archiveSha256"]})
os.makedirs(os.path.join(dst, "intake"))
for p in parts:
    shutil.copyfile(os.path.join(src, p["name"]), os.path.join(dst, "intake", p["name"]))
text = json.dumps({"packageParts": sorted(parts, key=lambda p: p["name"])}, sort_keys=True)
open(os.path.join(dst, "parts-manifest.json"), "x").write(text)
open(os.path.join(dst, "parts-manifest.sha256"), "x").write(hashlib.sha256(text.encode()).hexdigest() + "\n")
print(len(parts), "files copied to", os.path.join(dst, "intake"))
PY
```

It should print `22 files copied`. Open the one SSH connection the rebuild will keep, and leave that terminal open until the end:

```sh
ssh -M -S ~/.ssh/rebuild.sock -o ServerAliveInterval=30 -o ServerAliveCountMax=10 USER@MACHINE
```

From a second terminal, copy the folder across through that same connection:

```sh
scp -o ControlPath=~/.ssh/rebuild.sock -r rebuild USER@MACHINE:
```

## 3. Rebuild

In the open SSH session, start a new tmux server, so that the run does not depend on your terminal:

```sh
tmux -L rebuild new-session -s rebuild
```

Inside it:

```sh
R=$HOME/rebuild
mkdir -m 700 $R/ack
export A0_INTAKE=$R/intake A0_WORK=$R/work A0_ACK_RECORD_DIR=$R/ack
export A0_PARTS_MANIFEST=$R/parts-manifest.json
export A0_PARTS_MANIFEST_SHA256=$(cat $R/parts-manifest.sha256)
export A0_STAGE_HELPER=$R/intake/stage-parts.py
export A0_OPERATOR_START_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)
bash $R/intake/acceptance-driver.sh --execute-reviewed-candidate 2>&1 | tee $R/driver.log
```

The flag is required; it only confirms that you mean to run the rebuild. Some of the files carry labels from development, such as "internal review draft". Other files check them by hash, so they were kept; they are not instructions to you. This is what happens:

| | What happens |
|---|---|
| 1 | Every file is checked against your list. A notice about the third-party software is shown, and you type `I ACKNOWLEDGE` to go on. If you have read `NOTICE` already, add `--i-have-read-the-notice` to the command instead |
| 2 | The source's Git history is checked against the commit and tree that `pins.json` names |
| 3 | The base image is loaded and the network is closed |
| 4 | The recipe tests its own checks. A copy of one verifier-key file with one bit changed must be refused. A test container must be stopped by the time guard, which prints `GUARD_CONTROL_OBSERVED` |
| 5 | The build image is built. Then the program is rebuilt in separate containers that have no network: the source, the guest program, its executable form, the commitments |
| 6 | The five values are compared, and the result is written to `rebuild/work/result/run-observation.json` |

Once step 3 has closed the network, the only way into the machine is the SSH connection that was open when the rule was applied. If it drops, you cannot open a new one. The rebuild goes on, but you can read its result only through your provider's console. If that happens, delete the machine and start again on a fresh one.

## 4. Compare the result

Run both commands together in the second terminal on your own computer. If the transfer fails, the comparison will be skipped.

```sh
ssh -S ~/.ssh/rebuild.sock USER@MACHINE cat rebuild/work/result/run-observation.json > run-observation.json &&
python3 - run-observation.json irontrellis/release-assets/pins.json <<'PY'
import json, re, sys

def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj

def load(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file, object_pairs_hook=unique)

def compare(run, pins):
    names = ("elfSha256", "vmexeSha256", "executableCommitment",
             "programPcsCommitment", "vmCommitment")
    want = pins["expectedIdentityValues"]
    seen = run["identityComparisons"]
    if (pins["schema"] != "irontrellis-release-pins/1"
            or run["status"] != "MATCH_OBSERVED_REVIEW_REQUIRED"
            or run["publicPartsMatch"] is not True
            or set(want) != set(names) or set(seen) != set(names)):
        return False
    ok = True
    for name in names:
        pattern = r"[0-9a-f]{64}" if name.endswith("Sha256") else r"0x[0-9a-f]{64}"
        if not re.fullmatch(pattern, want[name]):
            return False
        same = seen[name]["observed"] == want[name]
        print("match  " if same else "DIFFERS", name)
        ok = ok and same
    return ok

try:
    ok = compare(load(sys.argv[1]), load(sys.argv[2]))
except (OSError, ValueError, KeyError, TypeError, RecursionError):
    ok = False
print("REBUILD MATCHES THE PUBLISHED VALUES" if ok else "NO MATCH")
sys.exit(0 if ok else 1)
PY
```

The **local comparison** exits 0 only when the result reports a match, the public parts match and all five observed values equal the values in the release tag. Look for five `match` lines and `REBUILD MATCHES THE PUBLISHED VALUES`. After a match you can delete the rebuild machine. If a command fails or you see `NO MATCH`, keep the files and follow section 5.

The **rebuild driver** on the other machine exits 2 both after a completed match and on twelve early refusals. Its exit status alone cannot tell you which happened. A completed match leaves the status `MATCH_OBSERVED_REVIEW_REQUIRED` for the comparison above. See [known issue 107](https://github.com/zerohourzulu/irontrellis/blob/v1.0.0-rc.3/docs/records/KNOWN-ISSUES-r3.md).

## 5. If it does not match

| What you see | What it means | What to do |
|---|---|---|
| `NOT VERIFIED` in section 2 | A release file is missing, extra or altered | Download again into an empty folder. If it repeats, report it |
| The script stops within seconds, with or without a message | The machine does not meet a need in section 1, a file failed its hash, or the notice was not acknowledged | Read the end of `driver.log`. Some of these stops print nothing and also exit with status 2, so go by the result file, never by the status. Start again on a fresh machine: the script refuses a work folder that already exists |
| No `run-observation.json`, and `rebuild/work/run.stderr` has a line that starts `FAIL:` | The rebuild ran and a check failed; the line says which. A rebuilt value that differs from the one the rebuild files expect ends this way | Keep the `rebuild` folder. Repeat once on a fresh machine |
| The transfer in section 4 fails | No comparison ran | Check that this rebuild produced a result file and that the original connection still works |
| `DIFFERS` in section 4 | An observed value differs from the value in the tag | Keep the result and report the difference |
| `NO MATCH` without a `DIFFERS` line | The comparison could not confirm a match | Check the result file, its status, the public parts and the five named values against the tag |

If a second fresh machine fails the same way, you have found something we need to know: either the build does not reproduce outside our machines, or the published values are wrong. Please report it as an issue at https://github.com/zerohourzulu/irontrellis/issues. Send `driver.log`, `run.stderr`, the output of section 4 and a description of your machine, and leave out any secrets. If you think the problem is a security weakness, report it privately as [SECURITY.md](https://github.com/zerohourzulu/irontrellis/blob/v1.0.0-rc.3/SECURITY.md) describes.

## 6. Time and disk space

| | |
|---|---|
| Download | About 2.32 GB for the rebuild's 22 files, plus the release's npm packages and manifest files |
| Rebuild machine | Not measured yet by following this guide exactly. Section 1 gives what the script requires |
| Time | Not measured yet by following this guide exactly. The built-in time limits in the next row cap it |
| Built-in time limits | 2 hours for the build image and 90 minutes for each rebuild stage |
| Disk | The script refuses to start below the free space in section 1. The peak has not been measured yet by following this guide exactly |
| Memory | The build image and the two largest stages are each capped at 20 GiB |

## What this shows, and what it doesn't

- **It shows** that the published source, built by the published recipe from the published inputs, gives a program with these identity values on your machine.
- **Four of the values belong to the rebuilt program.** The fifth, `vmCommitment`, is evidence about the verifier-key files. It does not bind them to the rebuilt program.
- **It checks no proof.** The seven published validity proofs are of the build released with 1.0.0-rc.2, and a hundred-event proof of the current build is not published yet ([TESTING](https://github.com/zerohourzulu/irontrellis/blob/v1.0.0-rc.3/docs/TESTING.md)).
- **The inputs are compared byte for byte with fixed hashes.** That shows they are the files the release names, not who made them. To gather them yourself, follow the steps, versions and hashes in `NOTICE`.
- **Our own rebuilds are not independent.** Our own two rebuilds ran on two fresh virtual machines on one computer of ours, and the project's AI agents ran and reviewed them. Yours would be the first by someone else. Tell us how it went, whichever way it went.
