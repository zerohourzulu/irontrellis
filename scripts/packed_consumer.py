"""Shared by the three packed-install checks (packages/remote-tools/test/verify-install.py, packages/remote/test/verify-install.py,
packages/mcp-gateway/src/http-verify-install.py). Each one packs the built packages as they are, release guard included, installs
the archives in an empty project and runs the package's own tests there. The versions of everything else are those the workspace has
installed (its lockfile), so that a check never tries a version that the package does not declare.

The tests are copied. A copy loses the first import of the repository's own runner (scripts/test-runner-only.mjs), which is not in
the project; in its place this module gives the tests a home of their own. A copied file that names a file which was not copied
stops the check before the first test, with both names.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER_IMPORT = re.compile(r'^import "(?:\.\./)+scripts/test-runner-only\.mjs"; ?', re.MULTILINE)
RELATIVE = re.compile(r'''(?:\bfrom\s*|\bimport\s*\(?\s*)['"](\.{1,2}/[^'"]+)['"]|new URL\(\s*['"](\.{1,2}/[^'"]+)['"]\s*,\s*import\.meta\.url''')


def manifest(package):
    return json.loads((package / "package.json").read_text())


def installed(package, name):
    """The version of a dependency that the workspace has installed for this package."""
    return manifest(package / "node_modules" / name)["version"]


def locked():
    """The lockfile's version of every package that it holds in one version only, for the dependencies of dependencies."""
    text = (ROOT / "pnpm-lock.yaml").read_text().split("\npackages:\n", 1)[1].split("\nsnapshots:\n", 1)[0]
    versions = {}
    for name, version in re.findall(r"^  '?((?:@[^/@\s]+/)?[^@'\s]+)@([^:'()\s]+)'?:", text, re.MULTILINE):
        versions.setdefault(name, set()).add(version)
    if not versions:
        raise SystemExit("pnpm-lock.yaml names no package")
    return {name: next(iter(found)) for name, found in versions.items() if len(found) == 1}


class Check:
    def __init__(self, output, node, pnpm, store=None, offline=False):
        self.output, self.node, self.pnpm, self.store, self.offline = Path(output).resolve(), node, pnpm, store, offline
        self.output.mkdir(parents=True, exist_ok=True)
        self.tarballs = self.output / "tarballs"
        self.tarballs.mkdir(exist_ok=True)
        self.env = dict(os.environ)
        if Path(node).is_absolute():
            self.env["PATH"] = str(Path(node).parent) + os.pathsep + self.env.get("PATH", "")
        self.steps = []

    def run(self, name, command, cwd, env=None, codes=(0,)):
        command = [str(word) for word in command]
        done = subprocess.run(command, cwd=cwd, env=env or self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (self.output / (name + ".log")).write_text(done.stdout)
        self.steps.append({"step": name, "command": command, "cwd": str(cwd), "exit": done.returncode})
        (self.output / "steps.json").write_text(json.dumps(self.steps, indent=2) + "\n")
        if done.returncode not in codes:
            raise SystemExit(f"{name} failed; see {self.output / (name + '.log')}")
        return done.stdout

    def pack(self, *packages):
        """Packs the packages; answers the dependencies that name the archives."""
        found = {}
        for package in packages:
            about = manifest(package)
            self.run("pack-" + package.name, [self.pnpm, "pack", "--pack-destination", self.tarballs], package)
            archive = self.tarballs / (about["name"].lstrip("@").replace("/", "-") + "-" + about["version"] + ".tgz")
            if not archive.is_file():
                raise SystemExit(f"pack-{package.name} left no {archive}")
            found[about["name"]] = "file:" + str(archive)
        (self.output / "tarball-identities.json").write_text(json.dumps([{"file": f.name, "bytes": f.stat().st_size,
            "sha256": hashlib.sha256(f.read_bytes()).hexdigest()} for f in sorted(self.tarballs.glob("*.tgz"))], indent=2) + "\n")
        return found

    def install(self, consumer, name, archives, others):
        consumer.mkdir(exist_ok=True)
        # The repository's own pnpm: without this line corepack takes whichever version it holds as its default.
        (consumer / "package.json").write_text(json.dumps({"name": name, "private": True, "type": "module", "packageManager": manifest(ROOT)["packageManager"],
            "dependencies": {**archives, **others}}, indent=2) + "\n")
        # The archives name each other by version; here every one of them is the archive just packed. The rest is as in the lockfile.
        (consumer / "pnpm-workspace.yaml").write_text(json.dumps({"packages": ["."], "autoInstallPeers": False, "overrides": {**locked(), **others, **archives}}, indent=2) + "\n")
        command = [self.pnpm, "install", "--ignore-scripts", "--config.update-notifier=false", "--config.fetch-retries=0"]
        if self.store:
            command += ["--store-dir", Path(self.store).resolve()]
        if self.offline:
            command.append("--offline")
        self.run("install", command, consumer)

    def test_env(self):
        """The tests' own home: nothing they write reaches the caller's ~/.irontrellis."""
        home, histories = self.output / "home", self.output / "histories"
        home.mkdir(mode=0o700, exist_ok=True)
        histories.mkdir(exist_ok=True)
        env = {k: v for k, v in self.env.items() if not k.startswith("IRONTRELLIS_")}
        return {**env, "HOME": str(home), "USERPROFILE": str(home), "IRONTRELLIS_TEST_HISTORY_DIR": str(histories)}

    def tests(self, name, files, cwd):
        """Runs the test files; a run without a finished test is a failure, whatever its exit status."""
        files = sorted(files)
        if not files:
            raise SystemExit(f"{name}: no test file was selected")
        text = self.run(name, [self.node, "--test", "--test-reporter=tap", *files], cwd, self.test_env())
        count = {key: int(value) for key, value in re.findall(r"^# (tests|pass|fail|cancelled|skipped) (\d+)$", text, re.MULTILINE)}
        if count.get("pass", 0) == 0 or count.get("fail") != 0 or count.get("cancelled") != 0:
            raise SystemExit(f"{name}: no finished run; see {self.output / (name + '.log')}")
        return {"files": len(files), **count}

    def types(self, consumer, target, compiler=None, extra=(), known=()):
        """Checks the declarations with the target's own library and with ESNext. `known` names what may be found with ESNext, as
        "file TSnumber": nothing else may appear, and an entry that no longer appears must leave the list."""
        command = [self.node, compiler or "node_modules/typescript/bin/tsc", "--noEmit", "--pretty", "false", "--strict", "--skipLibCheck", "false",
            "--module", "NodeNext", "--moduleResolution", "NodeNext", "--target", target, *extra]
        self.run("declarations", [*command, "--lib", target + ",DOM", "consumer.mts"], consumer)
        text = self.run("declarations-esnext", [*command, "--lib", "ESNext,DOM", "consumer.mts"], consumer, codes=(0, 1, 2))
        errors = [line for line in text.splitlines() if re.search(r"error TS\d+", line)]
        places = (re.search(r"(?:^|/)([^/]+)\(\d+,\d+\): error (TS\d+)", line) for line in errors)
        found = {" ".join(place.groups()) if place else line for place, line in zip(places, errors)}
        if found != set(known) or bool(self.steps[-1]["exit"]) != bool(found):
            raise SystemExit(f"declarations-esnext found {sorted(found)}, expected {sorted(known)}; see {self.output / 'declarations-esnext.log'}")


def copy_test(source, target, names=()):
    """Copies one test file: without the repository's runner import, and with the packages' names for their own files."""
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.suffix != ".mjs":
        shutil.copy2(source, target)
        return
    text = RUNNER_IMPORT.sub("", source.read_text())
    for old, new in names:
        text = text.replace("'" + old, "'" + new)
    target.write_text(text)


def nothing_missing(folder):
    missing = [f"{file.relative_to(folder)} names {name}" for file in sorted(folder.rglob("*.mjs")) if "node_modules" not in file.relative_to(folder).parts
        for name in (a or b for a, b in RELATIVE.findall(file.read_text())) if not (file.parent / name).is_file()]
    if missing:
        raise SystemExit("not copied into the project: " + "; ".join(missing))
