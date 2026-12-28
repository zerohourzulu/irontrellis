#!/usr/bin/env python3
"""Reads every file in .github/workflows before a push. GitHub does not start a workflow that it cannot read: a slip there is a
missing run, not a red one, and the release waits for a CI run that never comes.

    python3 -I scripts/check-workflows.py [--root <checkout>]

Exit 0 when every file is in order, 1 with one line per finding, 2 when it could not look. It needs PyYAML (python3-yaml on Ubuntu
and Debian) and bash; the repository has no YAML parser of its own, and this check is not worth a dependency of the packages.

What it finds: text that is not YAML; a key given twice (PyYAML keeps the last one silently, GitHub refuses the file); a key
GitHub does not know at the top, in a job or in a step (a misspelt "needs" or "if" would be refused, too); a job without runs-on
and steps; a step with both or neither of run and uses; two steps with one id; a needs that names no job; an expression that is
opened and not closed; a bash script that bash cannot parse; a script of this repository that a step runs and that is not there.
It does not know contexts, the inputs of actions, or PowerShell.
"""
import re
import shutil
import subprocess
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("check-workflows: PyYAML is not installed for " + sys.executable + " (Ubuntu and Debian: python3-yaml)", file=sys.stderr)
    sys.exit(2)

TOP = {"name", "run-name", "on", "permissions", "env", "defaults", "concurrency", "jobs"}
JOB = {"name", "permissions", "needs", "if", "runs-on", "environment", "concurrency", "outputs", "env", "defaults", "steps", "timeout-minutes",
       "strategy", "continue-on-error", "container", "services", "uses", "with", "secrets"}
STEP = {"id", "if", "name", "uses", "run", "working-directory", "shell", "with", "env", "continue-on-error", "timeout-minutes"}
# A path of this repository in a run script, with nothing in it that the shell would replace.
SCRIPT = re.compile(r"(?<![\w./$*{}-])((?:scripts|conformance|packages|bench|verification|python|experimental)/[\w./@-]+\.(?:mjs|js|py|sh))(?![\w*])")


def check(path, root, bash):
    found = []

    def add(node, text):
        found.append((node.start_mark.line + 1 if node is not None else 1, text))

    def pairs(node):
        """A mapping node as { key: value node }, each repeated key a finding."""
        out = {}
        if not isinstance(node, yaml.MappingNode):
            return out
        for key, value in node.value:
            if key.value in out:
                add(key, "the key " + repr(key.value) + " is given twice")
            out[key.value] = value
        return out

    def everywhere(node, seen):
        if id(node) in seen:
            return
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            pairs(node)
            for key, value in node.value:
                everywhere(key, seen)
                everywhere(value, seen)
        elif isinstance(node, yaml.SequenceNode):
            for value in node.value:
                everywhere(value, seen)
        else:
            rest = re.sub(r"\$\{\{(?:'[^']*'|(?!\}\}|\$\{\{).)*\}\}", "", node.value, flags=re.S)
            if "${{" in rest:
                add(node, "an expression is opened with ${{ and not closed")

    def unknown(node, keys, allowed, where):
        for key, _ in node.value if isinstance(node, yaml.MappingNode) else []:
            if key.value not in allowed:
                add(key, where + " has a key GitHub does not know: " + repr(key.value))

    try:
        documents = list(yaml.compose_all(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader))
    except (yaml.YAMLError, UnicodeDecodeError) as error:
        mark = getattr(error, "problem_mark", None)
        return [(mark.line + 1 if mark else 1, "not YAML: " + " ".join(str(getattr(error, "problem", None) or error).split()))]
    if len(documents) != 1 or not isinstance(documents[0], yaml.MappingNode):
        return [(1, "not one YAML mapping")]
    top = documents[0]
    everywhere(top, set())
    keys = {key.value: value for key, value in top.value}
    unknown(top, keys, TOP, "the workflow")
    if "on" not in keys:
        add(top, "the workflow has no 'on'")
    jobs = {key.value: value for key, value in keys["jobs"].value} if isinstance(keys.get("jobs"), yaml.MappingNode) else {}
    if not jobs:
        add(top, "the workflow has no jobs")
    for name, job in jobs.items():
        where = "job " + name
        body = {key.value: value for key, value in job.value} if isinstance(job, yaml.MappingNode) else {}
        unknown(job, body, JOB, where)
        needs = body.get("needs")
        for need in [] if needs is None else needs.value if isinstance(needs, yaml.SequenceNode) else [needs]:
            if need.value not in jobs:
                add(need, where + " needs " + repr(need.value) + ", which is no job of this workflow")
        if "uses" in body:
            continue
        if "runs-on" not in body:
            add(job, where + " has no runs-on")
        steps = body.get("steps")
        if not isinstance(steps, yaml.SequenceNode) or not steps.value:
            add(job, where + " has no steps")
            continue
        windows = "windows" in getattr(body.get("runs-on"), "value", "") if isinstance(body.get("runs-on"), yaml.ScalarNode) else False
        ids = set()
        for number, step in enumerate(steps.value, 1):
            at = where + ", step " + str(number)
            part = {key.value: value for key, value in step.value} if isinstance(step, yaml.MappingNode) else {}
            if "name" in part:
                at += " (" + part["name"].value[:60] + ")"
            unknown(step, part, STEP, at)
            if ("run" in part) == ("uses" in part):
                add(step, at + " must have one of run and uses")
            if "id" in part:
                if part["id"].value in ids:
                    add(part["id"], at + ": the id " + repr(part["id"].value) + " is used twice")
                ids.add(part["id"].value)
            if "run" not in part:
                continue
            text = re.sub(r"\$\{\{.*?\}\}", "EXPRESSION", part["run"].value, flags=re.S)
            shell = part["shell"].value if "shell" in part else "pwsh" if windows else "bash" if "runs-on" in body else "unknown"
            if shell.split()[0] in ("bash", "sh"):
                parsed = subprocess.run([bash, "-n"], input=text, capture_output=True, text=True)
                if parsed.returncode != 0:
                    add(part["run"], at + ": bash cannot parse the script: " + " ".join(parsed.stderr.split())[:200])
            base = root / part["working-directory"].value if "working-directory" in part else root
            for script in sorted(set(SCRIPT.findall(text))):
                if not (base / script).is_file() and not (root / script).is_file():
                    add(part["run"], at + " names " + script + ", which is not in the repository")
    return found


def main():
    args = sys.argv[1:]
    if args and (len(args) != 2 or args[0] != "--root"):
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(args[1] if args else Path(__file__).resolve().parents[1]).resolve()
    folder = root / ".github" / "workflows"
    files = sorted(p for p in folder.glob("*") if p.suffix in (".yml", ".yaml")) if folder.is_dir() else []
    bash = shutil.which("bash")
    if not files or bash is None:
        print("check-workflows: " + ("no bash on PATH" if files else "no workflow files in " + str(folder)), file=sys.stderr)
        return 2
    count = 0
    for path in files:
        for line, text in sorted(check(path, root, bash)):
            count += 1
            print("FAIL " + path.relative_to(root).as_posix() + ":" + str(line) + ": " + text)
    print("check-workflows: " + str(len(files)) + " files, " + str(count) + " finding" + ("" if count == 1 else "s"))
    return 1 if count else 0


sys.exit(main())
