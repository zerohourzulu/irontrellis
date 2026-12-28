"""The packaging files. python/setup.py: the pip of Ubuntu 22.04 builds with setuptools 59, which cannot read pyproject.toml
and installed an empty package "UNKNOWN 0.0.0" with exit 0. The build stops there instead; a setuptools that reads the file
goes on. pyproject.toml: the licence is an SPDX expression, because setuptools drops the older form on 18 February 2027."""
from __future__ import annotations

import runpy
import sys
import tomllib
from types import SimpleNamespace

import pytest

from conftest import PYTHON_ROOT

CONFIG = tomllib.loads((PYTHON_ROOT / "pyproject.toml").read_text("utf-8"))
OLDEST = CONFIG["build-system"]["requires"][0].partition(">=")[2]


def _run(monkeypatch, version):
    calls = []
    monkeypatch.setitem(sys.modules, "setuptools", SimpleNamespace(__version__=version, setup=lambda: calls.append(version)))
    runpy.run_path(str(PYTHON_ROOT / "setup.py"))
    return calls


@pytest.mark.parametrize("version", ["59.6.0", "68.2.2", "76.1.0", "77.0.1"])
def test_an_old_setuptools_is_refused(version, monkeypatch):
    with pytest.raises(SystemExit, match=f"setuptools {version} cannot read this pyproject.toml .{OLDEST} or later can., so nothing was installed"):
        _run(monkeypatch, version)


@pytest.mark.parametrize("version", [OLDEST, "78.1", "84.2.1", "80.9.0.post20250101"])
def test_a_setuptools_that_reads_the_file_goes_on(version, monkeypatch):
    assert _run(monkeypatch, version) == [version]


def test_the_licence_has_the_form_setuptools_keeps():
    project = CONFIG["project"]
    assert CONFIG["build-system"]["requires"] == ["setuptools>=77.0.3"]
    assert (project["license"], project["license-files"]) == ("Apache-2.0", ["LICENSE", "NOTICE"])
    assert all((PYTHON_ROOT / name).is_file() for name in project["license-files"])
    assert [c for c in project["classifiers"] if c.startswith("License ::")] == [], "setuptools refuses a licence classifier beside an expression"
