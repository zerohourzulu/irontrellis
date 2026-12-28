"""Only a refusal: pyproject.toml describes the package. The pip of Ubuntu 22.04 builds with the system's setuptools 59, which
cannot read that file, and would report "Successfully installed UNKNOWN-0.0.0" with nothing usable in it."""
import re

import setuptools

if tuple(int(n) for n in re.findall(r"\d+", setuptools.__version__)[:3]) < (77, 0, 3):  # as pyproject.toml requires
    raise SystemExit(f"irontrellis: setuptools {setuptools.__version__} cannot read this pyproject.toml (77.0.3 or later can), so nothing was installed. Install in a new environment made with Python 3.11 or later: python3 -m venv FOLDER")
setuptools.setup()
