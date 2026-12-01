"""Run actual ESPHome schema validation and code generation in isolation."""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}


def _has_esphome(interpreter):
    result = subprocess.run(
        [*interpreter, "-c", "from esphome.const import __version__"],
        env=ENV, capture_output=True, text=True, timeout=30,
    )
    return result.returncode == 0


@pytest.fixture(scope="module")
def esphome_python():
    if override := os.environ.get("EDGE_NET_ESPHOME_PYTHON"):
        python = shutil.which(override)
        if python:
            interpreter = [str(Path(python).absolute())]
            if _has_esphome(interpreter):
                return interpreter
        pytest.fail("EDGE_NET_ESPHOME_PYTHON must point to a Python with ESPHome installed")

    if cli := shutil.which("esphome"):
        # A console script usually points at its venv interpreter. Also check
        # beside it for entry points wrapped by a shell (e.g. long venv paths).
        entry_point = Path(cli).absolute()
        with entry_point.open("rb") as stream:
            shebang = stream.readline(512).decode("utf-8", errors="replace")
        interpreter = shlex.split(shebang[2:]) if shebang.startswith("#!") else []
        if interpreter and shutil.which(interpreter[0]) and _has_esphome(interpreter):
            return interpreter
        if python := shutil.which("python", path=str(entry_point.parent)):
            if _has_esphome([python]):
                return [python]

    if _has_esphome([sys.executable]):
        return [sys.executable]
    pytest.skip("esphome package not installed in this environment")


@pytest.mark.parametrize("group", ["collisions", "positives", "invalids", "full"])
def test_real_esphome_scope_schema(group, esphome_python):
    result = subprocess.run(
        [*esphome_python, str(ROOT / "tests/net_scope_schema.py"), "--group", group],
        cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert '"result": "PASS"' in result.stdout
