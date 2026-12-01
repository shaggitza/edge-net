"""Shared include layout for host compilation of ESPHome external components."""

from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def component_include_dir(tmp_path_factory):
    # ESPHome stages external components under esphome/components for the
    # generated build. Mirror that layout for direct g++ invocations.
    root = Path(__file__).resolve().parents[1]
    directory = tmp_path_factory.mktemp("cpp-include")
    (directory / "esphome").mkdir()
    (directory / "esphome/components").symlink_to(root / "components", target_is_directory=True)
    return directory
