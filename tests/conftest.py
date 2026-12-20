"""Shared pytest fixtures for SharkSleuth tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sharksleuth.wireshark import discover_tools  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"


@pytest.fixture(scope="session")
def tshark_path() -> str:
    """Locate TShark. Skips integration tests if Wireshark is not installed."""
    env = os.environ.get("SHARKSLEUTH_TSHARK")
    tools = discover_tools(env)
    if not tools.tshark:
        pytest.skip("TShark not found; set SHARKSLEUTH_TSHARK or install Wireshark to run integration tests.")
    os.environ["SHARKSLEUTH_TSHARK"] = tools.tshark
    return tools.tshark


@pytest.fixture(scope="session")
def tools(tshark_path: str):
    return discover_tools(tshark_path)


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture(scope="session")
def cli_env(tshark_path: str) -> dict[str, str]:
    env = dict(os.environ)
    env["SHARKSLEUTH_TSHARK"] = tshark_path
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    return env
