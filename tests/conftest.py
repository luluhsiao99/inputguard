"""Shared fixtures for the Precision test suite."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def policy() -> dict:
    return json.loads((ROOT / "policy" / "default.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def schema_policy(policy: dict) -> dict:
    """Turn on the schema rule that ships disabled in the default policy."""
    enabled = json.loads(json.dumps(policy))
    for rule in enabled["rules"]:
        if rule.get("kind") == "schema":
            rule["action"] = "reject"
    return enabled


def nested(depth: int) -> bytes:
    return ('{"a":' * depth + "1" + "}" * depth).encode("utf-8")
