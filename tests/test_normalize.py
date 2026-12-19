"""N01-N08 plus the encoding transforms that feed the main detection path."""

from __future__ import annotations

import pytest

from inputguard import run
from inputguard.normalize import InvalidEncoding, decode_layers, nfkc, normalize, strip_zero_width, to_utf8

from conftest import nested


@pytest.mark.parametrize(
    ("payload", "expected_code"),
    [
        (b'{"a":1,"b":"x"}', "OK"),
        (b"hello world", "OK"),
        (b"", "EMPTY_INPUT"),
        ("你好 🌏".encode(), "OK"),
        (b"a" * 65536, "OK"),
        (b"\n\t ", "OK"),
        (nested(12), "OK"),
    ],
)
def test_normal_cases(payload: bytes, expected_code: str, policy: dict) -> None:
    verdict = run(payload, policy)
    assert verdict.reason_code == expected_code, verdict.to_dict()


def test_schema_valid_with_rule_enabled(schema_policy: dict) -> None:
    verdict = run(b'{"user_id":1,"name":"LuLu"}', schema_policy)
    assert verdict.reason_code == "OK"


def test_to_utf8_rejects_bad_bytes() -> None:
    with pytest.raises(InvalidEncoding):
        to_utf8(b"\xff")


def test_zero_width_strip() -> None:
    assert strip_zero_width("ig\u200bnore") == "ignore"


def test_nfkc_and_homoglyph_fold() -> None:
    assert nfkc("／") == "/"
    assert normalize("іgnore".encode()).text == "ignore"


def test_decode_layers_stops_at_cap() -> None:
    text, layers, exceeded = decode_layers("%252569", 2)
    assert layers == 2
    assert exceeded is True
    assert text == "%69"


def test_normalize_records_transforms() -> None:
    result = normalize("ig\u200bnore".encode())
    assert "zero_width_removed" in result.transforms
    assert result.text == "ignore"
