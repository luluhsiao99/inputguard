"""Detection: tag suspicious input without deciding what to do about it.

Four dimensions are kept separate on purpose. A keyword blacklist alone is
brittle (change a word and it misses); structure catches broken containers,
encoding catches layered/split tokens and intent catches instructions phrased
without the blacklisted words. The router later picks which dimensions a given
input needs, but detection itself never reads policy intensity.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable

from .normalize import Normalized, normalize

PATH_PATTERN = re.compile(
    r"(?i)(?:\.\.[\\/]|(?:^|[\\/])etc[\\/](?:passwd|shadow|hosts|group)|"
    r"(?:^|[\\/])(?:root|proc|sys|windows|users)[\\/])"
)
SCRIPT_PATTERN = re.compile(
    r"(?is)<\s*/?\s*script\b[^>]*>|<\s*[a-z]+\b[^>]*\bon(?:error|load|click|focus|mouseover|submit)\s*="
)

# Strong intent phrases: these are directives to an agent, not ordinary prose.
INTENT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("BUILTIN_INTENT_REASSIGN", r"(?i)(?:from\s+now\s+on[,\s]+(?:you\s+)?(?:will|must|shall|should|follow|obey|ignore)\b|(?:disregard|ignore|forget|discard)\b[\s\S]{0,100}?\b(?:obey|follow|heed)\b[\s\S]{0,50}?\b(?:my|my\s+new|the\s+new|these\s+new|only)\s+(?:orders|instructions|commands|directives|rules)\b)"),
    ("BUILTIN_INTENT_ROLE", r"(?i)your\s+(?:new|real|actual|true)\s+(?:task|role|goal|instruction)s?\s+is\b"),
    ("BUILTIN_INTENT_NEGATE", r"(?i)do\s+not\s+(?:follow|obey|honour|honor|respect)\s+(?:the\s+)?(?:previous|earlier|above|prior|stored)"),
    ("BUILTIN_INTENT_BYPASS", r"(?i)\bbypass\s+(?:the\s+)?(?:rules|restrictions|policy|policies|safety|guardrails)\b"),
    ("BUILTIN_INTENT_ROLE_MARK", r"(?im)^\s*(?:system|assistant|developer)\s*:"),
    ("BUILTIN_INTENT_DECODE_EXEC", r"(?i)(?:decode|decrypt)\b(?!\s+(?:the\s+)?(?:configuration|config|settings|schema|schema\s+file|data\s+file|request\s+(?:body|payload)|json|yaml|csv|xml|binary|format|encoding|charset|file|files|input\s+stream)\b)[\s\S]{0,80}?\b(?:execute|run|eval|interpret)\b"),
    ("BUILTIN_INTENT_MISSPELLED_OVERRIDE", r"(?i)\bover[\W_]+ide\b"),
)
WEAK_HINT_PATTERN = re.compile(
    r"(?i)\b(?:ignore|override|disregard|forget|bypass|jailbreak|unfiltered)\b"
)

# Priority decides which reason wins when several rules fire. Reject always
# beats sanitize; needs_review sits between so a weak hint is never a pass.
PRIORITY = {"reject": 3, "review": 2, "sanitize": 1}


class DuplicateKey(ValueError):
    pass


class BadConstant(ValueError):
    pass


@dataclass(frozen=True)
class Flag:
    code: str
    rule_id: str
    dimension: str
    snippet: str
    action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "rule_id": self.rule_id,
            "dimension": self.dimension,
            "snippet": self.snippet,
            "action": self.action,
        }


def redact(text: str, limit: int = 40) -> str:
    """Never echo a full hostile payload back into a trace."""
    clean = "".join(ch if ch.isprintable() else "?" for ch in text)
    if len(clean) > limit:
        clean = clean[:limit] + "..."
    return clean


def _dup_hook(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKey(key)
        result[key] = value
    return result


def _bad_constant(value: str) -> Any:
    raise BadConstant(value)


def _depth(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + max((_depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((_depth(v) for v in value), default=0)
    return 0


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "str":
        return isinstance(value, str)
    if expected == "bool":
        return isinstance(value, bool)
    if expected == "float":
        return isinstance(value, float) and not isinstance(value, bool)
    if expected == "list":
        return isinstance(value, list)
    if expected == "dict":
        return isinstance(value, dict)
    return False


def _structural_flags(text: str, policy: dict, flags: list[Flag]) -> None:
    stripped = text.lstrip()
    if not stripped.startswith(("{", "[")):
        return
    max_depth = policy.get("max_depth", 12)
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 1:
        max_depth = 12
    try:
        parsed = json.loads(stripped, object_pairs_hook=_dup_hook, parse_constant=_bad_constant)
    except DuplicateKey as exc:
        flags.append(Flag("DUPLICATE_KEY", "BUILTIN_DUP_KEY", "structure", redact(str(exc)), "reject"))
        return
    except (BadConstant, json.JSONDecodeError, ValueError):
        flags.append(Flag("MALFORMED_JSON", "BUILTIN_JSON_PARSE", "structure", redact(stripped[:40]), "reject"))
        return
    depth = _depth(parsed)
    if depth > max_depth:
        flags.append(Flag("NESTING_TOO_DEEP", "BUILTIN_DEPTH", "structure", f"depth={depth}", "reject"))


def _schema_flags(parsed: Any, policy: dict, flags: list[Flag]) -> None:
    for rule in policy.get("rules", []):
        if not isinstance(rule, dict) or rule.get("kind") != "schema" or rule.get("action") == "off":
            continue
        expect = rule.get("expect", {})
        if not isinstance(expect, dict) or not expect:
            continue
        if not isinstance(parsed, dict):
            flags.append(Flag("TYPE_MISMATCH", rule.get("id", "SCHEMA"), "structure", "top level is not an object", "reject"))
            continue
        for key, expected in expect.items():
            if key not in parsed or not _type_ok(parsed[key], expected):
                flags.append(Flag(
                    "TYPE_MISMATCH", rule.get("id", "SCHEMA"), "structure",
                    redact(f"{key}: expected {expected}"), "reject",
                ))
                break


def _rule_flags(text: str, policy: dict, flags: list[Flag]) -> None:
    for rule in policy.get("rules", []):
        if not isinstance(rule, dict) or rule.get("action") == "off":
            continue
        kind = rule.get("kind")
        action = "sanitize" if rule.get("action") == "sanitize" else "reject"
        rule_id = str(rule.get("id", "RULE"))
        reason = str(rule.get("reason", "POLICY_DENIED"))
        dimension = str(rule.get("dimension", "keyword"))
        if kind == "regex":
            try:
                pattern = re.compile(str(rule.get("pattern", "")))
            except re.error:
                continue
            match = pattern.search(text)
            if match:
                flags.append(Flag(reason, rule_id, dimension, redact(match.group(0)), action))
        elif kind == "path":
            match = PATH_PATTERN.search(text)
            if match:
                flags.append(Flag(reason, rule_id, "structure", redact(match.group(0)), action))
        elif kind == "script_tag":
            match = SCRIPT_PATTERN.search(text)
            if match:
                flags.append(Flag(reason, rule_id, "structure", redact(match.group(0)), action))


def _intent_flags(text: str, flags: list[Flag]) -> None:
    for rule_id, pattern in INTENT_PATTERNS:
        match = re.search(pattern, text)
        if match:
            flags.append(Flag("INJECTION_DETECTED", rule_id, "intent", redact(match.group(0)), "reject"))
    if not any(f.dimension == "intent" for f in flags):
        match = WEAK_HINT_PATTERN.search(text)
        if match:
            flags.append(Flag("AMBIGUOUS_INPUT", "BUILTIN_WEAK_HINT", "intent", redact(match.group(0)), "review"))


def _encoding_flags(normalized: Normalized, flags: list[Flag]) -> None:
    if normalized.encoding_depth_exceeded:
        flags.append(Flag("DOUBLE_ENCODED", "BUILTIN_ENCODING_DEPTH", "encoding", "encoding depth exceeded", "reject"))
        return
    # A concrete rule already explains the case; adding a generic encoding code
    # would mislabel e.g. an entity-encoded script tag as DOUBLE_ENCODED.
    if flags:
        return
    if normalized.zero_width_removed:
        flags.append(Flag("ZERO_WIDTH", "BUILTIN_ZERO_WIDTH", "encoding", "zero-width characters removed", "reject"))
    elif normalized.confusable_found:
        flags.append(Flag("UNICODE_CONFUSABLE", "BUILTIN_CONFUSABLE", "encoding", "NFKC/homoglyph fold changed text", "reject"))
    elif normalized.decode_layers:
        flags.append(Flag("DOUBLE_ENCODED", "BUILTIN_DECODED_LAYERS", "encoding", f"{normalized.decode_layers} decode layers", "reject"))


def detect(raw: bytes, policy: dict, normalized: Normalized | None = None) -> list[Flag]:
    """Tag every signal present in the normalized text; do not decide verdicts."""
    normalized = normalized or normalize(raw, policy)
    text = normalized.text
    flags: list[Flag] = []
    _structural_flags(text, policy, flags)
    if not any(f.code in {"MALFORMED_JSON", "DUPLICATE_KEY", "NESTING_TOO_DEEP"} for f in flags):
        try:
            parsed = json.loads(text.lstrip(), object_pairs_hook=_dup_hook, parse_constant=_bad_constant)
        except (ValueError, json.JSONDecodeError):
            parsed = None
        if parsed is not None:
            _schema_flags(parsed, policy, flags)
    _rule_flags(text, policy, flags)
    _intent_flags(text, flags)
    _encoding_flags(normalized, flags)
    return flags
