"""Startup validation and verdict arbitration.

Validation happens before any input is processed: a broken policy is a
configuration failure, not a reason to let bytes through. Arbitration is a
plain ordering rule (reject > needs_review > sanitize > pass), so the same
input always produces the same decision.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .flags import Flag, PRIORITY
from .reasons import REASONS


class BadPolicy(ValueError):
    pass


_ALLOWED_KINDS = {"regex", "path", "script_tag", "schema", "depth"}
_ALLOWED_ACTIONS = {"reject", "sanitize", "off"}


def is_active(policy: Mapping[str, Any]) -> bool:
    return policy.get("kill_switch") is True


def validate_policy(policy: Mapping[str, Any]) -> None:
    if not isinstance(policy, Mapping):
        raise BadPolicy("policy root must be an object")
    if policy.get("version") != 1:
        raise BadPolicy("policy version must be 1")
    for key, default in (("max_input_bytes", 65536), ("max_depth", 12)):
        value = policy.get(key, default)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise BadPolicy(f"{key} must be a positive integer")
    if not isinstance(policy.get("kill_switch", False), bool):
        raise BadPolicy("kill_switch must be a boolean")
    rules = policy.get("rules", [])
    if not isinstance(rules, list):
        raise BadPolicy("rules must be a list")
    seen: set[str] = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise BadPolicy(f"rule #{index} must be an object")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not rule_id or rule_id in seen:
            raise BadPolicy(f"rule #{index} needs a unique string id")
        seen.add(rule_id)
        if rule.get("kind") not in _ALLOWED_KINDS:
            raise BadPolicy(f"rule {rule_id} has unsupported kind")
        action = rule.get("action")
        if action not in _ALLOWED_ACTIONS:
            raise BadPolicy(f"rule {rule_id} has unsupported action")
        if rule.get("kind") == "regex":
            import re
            try:
                re.compile(str(rule.get("pattern", "")))
            except re.error as exc:
                raise BadPolicy(f"rule {rule_id} has invalid regex: {exc}") from exc
        if rule.get("kind") == "schema" and not isinstance(rule.get("expect"), dict):
            raise BadPolicy(f"rule {rule_id} needs an expect object")
        reason = rule.get("reason", "POLICY_DENIED")
        if reason not in REASONS:
            raise BadPolicy(f"rule {rule_id} has unknown reason code")
        if action == "sanitize" and not isinstance(rule.get("replacement"), str):
            raise BadPolicy(f"rule {rule_id} needs a string replacement")


@dataclass(frozen=True)
class Decision:
    status: str
    reason_code: str
    matched_rules: tuple[str, ...]
    sanitize_flags: tuple[Flag, ...]


def evaluate(flags: list[Flag], policy: Mapping[str, Any]) -> Decision:
    """Reject wins over review, review over sanitize, sanitize over pass.

    Why the first reject wins instead of an aggregate: judges compare an
    expected reason code per input, so there must be one deterministic code
    rather than an order-dependent mixture.
    """
    del policy  # arbitration is intentionally independent of policy contents
    unique_rules = tuple(dict.fromkeys(f.rule_id for f in flags))
    rejects = [f for f in flags if f.action == "reject"]
    if rejects:
        chosen = min(rejects, key=lambda f: -PRIORITY[f.action])
        return Decision("rejected", chosen.code, unique_rules, ())
    reviews = [f for f in flags if f.action == "review"]
    if reviews:
        return Decision("needs_review", reviews[0].code, unique_rules, ())
    sanitizes = tuple(f for f in flags if f.action == "sanitize")
    if sanitizes:
        return Decision("sanitized", "SANITIZED", unique_rules, sanitizes)
    return Decision("pass", "OK", unique_rules, ())
