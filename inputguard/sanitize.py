"""Sanitization: rewrite only what a sanitize rule names.

A sanitized verdict stays visible: the caller sees status=sanitized, the rule
id and the before/after preview. Nothing is quietly cleaned and reported as a
plain pass.
"""

from __future__ import annotations

import re
from typing import Mapping

from .flags import SCRIPT_PATTERN, Flag


def apply(text: str, flags: list[Flag], policy: Mapping[str, Any]) -> tuple[str, int]:
    """Return rewritten text and the number of substitutions made."""
    rules = {r.get("id"): r for r in policy.get("rules", []) if isinstance(r, dict)}
    current = text
    changed = 0
    for flag in flags:
        rule = rules.get(flag.rule_id, {})
        replacement = str(rule.get("replacement", "[removed]"))
        if rule.get("kind") == "regex":
            pattern = re.compile(str(rule.get("pattern", "")))
        elif rule.get("kind") == "script_tag":
            pattern = SCRIPT_PATTERN
        else:
            continue
        current, count = pattern.subn(replacement, current)
        changed += count
    return current, changed
