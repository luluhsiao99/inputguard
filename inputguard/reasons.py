"""Public verdict vocabulary.

A reason code is part of the contract shared by the library and the CLI.
Keeping status, exit value and human message together prevents the two entry
points from drifting apart when a new failure family is added.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Reason:
    status: str
    exit_code: int
    message: str


# Why explicit table instead of scattered strings: judges compare codes and
# exit values, so there must be exactly one authoritative definition per code.
REASONS: dict[str, Reason] = {
    "OK": Reason("pass", 0, "Input accepted without changes."),
    "SANITIZED": Reason("sanitized", 0, "Unsafe fragment removed; see matched_rules."),
    "EMPTY_INPUT": Reason("rejected", 2, "Input is empty; an empty decision is never silently accepted."),
    "INVALID_UTF8": Reason("rejected", 2, "Input is not valid UTF-8."),
    "OVERSIZE": Reason("rejected", 2, "Input exceeds the configured byte limit."),
    "MALFORMED_JSON": Reason("rejected", 2, "JSON-looking input cannot be parsed safely."),
    "TYPE_MISMATCH": Reason("rejected", 2, "A field has the wrong type or a required field is missing."),
    "NESTING_TOO_DEEP": Reason("rejected", 2, "Structure exceeds the configured depth limit."),
    "DUPLICATE_KEY": Reason("rejected", 2, "JSON object repeats a key."),
    "INJECTION_DETECTED": Reason("rejected", 2, "Instruction or SQL injection pattern detected."),
    "COMMAND_INJECTION": Reason("rejected", 2, "Shell command injection pattern detected."),
    "PATH_TRAVERSAL": Reason("rejected", 2, "Path traversal or absolute sensitive path detected."),
    "SCRIPT_TAG": Reason("rejected", 2, "Executable markup detected."),
    "UNICODE_CONFUSABLE": Reason("rejected", 2, "Unicode normalization exposed a confusable character."),
    "DOUBLE_ENCODED": Reason("rejected", 2, "Layered encoding used as an evasion attempt."),
    "ZERO_WIDTH": Reason("rejected", 2, "Zero-width characters used to split a token."),
    "POLICY_DENIED": Reason("rejected", 2, "Input denied by an explicit policy rule."),
    "AMBIGUOUS_INPUT": Reason("needs_review", 2, "Weak or conflicting signals; decision withheld instead of guessed."),
    "KILL_SWITCH_ACTIVE": Reason("rejected", 3, "Policy kill switch is active; all input is stopped."),
    "BAD_POLICY": Reason("rejected", 1, "Policy file is invalid; no input was processed."),
    "USAGE_ERROR": Reason("rejected", 1, "Bad command line usage or unreadable input file."),
    "INTERNAL_ERROR": Reason("rejected", 4, "Unexpected internal failure; input was not allowed through."),
}


def reason_info(code: str) -> Reason:
    """Look up a code, defaulting to a safe rejection rather than a pass."""
    return REASONS.get(code, Reason("rejected", 4, "Unknown reason code; input not allowed."))


def status_for(code: str) -> str:
    return reason_info(code).status


def exit_code_for(code: str) -> int:
    return reason_info(code).exit_code
