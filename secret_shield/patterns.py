"""Curated patterns for commonly leaked credentials."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Pattern


@dataclass(frozen=True)
class SecretRule:
    name: str
    pattern: Pattern[str]


RULES = (
    SecretRule("AWS access key", re.compile(r"\b(?P<secret>AKIA[0-9A-Z]{16})\b")),
    SecretRule(
        "OpenAI API key",
        re.compile(r"\b(?P<secret>sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,})\b"),
    ),
    SecretRule(
        "Anthropic API key",
        re.compile(r"\b(?P<secret>sk-ant-[A-Za-z0-9_-]{20,})\b"),
    ),
    SecretRule(
        "Google API key",
        re.compile(r"\b(?P<secret>AIza[0-9A-Za-z_-]{35})\b"),
    ),
    SecretRule(
        "GitHub token",
        re.compile(r"\b(?P<secret>github_pat_[A-Za-z0-9_]{30,}|gh[pousr]_[A-Za-z0-9]{30,})\b"),
    ),
    SecretRule(
        "Stripe secret key",
        re.compile(r"\b(?P<secret>sk_(?:live|test)_[A-Za-z0-9]{16,})\b"),
    ),
    SecretRule(
        "Slack token",
        re.compile(r"\b(?P<secret>xox[baprs]-[A-Za-z0-9-]{20,})\b"),
    ),
    SecretRule(
        "Database URL password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
            r"[^:/@\s]+:(?P<secret>[^/@\s]{4,})@[^/\s]+",
            re.IGNORECASE,
        ),
    ),
    SecretRule(
        "Private key",
        re.compile(
            r"(?P<secret>-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
        ),
    ),
    SecretRule(
        "JWT",
        re.compile(
            r"\b(?P<secret>eyJ[A-Za-z0-9_-]{10,}\."
            r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        ),
    ),
    SecretRule(
        "High-risk assignment",
        re.compile(
            r"\b(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|token|"
            r"client[_-]?secret|access[_-]?key|auth[_-]?token)\b"
            r"\s*[:=]\s*(?P<secret>\"[A-Za-z0-9_./+=:-]{12,}\"|"
            r"'[A-Za-z0-9_./+=:-]{12,}'|[A-Za-z0-9_./+=:-]{16,})",
            re.IGNORECASE,
        ),
    ),
)
