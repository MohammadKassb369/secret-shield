"""File, text, and staged-diff scanning."""

from __future__ import annotations

import math
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .ignore import IgnoreMatcher, has_inline_ignore
from .patterns import RULES


@dataclass(frozen=True)
class Finding:
    path: str
    line_number: int
    rule: str
    secret: str
    line: str


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]
    files_scanned: int


_TOKEN = re.compile(r"(?P<secret>[A-Za-z0-9_+/-]{24,}={0,2})")
_PLACEHOLDERS = {
    "changeme",
    "change-me",
    "example",
    "fake",
    "not-a-secret",
    "placeholder",
    "password",
    "secret",
    "your-api-key",
    "your-secret",
}


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_secret(secret: str) -> str:
    """Keep a short identifying prefix and suffix without exposing the middle."""
    if len(secret) <= 8:
        return "*" * len(secret)
    prefix_length = min(6, max(2, len(secret) // 5))
    return f"{secret[:prefix_length]}****...****{secret[-4:]}"


def _entropy_secrets(line: str) -> tuple[str, ...]:
    secrets: list[str] = []
    for match in _TOKEN.finditer(line):
        token = match.group("secret")
        if token.lower() in _PLACEHOLDERS:
            continue
        if len(set(token)) < 10:
            continue
        categories = sum(
            (any(char.islower() for char in token), any(char.isupper() for char in token),
             any(char.isdigit() for char in token), any(char in "_+/=-" for char in token))
        )
        if categories >= 3 and shannon_entropy(token) >= 4.0:
            secrets.append(token)
    return tuple(secrets)


def _is_placeholder(value: str) -> bool:
    return value.strip("\"'").lower() in _PLACEHOLDERS


def _redact_line(line: str, secrets: Iterable[str]) -> str:
    redacted = line
    for secret in sorted(set(secrets), key=len, reverse=True):
        redacted = redacted.replace(secret, mask_secret(secret))
    return redacted.rstrip("\r\n")


def scan_text(
    text: str,
    path: str = "<text>",
    ignore_matcher: IgnoreMatcher | None = None,
) -> tuple[Finding, ...]:
    """Scan text line-by-line and return findings with redacted source context."""
    if ignore_matcher and ignore_matcher.is_ignored(path):
        return ()

    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if has_inline_ignore(line):
            continue
        matches: list[tuple[str, str]] = []
        seen_secrets: set[str] = set()
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                secret = match.group("secret")
                if not _is_placeholder(secret) and secret not in seen_secrets:
                    matches.append((rule.name, secret))
                    seen_secrets.add(secret)
        for entropy_secret in _entropy_secrets(line):
            if entropy_secret not in seen_secrets:
                matches.append(("High-entropy value", entropy_secret))
                seen_secrets.add(entropy_secret)
        if not matches:
            continue
        safe_line = _redact_line(line, (secret for _, secret in matches))
        for rule_name, secret in matches:
            findings.append(
                Finding(path, number, rule_name, secret, safe_line)
            )
    return tuple(findings)


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            return b"\0" in stream.read(8192)
    except OSError:
        return True


def scan_path(path: Path | str = ".", root: Path | str | None = None) -> ScanResult:
    """Recursively scan a file or directory, skipping Git metadata and binary files."""
    target = Path(path).resolve()
    repository_root = Path(root).resolve() if root else (
        target if target.is_dir() else target.parent
    )
    matcher = IgnoreMatcher(repository_root)
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")
    files = [target] if target.is_file() else sorted(
        file for file in target.rglob("*")
        if file.is_file() and ".git" not in file.relative_to(target).parts
    )
    all_findings: list[Finding] = []
    files_scanned = 0
    for file in files:
        try:
            relative = file.relative_to(repository_root).as_posix()
        except ValueError:
            relative = file.name
        if matcher.is_ignored(relative) or _is_binary(file):
            continue
        try:
            text = file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        files_scanned += 1
        all_findings.extend(scan_text(text, relative, matcher))
    return ScanResult(tuple(all_findings), files_scanned)


def parse_staged_diff(diff: str, matcher: IgnoreMatcher | None = None) -> ScanResult:
    """Scan added lines in a unified Git diff, excluding file headers and removals."""
    findings: list[Finding] = []
    current_path: str | None = None
    current_line = 0
    files: set[str] = set()
    hunk = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for line in diff.splitlines():
        if line.startswith("+++ "):
            header_path = line[4:]
            if header_path == "/dev/null":
                current_path = None
            else:
                current_path = header_path.removeprefix("b/")
                if matcher and matcher.is_ignored(current_path):
                    current_path = None
                elif current_path:
                    files.add(current_path)
            continue
        hunk_match = hunk.match(line)
        if hunk_match:
            current_line = int(hunk_match.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            if current_path is not None:
                start = len(findings)
                findings.extend(scan_text(line[1:], current_path, matcher))
                for index in range(start, len(findings)):
                    findings[index] = Finding(
                        findings[index].path,
                        current_line,
                        findings[index].rule,
                        findings[index].secret,
                        findings[index].line,
                    )
            current_line += 1
        elif line.startswith(" "):
            current_line += 1
    return ScanResult(tuple(findings), len(files))


def scan_staged(root: Path | str = ".") -> ScanResult:
    """Run git diff --cached and scan only newly added staged lines."""
    root_path = Path(root).resolve()
    matcher = IgnoreMatcher(root_path)
    command = [
        "git",
        "-C",
        str(root_path),
        "diff",
        "--cached",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
    ]
    try:
        completed = subprocess.run(
            command, check=True, capture_output=True, text=True, encoding="utf-8"
        )
    except FileNotFoundError as error:
        raise RuntimeError("Git is required for staged scanning.") from error
    except subprocess.CalledProcessError as error:
        detail = error.stderr.strip() or "git diff failed"
        raise RuntimeError(detail) from error
    return parse_staged_diff(completed.stdout, matcher)
