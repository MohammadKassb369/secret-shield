"""Terminal reporting with safe value masking."""

from __future__ import annotations

import os
import re
import sys
from typing import TextIO

from .scanner import Finding, mask_secret


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_RED = "\033[31m"
_YELLOW = "\033[33m"
_GREEN = "\033[32m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


def _safe_text(value: str) -> str:
    return _CONTROL.sub("?", value)


def report_findings(
    findings: tuple[Finding, ...] | list[Finding],
    stream: TextIO | None = None,
) -> None:
    output = stream or sys.stdout
    color = output.isatty() and "NO_COLOR" not in os.environ
    red, yellow, green, bold, reset = (
        (_RED, _YELLOW, _GREEN, _BOLD, _RESET) if color else ("", "", "", "", "")
    )
    if not findings:
        print(f"{green}secret-shield: no secrets detected{reset}", file=output)
        return
    print(
        f"{red}{bold}secret-shield: found {len(findings)} potential secret(s){reset}",
        file=output,
    )
    for finding in findings:
        masked = mask_secret(finding.secret)
        print(
            f"  {yellow}{_safe_text(finding.path)}:{finding.line_number}{reset} "
            f"[{_safe_text(finding.rule)}] {masked}",
            file=output,
        )
        print(f"    {_safe_text(finding.line)}", file=output)
