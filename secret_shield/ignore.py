"""Ignore-file and inline-suppression handling."""

from __future__ import annotations

import fnmatch
from pathlib import Path


IGNORE_FILENAME = ".secretshieldignore"
INLINE_MARKERS = ("# secret-shield: ignore", "// secret-shield: ignore")


def has_inline_ignore(line: str) -> bool:
    return any(marker in line.lower() for marker in INLINE_MARKERS)


class IgnoreMatcher:
    """Match repository-relative paths against .secretshieldignore globs."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.patterns = self._read_patterns()

    def _read_patterns(self) -> list[str]:
        ignore_file = self.root / IGNORE_FILENAME
        if not ignore_file.is_file():
            return []
        patterns: list[str] = []
        for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            pattern = raw_line.strip()
            if pattern and not pattern.startswith("#"):
                patterns.append(pattern.replace("\\", "/"))
        return patterns

    def is_ignored(self, path: Path | str) -> bool:
        candidate = Path(path)
        if candidate.is_absolute():
            try:
                candidate = candidate.resolve().relative_to(self.root)
            except ValueError:
                candidate = Path(candidate.name)
        normalized = candidate.as_posix().removeprefix("./")
        for pattern in self.patterns:
            if pattern.startswith("!"):
                continue
            if fnmatch.fnmatchcase(normalized, pattern):
                return True
            if "/" not in pattern and fnmatch.fnmatchcase(candidate.name, pattern):
                return True
        return False
