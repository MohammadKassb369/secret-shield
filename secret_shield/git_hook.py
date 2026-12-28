"""Install and uninstall the managed Git pre-commit hook safely."""

from __future__ import annotations

import subprocess
from pathlib import Path


START_MARKER = "# >>> secret-shield managed hook >>>"
END_MARKER = "# <<< secret-shield managed hook <<<"
HOOK_BLOCK = f"""{START_MARKER}
if ! command -v secret-shield >/dev/null 2>&1; then
    echo "secret-shield: command not found; install the package before committing" >&2
    exit 1
fi
secret-shield staged || exit $?
{END_MARKER}"""


def _hook_path(root: Path | str = ".") -> Path:
    try:
        result = subprocess.run(
            ["git", "-C", str(Path(root).resolve()), "rev-parse", "--git-path", "hooks/pre-commit"],
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as error:
        raise RuntimeError("Git is required to manage the pre-commit hook.") from error
    except subprocess.CalledProcessError as error:
        raise RuntimeError("Not inside a Git repository.") from error
    path = Path(result.stdout.strip())
    return path if path.is_absolute() else Path(root).resolve() / path


def install_hook(root: Path | str = ".") -> Path:
    hook = _hook_path(root)
    hook.parent.mkdir(parents=True, exist_ok=True)
    existing = hook.read_text(encoding="utf-8") if hook.exists() else ""
    if START_MARKER not in existing:
        if not existing:
            existing = "#!/bin/sh\n"
        lines = existing.splitlines(keepends=True)
        if lines and lines[0].startswith("#!"):
            insertion = 1
            if not lines[0].endswith(("\n", "\r")):
                lines[0] += "\n"
        else:
            lines.insert(0, "#!/bin/sh\n")
            insertion = 1
        lines.insert(insertion, f"{HOOK_BLOCK}\n")
        hook.write_text("".join(lines), encoding="utf-8")
    hook.chmod(hook.stat().st_mode | 0o111)
    return hook


def uninstall_hook(root: Path | str = ".") -> bool:
    hook = _hook_path(root)
    if not hook.exists():
        return False
    existing = hook.read_text(encoding="utf-8")
    start = existing.find(START_MARKER)
    if start < 0:
        return False
    end = existing.find(END_MARKER, start)
    if end < 0:
        raise RuntimeError("Found an incomplete secret-shield hook block; refusing to modify it.")
    end += len(END_MARKER)
    updated = existing[:start] + existing[end:]
    if not updated.strip() or updated.strip() == "#!/bin/sh":
        hook.unlink()
    else:
        hook.write_text(updated.lstrip("\n"), encoding="utf-8")
        hook.chmod(hook.stat().st_mode | 0o111)
    return True
