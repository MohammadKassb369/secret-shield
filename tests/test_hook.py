from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from secret_shield.git_hook import END_MARKER, START_MARKER, install_hook, uninstall_hook


class HookTests(unittest.TestCase):
    def test_hook_preserves_existing_script_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            hook = root / ".git" / "hooks" / "pre-commit"
            hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            install_hook(root)
            installed = hook.read_text(encoding="utf-8")
            install_hook(root)

            self.assertEqual(hook.read_text(encoding="utf-8"), installed)
            self.assertEqual(installed.count(START_MARKER), 1)
            self.assertLess(installed.index(START_MARKER), installed.index("exit 0"))
            self.assertIn(END_MARKER, installed)
            self.assertTrue(hook.stat().st_mode & 0o111)

            self.assertTrue(uninstall_hook(root))
            restored = hook.read_text(encoding="utf-8")
            self.assertIn("exit 0", restored)
            self.assertNotIn(START_MARKER, restored)


if __name__ == "__main__":
    unittest.main()
