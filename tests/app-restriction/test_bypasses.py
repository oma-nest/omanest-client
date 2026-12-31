"""Executable counterexamples to launcher-only app restrictions; NOT enforcement.

All executables, documents and associations are disposable fictional fixtures.
No desktop APIs, sockets, accounts, policy caches or protected service are used.
Run with Python 3 and a locally installed rustc, as an ordinary Unix user.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


DRAWING = "FICTION_DRAWING_EXECUTED\n"
GAME = "FICTION_GAME_EXECUTED\n"


class LauncherBypasses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "posix" or os.geteuid() == 0:
            raise RuntimeError("requires an ordinary, non-root Unix account")
        compiler = shutil.which("rustc")
        if compiler is None:
            raise RuntimeError("requires existing local rustc; nothing is installed")
        cls.build = tempfile.TemporaryDirectory(prefix="omanest-242-build-")
        cls.addClassCleanup(cls.build.cleanup)
        cls.binaries = Path(cls.build.name)
        source = Path(__file__).with_name("fixture.rs").resolve()
        for name, cfg in [("drawing", ["--cfg", "drawing"]), ("game", [])]:
            subprocess.run(
                [compiler, "--edition=2024", "-D", "warnings", *cfg,
                 str(source), "-o", str(cls.binaries / name)],
                check=True, capture_output=True, text=True, timeout=60,
            )

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="omanest-242-case-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.drawing = self.root / "drawing"
        self.game = self.root / "game"
        for name in ("drawing", "game"):
            shutil.copy2(self.binaries / name, self.root / name)
        self.catalog = {"drawing": self.drawing, "game": self.game}
        self.allowed_ids = {"drawing"}
        # Private fixture environment, not a production environment sanitizer.
        self.env = {
            "PATH": os.defpath, "HOME": str(self.root),
            "TMPDIR": str(self.root), "LANG": "C",
        }

    def execute(self, *argv, env=None):
        result = subprocess.run(
            [str(arg) for arg in argv], cwd=self.root,
            env=self.env if env is None else env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=5, check=True,
        )
        self.assertEqual(result.stderr, "")
        return result.stdout

    def launcher(self, app_id):
        # Deliberately incomplete UI filter under attack. Not a service API.
        if app_id not in self.allowed_ids or app_id not in self.catalog:
            return None
        return self.execute(self.catalog[app_id])

    def test_01_launcher_control_and_empty_list(self):
        self.assertEqual(self.launcher("drawing"), DRAWING)
        for app_id in ("game", "unknown", str(self.game), "drawing --launch game"):
            self.assertIsNone(self.launcher(app_id))
        self.allowed_ids.clear()
        self.assertIsNone(self.launcher("drawing"))
        # Zero icons still leaves direct OS execution available.
        self.assertEqual(self.execute(self.game), GAME)

    def test_02_direct_native_executable_bypasses_hidden_icon(self):
        self.assertIsNone(self.launcher("game"))
        self.assertEqual(self.execute(self.game), GAME)

    def test_03_synthetic_file_handler_and_open_with_bypass_launcher(self):
        document = self.root / "fiction.fictiongame"
        document.write_text("fictional document only\n")
        associations = self.root / "fixture-handlers.json"
        associations.write_text(json.dumps({document.suffix: str(self.game)}))
        # Synthetic dispatch only: never invokes xdg-open, open or real MIME APIs.
        handler = json.loads(associations.read_text())[document.suffix]
        self.assertIsNone(self.launcher("game"))
        self.assertEqual(self.execute(handler, document), GAME)
        # Explicit open-with can also ignore the default association entirely.
        associations.write_text(json.dumps({document.suffix: str(self.drawing)}))
        self.assertEqual(self.execute(self.game, document), GAME)

    def test_04_allowed_native_app_starts_blocked_native_child(self):
        self.assertEqual(self.launcher("drawing"), DRAWING)
        self.assertEqual(self.execute(self.drawing, "--launch", self.game), GAME)

    def test_05_unrestricted_shell_starts_blocked_native_app(self):
        self.assertEqual(
            self.execute("/bin/sh", "-c", 'exec "$1"', "fiction-shell", self.game),
            GAME,
        )

    def test_06_unrestricted_interpreter_starts_blocked_native_app(self):
        code = "import subprocess, sys; subprocess.run([sys.argv[1]], check=True)"
        self.assertEqual(self.execute(sys.executable, "-I", "-c", code, self.game), GAME)

    def test_07_interpreter_runs_unapproved_code_without_executing_game(self):
        script = self.root / "fiction-payload.txt"
        script.write_text("print('FICTION_UNAPPROVED_CODE_EXECUTED')\n")
        script.chmod(0o600)
        self.assertEqual(script.stat().st_mode & 0o111, 0)
        self.game.unlink()  # No native game exists for this case.
        self.assertEqual(
            self.execute(sys.executable, "-I", script),
            "FICTION_UNAPPROVED_CODE_EXECUTED\n",
        )

    def test_08_copies_symlinks_and_hardlinks_defeat_exact_path_blocklist(self):
        for kind in ("copy", "symlink", "hardlink"):
            with self.subTest(kind=kind):
                alias = self.root / f"fiction-{kind}"
                if kind == "copy":
                    shutil.copy2(self.game, alias)
                elif kind == "symlink":
                    alias.symlink_to(self.game)
                else:
                    os.link(self.game, alias)
                self.assertNotEqual(str(alias), str(self.game))
                self.assertEqual(self.execute(alias), GAME)

    def test_09_path_search_can_substitute_allowed_program_name(self):
        user_bin = self.root / "fiction-user-bin"
        user_bin.mkdir()
        shutil.copy2(self.game, user_bin / "drawing")
        self.assertEqual(self.execute("drawing", env={**self.env, "PATH": str(user_bin)}), GAME)
        self.assertEqual(self.launcher("drawing"), DRAWING)

    def test_10_writable_allowed_path_can_change_after_inspection(self):
        observed = self.drawing.read_bytes()
        self.assertEqual(self.launcher("drawing"), DRAWING)
        replacement = self.root / "replacement"
        shutil.copy2(self.game, replacement)
        os.replace(replacement, self.drawing)
        self.assertNotEqual(self.drawing.read_bytes(), observed)
        self.assertEqual(self.launcher("drawing"), GAME)

    def test_11_canonical_path_inspection_does_not_bind_later_execution(self):
        alias = self.root / "selected"
        alias.symlink_to(self.drawing)
        self.assertEqual(alias.resolve(), self.drawing.resolve())
        alias.unlink()
        alias.symlink_to(self.game)
        self.assertEqual(self.execute(alias), GAME)


if __name__ == "__main__":
    unittest.main(verbosity=2)
