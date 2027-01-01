import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RECIPE = ROOT / "packaging/arch/PKGBUILD"


class Recipe(unittest.TestCase):
    def setUp(self):
        (ROOT / "target/arch-installer-249").mkdir(parents=True, exist_ok=True)

    def test_source_and_lock_pins_are_actual_bytes(self):
        manifest = json.loads((ROOT / "packaging/arch/source-manifest.json").read_text())
        archive = subprocess.run(["git", "archive", "--format=tar", "--prefix=omanest-client/",
                                  manifest["source_commit"]], cwd=ROOT, check=True, capture_output=True).stdout
        self.assertEqual(hashlib.sha256(archive).hexdigest(), manifest["source_archive_sha256"])
        self.assertEqual(hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest(), manifest["cargo_lock_sha256"])
        recipe = RECIPE.read_text()
        for value in [manifest["source_archive_sha256"], manifest["cargo_lock_sha256"]]:
            self.assertIn(value, recipe)
        self.assertIn("--frozen", recipe)
        self.assertIn("-p omanest-cli --bin omanest", recipe)
        self.assertIsNone(manifest["builder_image_digest"])
        self.assertFalse(manifest["release_ready"])

    def invoke(self, root, pkgdir):
        return subprocess.run(["bash", "-c", 'source "$1"; startdir="$2"; srcdir="$2/src"; pkgdir="$3"; package',
                               "test", str(RECIPE), str(root), str(pkgdir)], capture_output=True, timeout=10)

    def test_only_empty_unprivileged_staging_and_allowlisted_payload(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "target/arch-installer-249") as directory:
            root = Path(directory)
            source = root / "src/omanest-client"
            binary = source / "target/x86_64-unknown-linux-gnu/release/omanest"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"fictional build output; never execute")
            (source / "LICENSE").write_bytes(b"MIT fictional fixture")
            stage = root / "pkg/omanest-preview"
            stage.mkdir(parents=True)
            result = self.invoke(root, stage)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            files = {str(p.relative_to(stage)) for p in stage.rglob("*") if p.is_file()}
            self.assertEqual(files, {"usr/bin/omanest-preview", "usr/share/licenses/omanest-preview/LICENSE"})
            self.assertEqual((stage / "usr/bin/omanest-preview").read_bytes(), binary.read_bytes())
            before = {str(p): p.read_bytes() for p in stage.rglob("*") if p.is_file()}
            self.assertNotEqual(self.invoke(root, stage).returncode, 0)
            self.assertEqual(before, {str(p): p.read_bytes() for p in stage.rglob("*") if p.is_file()})

    def test_wrong_destination_and_symlink_staging_deny(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "target/arch-installer-249") as directory:
            root = Path(directory)
            protected = root / "usr/share/omarchy"
            protected.mkdir(parents=True)
            (protected / "preserve").write_bytes(b"fictional original")
            stage = root / "pkg/omanest-preview"
            stage.parent.mkdir()
            stage.symlink_to(protected, target_is_directory=True)
            for destination in [protected, stage, root / "pkg/../usr/share/omarchy"]:
                with self.subTest(destination=destination):
                    self.assertNotEqual(self.invoke(root, destination).returncode, 0)
            self.assertEqual(list(protected.iterdir()), [protected / "preserve"])
            self.assertEqual((protected / "preserve").read_bytes(), b"fictional original")
