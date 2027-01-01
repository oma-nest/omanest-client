"""Synthetic bytes only: no Linux execution, signing, installation or uploads."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "packaging/arch/candidate_manifest.py"
SHA = "1234567890abcdef1234567890abcdef12345678"
TARGET = "x86_64-unknown-linux-gnu"
PAYLOAD = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + b"fictional, never execute"


class CandidateManifest(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("candidate_manifest", SCRIPT)
        self.generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.generator)
        scratch = ROOT / "target/candidate-manifest-tests"
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=scratch)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / f"target/{TARGET}/release/omanest"
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(PAYLOAD)
        (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n')
        (self.root / "Cargo.lock").write_bytes(b"fictional lock bytes\n")
        self.stage = self.root / "target/client-candidate"
        self.env = dict(GITHUB_SHA=SHA, GITHUB_RUN_NUMBER="249", GITHUB_RUN_ATTEMPT="1",
                        GITHUB_RUN_ID="123456", GITHUB_REPOSITORY="oma-nest/omanest-client",
                        TARGET=TARGET, RUST_TOOLCHAIN="1.101.0",
                        ImageOS="fixture", ImageVersion="not-hosted")
        self.query = self.enterContext(patch.object(self.generator.subprocess, "check_output",
                                                   side_effect=self.query_fixture))

    def query_fixture(self, argv, **kwargs):
        self.assertEqual(kwargs, {"cwd": self.root, "text": True})
        return {("git", "rev-parse", "HEAD"): SHA + "\n",
                ("rustc", "+1.101.0", "-Vv"): "fictional rustc version\n",
                ("cargo", "+1.101.0", "-V"): "fictional cargo version\n"}[tuple(argv)]

    def generate(self, **changes):
        return self.generator.stage_candidate(self.root, self.env | changes)

    def rejected(self, **changes):
        with self.assertRaises((ValueError, OSError)):
            self.generate(**changes)
        self.assertFalse(self.stage.exists())

    def read_result(self, outputs):
        self.assertEqual(set(outputs), {"artifact", "binary", "manifest"})
        binary, manifest = (self.root / outputs[key] for key in ("binary", "manifest"))
        self.assertEqual(set(self.stage.iterdir()), {binary, manifest})
        self.assertEqual(binary.parent, self.stage)
        self.assertEqual(manifest.name, binary.name + ".manifest.json")
        data = json.loads(manifest.read_text())
        self.assertEqual(data["binary"], binary.name)
        self.assertEqual(data["binary_sha256"], hashlib.sha256(binary.read_bytes()).hexdigest())
        return binary, data

    def test_identity_exact_two_paths_and_rerun(self):
        stdout = io.StringIO()
        outside = self.root / "must-not-be-opened"
        with patch.object(self.generator, "__file__", str(self.root / "packaging/arch/candidate_manifest.py")), \
                patch.dict(self.generator.os.environ, self.env | {"GITHUB_OUTPUT": str(outside)}, clear=True), \
                patch.object(sys, "argv", [str(SCRIPT)]), patch.object(sys, "stdout", stdout):
            self.generator.main()
        self.assertFalse(outside.exists())
        outputs = dict(line.split("=", 1) for line in stdout.getvalue().splitlines())
        binary, data = self.read_result(outputs)
        version = f"0.1.0-preview.249.1-{SHA[:12]}"
        self.assertEqual(data["candidate_version"], version)
        self.assertEqual(data["cargo_package_version"], "0.1.0")
        self.assertEqual(data["source_commit"], SHA)
        self.assertEqual(data["source_repository"], "oma-nest/omanest-client")
        self.assertEqual(data["target"], TARGET)
        self.assertEqual(binary.name, f"omanest-{version}-{TARGET}")
        self.assertEqual(outputs["artifact"], f"omanest-client-{version}-{TARGET}-unsigned-nonrelease")
        self.assertEqual(binary.read_bytes(), PAYLOAD)
        self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
        self.assertEqual(data["cargo_lock_sha256"], hashlib.sha256(b"fictional lock bytes\n").hexdigest())
        self.assertIs(data["signed"], False)
        self.assertIs(data["release_ready"], False)
        self.assertEqual(data["artifact_kind"], "unprivileged-cli-preview")
        self.assertEqual(data["build"]["run_id"], "123456")
        self.assertEqual(data["toolchain"]["rustc_verbose"], "fictional rustc version")
        # Preserve the first stage; a rerun gets a fresh disposable workspace.
        self.stage.rename(self.root / "target/first-candidate")
        rerun, repeated = self.read_result(self.generate(GITHUB_RUN_ATTEMPT="2"))
        self.assertNotEqual(rerun.name, binary.name)
        self.assertEqual(repeated["candidate_version"], f"0.1.0-preview.249.2-{SHA[:12]}")

    def test_forged_sha_and_nonpositive_or_injected_run_identity(self):
        for sha in ("short", "A" * 40, "0" * 40, SHA + "\n"):
            with self.subTest(sha=sha):
                self.rejected(GITHUB_SHA=sha)
        for key in ("GITHUB_RUN_NUMBER", "GITHUB_RUN_ATTEMPT", "GITHUB_RUN_ID"):
            for value in ("", "0", "-1", "01", "1\ninjected", "../outside"):
                with self.subTest(key=key, value=value):
                    self.rejected(**{key: value})

    def test_elf_class_endianness_machine_and_truncation_mismatch(self):
        for payload in (b"Mach-O", PAYLOAD[:19], PAYLOAD.replace(b"ELF\x02", b"ELF\x01"),
                        PAYLOAD[:5] + b"\x02" + PAYLOAD[6:],
                        PAYLOAD[:18] + b"\xb7\x00" + PAYLOAD[20:]):
            with self.subTest(payload=payload):
                self.source.write_bytes(payload)
                self.rejected()

    def test_altered_binary_hash_and_source_change_during_staging(self):
        changed = PAYLOAD + b"changed bytes"
        self.source.write_bytes(changed)
        _, data = self.read_result(self.generate())
        self.assertEqual(data["binary_sha256"], hashlib.sha256(changed).hexdigest())
        self.assertNotEqual(data["binary_sha256"], hashlib.sha256(PAYLOAD).hexdigest())
        self.stage.rename(self.root / "target/changed-candidate")
        original_read = Path.read_bytes

        def change_after_read(path):
            payload = original_read(path)
            if path == self.source:
                path.write_bytes(b"replaced after validation read")
            return payload

        with patch.object(Path, "read_bytes", change_after_read):
            binary, _ = self.read_result(self.generate())
        self.assertEqual(binary.read_bytes(), changed)
        self.stage.rename(self.root / "target/snapshot-candidate")
        self.source.write_bytes(PAYLOAD)
        original_write = Path.write_bytes

        def corrupt_staged_write(path, payload):
            return original_write(path, payload + b"corrupted" if path.parent == self.stage else payload)

        with patch.object(Path, "write_bytes", corrupt_staged_write):
            with self.assertRaises(ValueError):
                self.generate()
        self.assertFalse(list(self.stage.glob("*.manifest.json")))

    def test_output_traversal_and_symlink_escape_rejected(self):
        for target in ("../../outside", "/tmp/outside", TARGET + "\ninjected"):
            with self.subTest(target=target):
                self.rejected(TARGET=target)
        for version in ("../../outside", "0.1.0/../../../outside", "0.1.0\\nforged"):
            (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "' + version + '"\n')
            self.rejected()
        (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.0"\n')
        target = self.root / "target"
        target.rename(self.root / "preserved-target")
        target.symlink_to(self.root / "preserved-target", target_is_directory=True)
        self.rejected()
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "--output", str(self.root / "outside")],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertFalse((self.root / "outside").exists())

    def test_staging_contamination_preserved_and_links_rejected(self):
        unrelated = self.root / "target/unrelated"
        unrelated.write_bytes(b"preserve unrelated work")
        self.stage.mkdir()
        marker = self.stage / "existing"
        marker.write_bytes(b"preserve staged work")
        with self.assertRaises((ValueError, OSError)):
            self.generate()
        self.assertEqual(list(self.stage.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"preserve staged work")
        self.stage.rename(self.root / "target/preserved-stage")
        self.stage.symlink_to(self.root / "target/preserved-stage", target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            self.generate()
        self.assertEqual(marker.read_bytes(), b"preserve staged work")
        self.stage.unlink()  # Only this test-created symlink, never its target.
        original_write = Path.write_text

        def contaminate_stage(path, contents):
            result = original_write(path, contents)
            if path.parent == self.stage:
                (self.stage / "unexpected").write_bytes(b"preserve unexpected bytes")
            return result

        with patch.object(Path, "write_text", contaminate_stage):
            with self.assertRaises(ValueError):
                self.generate()
        self.assertEqual((self.stage / "unexpected").read_bytes(), b"preserve unexpected bytes")
        self.stage.rename(self.root / "target/contaminated-stage")
        self.source.rename(self.source.with_name("preserved-source"))
        self.source.symlink_to(self.source.with_name("preserved-source"))
        self.rejected()
        self.assertEqual(unrelated.read_bytes(), b"preserve unrelated work")

    def test_server_and_arch_installer_mislabels_rejected(self):
        for repository in ("oma-nest/omanest-server", "oma-nest/omanest-client\nforged"):
            self.rejected(GITHUB_REPOSITORY=repository)
        for target in ("arch-x86_64", "omanest-preview.pkg.tar", "x86_64-unknown-linux-musl"):
            self.rejected(TARGET=target)
        for label in ("0.1.0-server", "0.1.0.r249-1"):
            (self.root / "Cargo.toml").write_text('[workspace.package]\nversion = "' + label + '"\n')
            self.rejected()


class CandidateWorkflow(unittest.TestCase):
    def test_ci_serializes_only_workspace_tests(self):
        lines = [line.strip() for line in (ROOT / ".github/workflows/ci.yml").read_text().splitlines()]
        commands = [
            "run: cargo +stable test --workspace --locked -- --test-threads=1",
            "run: cargo +stable test --workspace --locked --features "
            "omanest-api/experimental-pinned-hub -- --test-threads=1",
        ]
        self.assertEqual([line for line in lines if line.startswith("run: cargo +stable test")],
                         commands)
        self.assertEqual([line for line in lines if "--test-threads" in line], commands)

    def test_both_workflows_run_tests_and_main_calls_fixed_script(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        candidate = (ROOT / ".github/workflows/client-candidate.yml").read_text()
        command = "python -B -m unittest discover -s tests/arch-installer -p 'test_candidate_manifest.py' -v"
        for workflow in (ci, candidate):
            self.assertIn(command, workflow)
        self.assertIn('python -B packaging/arch/candidate_manifest.py >> "$GITHUB_OUTPUT"', candidate)
        self.assertNotIn("import hashlib", candidate)
        self.assertIn("branches: [main]", candidate)
        self.assertIn("if: github.event_name == 'push' && github.ref == 'refs/heads/main'", candidate)
        self.assertIn("ref: ${{ github.sha }}", candidate)
        self.assertIn("path: |\n            ${{ steps.metadata.outputs.binary }}\n"
                      "            ${{ steps.metadata.outputs.manifest }}\n", candidate)
