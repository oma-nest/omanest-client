import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import tarfile
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("preflight", ROOT / "packaging/arch/preflight.py")
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


class FileFixture(unittest.TestCase):
    def setUp(self):
        (ROOT / "target/arch-installer-249").mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / "target/arch-installer-249")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = self.root / "fictional.pkg.tar"
        self.file.write_bytes(b"fictional bytes")


class LocalFiles(FileFixture):
    def test_exact_file_and_size_bound(self):
        self.assertEqual(preflight.read_local(str(self.file), 15), b"fictional bytes")
        with self.assertRaisesRegex(preflight.Blocked, "file_size"):
            preflight.read_local(str(self.file), 14)

    def test_symlinks_and_aliases(self):
        link = self.root / "alias"
        link.symlink_to(self.file)
        parent = self.root / "parent"
        parent.symlink_to(self.root, target_is_directory=True)
        for path in [str(link), str(parent / self.file.name), str(self.root) + "/./" + self.file.name,
                     str(self.root) + "/../" + self.root.name + "/" + self.file.name,
                     str(self.root) + "//" + self.file.name, "relative"]:
            with self.subTest(path=path), self.assertRaisesRegex(preflight.Blocked, "unsafe_path"):
                preflight.read_local(path, 100)

    def test_hardlink_nonregular_and_writable_file(self):
        alias = self.root / "hardlink"
        os.link(self.file, alias)
        with self.assertRaisesRegex(preflight.Blocked, "unsafe_file"):
            preflight.read_local(str(self.file), 100)
        alias.unlink()
        self.file.chmod(0o666)
        with self.assertRaisesRegex(preflight.Blocked, "unsafe_file"):
            preflight.read_local(str(self.file), 100)
        with self.assertRaisesRegex(preflight.Blocked, "unsafe_file"):
            preflight.read_local(str(self.root), 100)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(preflight.Blocked, "unsafe_file"):
            preflight.read_local(str(fifo), 100)


class PackageFixture(FileFixture):
    def archive(self, changes=None, extra=None):
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        elf[16:20] = b"\x03\x00\x3e\x00"
        files = {
            ".PKGINFO": b"pkgname = omanest-preview\npkgver = 0.1.0.r249-1\narch = x86_64\n",
            ".BUILDINFO": b"# fictional build metadata\n",
            ".MTREE": b"fictional metadata; not interpreted",
            "usr/bin/omanest-preview": bytes(elf),
            "usr/share/licenses/omanest-preview/LICENSE": b"MIT fictional fixture",
        }
        files.update(changes or {})
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name == "usr/bin/omanest-preview" else 0o644
                archive.addfile(info, io.BytesIO(data))
            if extra is not None:
                archive.addfile(extra, io.BytesIO(b""))
        return stream.getvalue()

    def fixture(self, data=None, **changes):
        data = self.archive() if data is None else data
        self.file.write_bytes(data)
        manifest = dict(schema=1, source_commit="2d74a519c5ec0c0b200ac97a115394fae5a9371d",
                        source_archive_sha256="cd3094a32331f43b8b37791f3e05dfc401c18547bc199b3a48c0011b105507a8",
                        cargo_lock_sha256="2ebc225c8b24fccfd6aa248113c6132daabbee3d9e87b6764f9ce4e78f709451",
                        target="x86_64-unknown-linux-gnu", package_name="omanest-preview",
                        package_version="0.1.0.r249-1", package_sha256=hashlib.sha256(data).hexdigest(),
                        package_size=len(data))
        manifest.update(changes)
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps(manifest))
        return str(self.manifest), str(self.file)


class Packages(PackageFixture):
    def test_inspection_is_not_signature_or_provenance(self):
        report = preflight.inspect_package(*self.fixture())
        self.assertTrue(report["integrity_matches_manifest"])
        self.assertFalse(report["release_authenticated"])
        self.assertFalse(report["build_provenance_verified"])
        self.assertFalse(report["mutation_authorized"])

    def test_manifest_mismatch_and_untrusted_authority_fields(self):
        for change, error in [({"source_commit": "f" * 40}, "source_pin"),
                              ({"source_archive_sha256": "0" * 64}, "source_pin"),
                              ({"cargo_lock_sha256": "0" * 64}, "source_pin"),
                              ({"target": "aarch64-unknown-linux-gnu"}, "package_target"),
                              ({"package_name": "other"}, "package_identity"),
                              ({"package_version": "0.0.1-1"}, "package_identity"),
                              ({"package_size": 1}, "package_size"),
                              ({"package_sha256": "f" * 64}, "package_digest"),
                              ({"package_sha256": "INVALID"}, "manifest_schema"),
                              ({"signature_valid": True}, "manifest_schema"),
                              ({"trusted_signer": "fictional"}, "manifest_schema"),
                              ({"schema": True}, "manifest_schema")]:
            with self.subTest(change=change), self.assertRaisesRegex(preflight.Blocked, error):
                preflight.inspect_package(*self.fixture(**change))

    def test_stale_manifest_and_duplicate_json(self):
        args = self.fixture()
        self.file.write_bytes(self.archive({".BUILDINFO": b"changed"}))
        with self.assertRaisesRegex(preflight.Blocked, "package_digest"):
            preflight.inspect_package(*args)
        self.fixture()
        self.manifest.write_text(self.manifest.read_text().replace('"schema": 1', '"schema": 1, "schema": 1'))
        with self.assertRaisesRegex(preflight.Blocked, "manifest_schema"):
            preflight.inspect_package(*args)

    def test_archive_paths_links_duplicates_and_special_files(self):
        for name, kind in [("../escape", tarfile.REGTYPE), ("/usr/bin/escape", tarfile.REGTYPE),
                           ("usr/share/omarchy/changed", tarfile.REGTYPE),
                           ("home/fictional/notes", tarfile.REGTYPE),
                           ("usr/bin/omanest-preview", tarfile.REGTYPE),
                           ("usr/bin/alias", tarfile.SYMTYPE),
                           ("usr/bin/alias", tarfile.LNKTYPE),
                           ("usr/bin/fifo", tarfile.FIFOTYPE),
                           (".INSTALL", tarfile.REGTYPE), ("usr//bin/alias", tarfile.REGTYPE)]:
            item = tarfile.TarInfo(name)
            item.type = kind
            item.linkname = "/usr/share/omarchy"
            with self.subTest(name=name, kind=kind), self.assertRaisesRegex(preflight.Blocked, "archive_layout"):
                preflight.inspect_package(*self.fixture(self.archive(extra=item)))

    def test_archive_architecture_and_identity(self):
        for changes, error in [({".PKGINFO": b"pkgname = other\npkgver = 0.1.0.r249-1\narch = x86_64\n"}, "package_metadata"),
                               ({".PKGINFO": b"pkgname = omanest-preview\npkgver = 0.1.0.r249-1\narch = aarch64\n"}, "package_metadata"),
                               ({"usr/bin/omanest-preview": b"not an ELF"}, "binary_target")]:
            with self.subTest(error=error), self.assertRaisesRegex(preflight.Blocked, error):
                preflight.inspect_package(*self.fixture(self.archive(changes)))
        with self.assertRaisesRegex(preflight.Blocked, "archive_format"):
            preflight.inspect_package(*self.fixture(b"not a package"))

    def test_appended_hidden_archive_and_nonzero_tail_are_rejected(self):
        original = self.archive()
        for suffix in [b"hidden nonzero bytes", self.archive({"home/fictional/hidden": b"fictional"})]:
            with self.subTest(size=len(suffix)), self.assertRaisesRegex(preflight.Blocked, "archive_trailing_data"):
                preflight.inspect_package(*self.fixture(original + suffix))


class Plans(PackageFixture):
    def test_all_operations_are_blocked_and_preserve_files(self):
        manifest, package = self.fixture()
        for path in ["usr/share/omarchy/settings", "home/fictional/personal.txt", "state/counters"]:
            destination = self.root / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(b"fictional preserved bytes")
        before = {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        for operation, installed in [("install", None), ("upgrade", "0.1.0.r248-1"),
                                      ("rollback", "0.1.0.r250-1"), ("uninstall", "0.1.0.r249-1")]:
            with self.subTest(operation=operation):
                report = preflight.plan(operation, None if operation == "uninstall" else manifest,
                                        None if operation == "uninstall" else package, installed, None)
                self.assertFalse(report["mutation_authorized"])
                self.assertEqual(report["mutations"], [])
                self.assertIn("parent_authorization_unproven", report["blockers"])
                self.assertIn("protected_identity_time_unproven", report["blockers"])
                self.assertIn("durable_journal_recovery_unproven", report["blockers"])
                if operation != "uninstall":
                    self.assertIn("release_signature_authority_unavailable", report["blockers"])
                self.assertIn("/usr/share/omarchy", report["preserve"])
                self.assertTrue(report["required_steps"])
        after = {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_direction_floor_and_rollback_remain_unproven(self):
        args = self.fixture()
        for operation, installed, expected in [
                ("upgrade", "0.1.0.r250-1", "upgrade_direction"),
                ("upgrade", "0.1.0.r249-1", "upgrade_direction"),
                ("rollback", "0.1.0.r248-1", "rollback_direction"),
                ("install", "0.1.0.r248-1", "already_installed"),
                ("upgrade", None, "installed_state_missing"),
                ("rollback", "0.1.0.r250-1", "rollback_authorization_floor_unproven"),
                ("uninstall", None, "installed_state_missing"),
                ("upgrade", "1:2.0-1", "version_order_unsupported")]:
            with self.subTest(operation=operation, installed=installed):
                report = preflight.plan(operation, *(args if operation != "uninstall" else (None, None)), installed, None)
                self.assertIn(expected, report["blockers"])

    def test_expiring_invitation_is_separate_from_package(self):
        args = self.fixture()
        package_before = self.file.read_bytes()
        invitation = self.root / "invitation-metadata.json"
        for issued, expiry, expected in [(10, 20, "invitation_expired_or_future"),
                                          (31, 40, "invitation_expired_or_future"),
                                          (10, 40, "invitation_redemption_unproven")]:
            invitation.write_text(json.dumps(dict(schema=1, issued_at=issued, expires_at=expiry)))
            with patch.object(preflight.time, "time", return_value=30):
                report = preflight.plan("install", *args, None, str(invitation))
            self.assertIn(expected, report["blockers"])
            self.assertFalse(report["mutation_authorized"])
        self.assertEqual(package_before, self.file.read_bytes())
        self.assertTrue(preflight.inspect_package(*args)["integrity_matches_manifest"])

    def test_host_mismatch_and_unsigned_cli(self):
        args = self.fixture()
        with patch.object(preflight.platform, "system", return_value="Darwin"), \
                patch.object(preflight.platform, "machine", return_value="arm64"):
            self.assertIn("host_os_arch_mismatch", preflight.plan("install", *args, None, None)["blockers"])
        cli = [sys.executable, "-B", str(ROOT / "packaging/arch/preflight.py")]
        inspected = subprocess.run(cli + ["inspect-package", "--manifest", args[0], "--package", args[1]],
                                   capture_output=True, text=True, timeout=10)
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        self.assertFalse(json.loads(inspected.stdout)["release_authenticated"])
        planned = subprocess.run(cli + ["plan", "install", "--manifest", args[0], "--package", args[1]],
                                 capture_output=True, text=True, timeout=10)
        self.assertEqual(planned.returncode, 3, planned.stderr)
        self.assertFalse(json.loads(planned.stdout)["mutation_authorized"])
        bypass = subprocess.run(cli + ["plan", "install", "--signature-valid", "true"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(bypass.returncode, 2)

    def test_unknown_operation_and_incomplete_inputs(self):
        for operation, manifest, package in [("execute", None, None), ("install", None, None),
                                             ("uninstall", "unexpected", "unexpected")]:
            with self.subTest(operation=operation), self.assertRaises(preflight.Blocked):
                preflight.plan(operation, manifest, package, None, None)

    def test_cli_bad_arguments_do_not_echo_supplied_values(self):
        run = subprocess.run([sys.executable, "-B", str(ROOT / "packaging/arch/preflight.py"),
                              "plan", "install", "--signature-valid", "fictional-sensitive-marker"],
                             capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 2)
        self.assertNotIn("fictional-sensitive-marker", run.stdout + run.stderr)
        self.assertEqual(json.loads(run.stdout)["error"], "arguments_invalid")

    def test_root_cli_refuses_even_inspection(self):
        args = self.fixture()
        with patch.object(preflight.os, "geteuid", return_value=0), patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(preflight.main(["inspect-package", "--manifest", args[0], "--package", args[1]]), 2)
        self.assertEqual(json.loads(output.getvalue())["error"], "root_execution_refused")

    def test_bad_invitation_metadata_cannot_claim_authority(self):
        args = self.fixture()
        invitation = self.root / "invitation-metadata.json"
        for value in [dict(schema=1, issued_at=10, expires_at=40, parent_authorized=True),
                      dict(schema=1, issued_at=True, expires_at=40),
                      dict(schema=1, issued_at=40, expires_at=10),
                      dict(schema=1, issued_at=10, expires_at=40, token="fictional-token")]:
            invitation.write_text(json.dumps(value))
            with self.assertRaisesRegex(preflight.Blocked, "invitation_metadata_schema"):
                preflight.plan("install", *args, None, str(invitation))
