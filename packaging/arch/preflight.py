"""Offline, read-only package inspection. No installation authority or executor."""

import os
import stat
import hashlib
import io
import json
import re
import tarfile
import argparse
import platform
import sys
import time

SOURCE = "2d74a519c5ec0c0b200ac97a115394fae5a9371d"
SOURCE_SHA256 = "cd3094a32331f43b8b37791f3e05dfc401c18547bc199b3a48c0011b105507a8"
LOCK_SHA256 = "2ebc225c8b24fccfd6aa248113c6132daabbee3d9e87b6764f9ce4e78f709451"
NAME = "omanest-preview"
VERSION = "0.1.0.r249-1"
TARGET = "x86_64-unknown-linux-gnu"
MAX_PACKAGE = 64 * 1024 * 1024
PAYLOAD = {"usr/bin/omanest-preview", "usr/share/licenses/omanest-preview/LICENSE"}
METADATA = {".PKGINFO", ".BUILDINFO", ".MTREE"}
DIRECTORIES = {"usr", "usr/bin", "usr/share", "usr/share/licenses", "usr/share/licenses/omanest-preview"}


class Blocked(Exception):
    pass


def read_local(path, limit):
    # Traverse descriptors without resolving a symlink first. Lexical aliases are
    # denied rather than normalized. This is inspection, not a reusable path grant.
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        raise Blocked("unsafe_path")
    parts = path.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        raise Blocked("unsafe_path")
    directory = None
    fd = None
    try:
        directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid() or before.st_mode & 0o022):
            raise Blocked("unsafe_file")
        if not 0 < before.st_size <= limit:
            raise Blocked("file_size")
        chunks = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(fd)
        if len(data) > limit:
            raise Blocked("file_size")
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != before.st_size:
            raise Blocked("file_changed")
        return data
    except OSError:
        raise Blocked("unsafe_path") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Blocked("manifest_schema")
            result[key] = value
        return result

    try:
        return json.loads(read_local(path, 16384), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise Blocked("manifest_schema") from None


def inspect_package(manifest_path, package_path):
    manifest = read_json(manifest_path)
    strings = {"source_commit", "source_archive_sha256", "cargo_lock_sha256", "target",
               "package_name", "package_version", "package_sha256"}
    if (not isinstance(manifest, dict) or set(manifest) != strings | {"schema", "package_size"}
            or any(type(manifest[key]) is not str for key in strings)
            or type(manifest["schema"]) is not int or manifest["schema"] != 1
            or type(manifest["package_size"]) is not int
            or not 0 < manifest["package_size"] <= MAX_PACKAGE
            or not re.fullmatch("[0-9a-f]{64}", manifest["package_sha256"])):
        raise Blocked("manifest_schema")
    if (manifest["source_commit"], manifest["source_archive_sha256"], manifest["cargo_lock_sha256"]) != (
            SOURCE, SOURCE_SHA256, LOCK_SHA256):
        raise Blocked("source_pin")
    if manifest["target"] != TARGET:
        raise Blocked("package_target")
    if (manifest["package_name"], manifest["package_version"]) != (NAME, VERSION):
        raise Blocked("package_identity")
    data = read_local(package_path, MAX_PACKAGE)
    if len(data) != manifest["package_size"]:
        raise Blocked("package_size")
    if hashlib.sha256(data).hexdigest() != manifest["package_sha256"]:
        raise Blocked("package_digest")
    inspect_archive(data)
    return dict(integrity_matches_manifest=True, release_authenticated=False,
                build_provenance_verified=False, mutation_authorized=False,
                package_version=VERSION, target=TARGET)


def inspect_archive(data):
    # Only bounded uncompressed .pkg.tar in this slice. No extract(), subprocess,
    # install hooks, mtree interpretation, or decompressor is invoked.
    seen = set()
    contents = {}
    end = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for item in archive:
                if (len(seen) >= 16 or item.name in seen or item.pax_headers
                        or item.uid != 0 or item.gid != 0 or item.linkname
                        or item.offset_data != end + 512
                        or not (item.isfile() or item.isdir())):
                    raise Blocked("archive_layout")
                end = item.offset_data + ((item.size + 511) // 512) * 512
                seen.add(item.name)
                if item.isdir():
                    if item.name not in DIRECTORIES or item.mode != 0o755 or item.size != 0:
                        raise Blocked("archive_layout")
                    continue
                if item.name not in PAYLOAD | METADATA:
                    raise Blocked("archive_layout")
                expected_mode = 0o755 if item.name == "usr/bin/omanest-preview" else 0o644
                limit = MAX_PACKAGE if item.name == "usr/bin/omanest-preview" else 65536
                if item.mode != expected_mode or not 0 < item.size <= limit:
                    raise Blocked("archive_layout")
                with archive.extractfile(item) as member:
                    # Only inspect the ELF header; all bytes are already hashed.
                    contents[item.name] = member.read(64 if item.name == "usr/bin/omanest-preview" else limit)
            if archive.pax_headers or not PAYLOAD | METADATA <= seen:
                raise Blocked("archive_layout")
    except (tarfile.TarError, ValueError, OSError):
        raise Blocked("archive_format") from None
    # A second archive or nonzero data after the first end marker must not hide
    # extra paths from this inspector. Require the tar terminator and zero padding.
    if len(data) % 512 or len(data) - end < 1024 or any(data[end:]):
        raise Blocked("archive_trailing_data")
    try:
        info = {}
        for line in contents[".PKGINFO"].decode("utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            key, value = line.split(" = ", 1)
            if key in {"pkgname", "pkgver", "arch"}:
                if key in info:
                    raise Blocked("package_metadata")
                info[key] = value
        if info != dict(pkgname=NAME, pkgver=VERSION, arch="x86_64"):
            raise Blocked("package_metadata")
    except (UnicodeError, ValueError):
        raise Blocked("package_metadata") from None
    elf = contents["usr/bin/omanest-preview"]
    if (len(elf) != 64 or elf[:7] != b"\x7fELF\x02\x01\x01"
            or elf[16:18] not in (b"\x02\x00", b"\x03\x00") or elf[18:20] != b"\x3e\x00"):
        raise Blocked("binary_target")


STEPS = {
    "install": ["verify release authority", "authenticate parent independently",
                "prove account isolation and login compatibility", "back up affected settings",
                "establish independent offline parent recovery", "stage owned package files",
                "redeem enrollment separately", "verify applied policy before reporting ready"],
    "upgrade": ["verify release authority and protected installed state", "authenticate parent independently",
                "retain policy counters freshness and security floor", "journal recoverable replacement",
                "verify compatibility and recovery before activation"],
    "rollback": ["verify release authority and independent rollback approval",
                 "enforce protected security floor and state compatibility",
                 "retain policy counters freshness and security floor", "journal recoverable replacement"],
    "uninstall": ["authenticate parent through independent recovery route", "prove resource ownership",
                  "restore prior settings from protected journal", "remove only proven owned package files",
                  "preserve personal files and Omarchy distribution files"],
}


def version_order(value):
    # Deliberately NOT an implementation of pacman vercmp or a security floor.
    match = re.fullmatch(r"0\.1\.0\.r([0-9]{1,9})-([0-9]{1,9})", value)
    if not match:
        raise Blocked("version_order_unsupported")
    return tuple(int(part) for part in match.groups())


def plan(operation, manifest_path, package_path, observed_installed, invitation_path):
    if operation not in STEPS:
        raise Blocked("unknown_operation")
    if operation == "uninstall":
        if manifest_path or package_path or invitation_path:
            raise Blocked("uninstall_inputs")
        package = None
    else:
        if not manifest_path or not package_path:
            raise Blocked("package_inputs_required")
        package = inspect_package(manifest_path, package_path)
    blockers = ["parent_authorization_unproven", "protected_identity_time_unproven",
                "protected_installed_state_unproven", "durable_journal_recovery_unproven",
                "arch_login_isolation_vm_matrix_unproven"]
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        blockers.append("host_os_arch_mismatch")
    if package is not None:
        blockers.append("release_signature_authority_unavailable")
    if operation == "install":
        if observed_installed is not None:
            blockers.append("already_installed")
        blockers.append("invitation_redemption_unproven")
    elif observed_installed is None:
        blockers.append("installed_state_missing")
    if observed_installed is not None and operation in {"upgrade", "rollback"}:
        try:
            current = version_order(observed_installed)
            candidate = version_order(VERSION)
            if operation == "upgrade" and candidate <= current:
                blockers.append("upgrade_direction")
            if operation == "rollback" and candidate >= current:
                blockers.append("rollback_direction")
        except Blocked as error:
            blockers.append(str(error))
    if operation == "rollback":
        blockers.append("rollback_authorization_floor_unproven")
    if invitation_path is not None:
        if operation != "install":
            raise Blocked("invitation_only_for_install")
        invitation = read_json(invitation_path)
        if (not isinstance(invitation, dict) or set(invitation) != {"schema", "issued_at", "expires_at"}
                or any(type(value) is not int for value in invitation.values())
                or invitation["schema"] != 1
                or not 0 <= invitation["issued_at"] < invitation["expires_at"] <= 2**53):
            raise Blocked("invitation_metadata_schema")
        # Host wall time is only a negative diagnostic, never proof of validity.
        if not invitation["issued_at"] <= time.time() < invitation["expires_at"]:
            blockers.append("invitation_expired_or_future")
    return dict(operation=operation, mutation_authorized=False, mutations=[],
                blockers=blockers, package=package, required_steps=STEPS[operation],
                preserve=["/usr/share/omarchy", "personal files", "verified policy",
                          "counters", "freshness and security floor", "offline parent recovery"])


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise Blocked("arguments_invalid")


def main(argv=None):
    parser = ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect-package", allow_abbrev=False,
                                  help="integrity/layout only; never release authorization")
    inspect.add_argument("--manifest", required=True)
    inspect.add_argument("--package", required=True)
    planning = commands.add_parser("plan", allow_abbrev=False, help="always blocked; no execution mode exists")
    planning.add_argument("operation", choices=STEPS)
    planning.add_argument("--manifest")
    planning.add_argument("--package")
    planning.add_argument("--observed-installed-version", help="untrusted observation, not protected state")
    planning.add_argument("--invitation-metadata", help="nonsecret timestamps only; never an invitation token")
    try:
        args = parser.parse_args(argv)
        if os.geteuid() == 0:
            raise Blocked("root_execution_refused")
        if args.command == "inspect-package":
            report = inspect_package(args.manifest, args.package)
            code = 0
        else:
            report = plan(args.operation, args.manifest, args.package,
                          args.observed_installed_version, args.invitation_metadata)
            code = 3
    except Blocked as error:
        # Fixed reason codes only: no paths, tokens, archive metadata or user data.
        report = dict(error=str(error), mutation_authorized=False)
        code = 2
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
