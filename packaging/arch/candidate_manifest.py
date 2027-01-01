"""Stage an unsigned client CLI candidate under this checkout's target/ only.

No CLI arguments. Required environment: GITHUB_SHA, GITHUB_REPOSITORY,
GITHUB_RUN_ID, GITHUB_RUN_NUMBER, GITHUB_RUN_ATTEMPT, TARGET, RUST_TOOLCHAIN.
Optional ImageOS/ImageVersion are recorded as untrusted runner metadata.
On success stdout contains the three GitHub step outputs; the workflow appends
them to GITHUB_OUTPUT. This program never opens an environment-selected output.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import tomllib

TARGET = "x86_64-unknown-linux-gnu"
TOOLCHAIN = "1.101.0"
REPOSITORY = "oma-nest/omanest-client"


def plain_path(root, relative):
    """Reject symlink components, including dangling staging links."""
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("symlink in candidate path")
    return path


def stage_candidate(root, env):
    """Internal entry point; root is the checkout, never a command-line input."""
    sha = env.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("expected full source commit SHA")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip() != sha:
        raise ValueError("checkout does not match candidate source")
    run, attempt, run_id = (env.get(key, "") for key in
                            ("GITHUB_RUN_NUMBER", "GITHUB_RUN_ATTEMPT", "GITHUB_RUN_ID"))
    if not all(re.fullmatch(r"[1-9][0-9]*", value) for value in (run, attempt, run_id)):
        raise ValueError("expected positive run number, attempt and ID")
    if env.get("TARGET") != TARGET or env.get("GITHUB_REPOSITORY") != REPOSITORY:
        raise ValueError("expected client repository and Linux x86_64 CLI target")
    if env.get("RUST_TOOLCHAIN") != TOOLCHAIN:
        raise ValueError("expected pinned Rust toolchain")
    base = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if not isinstance(base, str) or not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", base):
        raise ValueError("expected numeric client Cargo version")
    version = f"{base}-preview.{run}.{attempt}-{sha[:12]}"
    source = plain_path(root, Path("target") / TARGET / "release/omanest")
    source_stat = source.stat()
    if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_nlink != 1:
        raise ValueError("expected regular, singly linked CLI build output")
    payload = source.read_bytes()
    # Header sanity only: neither executable correctness nor Arch compatibility.
    if payload[:6] != b"\x7fELF\x02\x01" or payload[18:20] != b"\x3e\x00":
        raise ValueError("expected Linux x86_64 ELF build output")
    destination = plain_path(root, Path("target/client-candidate"))
    if destination.exists():
        raise ValueError("candidate staging already exists; refusing to overwrite")
    binary = destination / f"omanest-{version}-{TARGET}"
    manifest = binary.with_name(binary.name + ".manifest.json")
    metadata = {
        "manifest_schema": 1,
        "artifact_kind": "unprivileged-cli-preview",
        "candidate_version": version,
        "cargo_package_version": base,
        "source_commit": sha,
        "source_repository": REPOSITORY,
        "target": TARGET,
        "binary": binary.name,
        "cargo_lock_sha256": hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest(),
        "signed": False,
        "release_ready": False,
        "build": {
            "run_id": run_id,
            "run_number": run,
            "run_attempt": attempt,
            "runner": "ubuntu-24.04",
            "image_os": env.get("ImageOS"),
            "image_version": env.get("ImageVersion"),
        },
        "toolchain": {
            "rust": TOOLCHAIN,
            "rustc_verbose": subprocess.check_output(
                ["rustc", f"+{TOOLCHAIN}", "-Vv"], cwd=root, text=True).strip(),
            "cargo": subprocess.check_output(
                ["cargo", f"+{TOOLCHAIN}", "-V"], cwd=root, text=True).strip(),
            "python": platform.python_version(),
        },
    }
    # Never clean up or reuse an existing directory. A partial failure remains
    # for inspection and blocks retries in that workspace; no outputs are emitted.
    destination.mkdir(exist_ok=False)
    binary.write_bytes(payload)
    binary.chmod(0o755)
    staged = binary.read_bytes()
    if staged != payload:
        raise ValueError("staged binary differs from validated bytes")
    metadata["binary_sha256"] = hashlib.sha256(staged).hexdigest()
    manifest.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
    if set(destination.iterdir()) != {binary, manifest}:
        raise ValueError("candidate staging contains unexpected paths")
    return {
        "artifact": f"omanest-client-{version}-{TARGET}-unsigned-nonrelease",
        "binary": binary.relative_to(root).as_posix(),
        "manifest": manifest.relative_to(root).as_posix(),
    }


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        outputs = stage_candidate(Path(__file__).resolve().parents[2], os.environ)
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError):
        raise SystemExit("candidate metadata rejected; no step outputs emitted") from None
    for key, value in outputs.items():
        print(f"{key}={value}")


if __name__ == "__main__":
    main()
