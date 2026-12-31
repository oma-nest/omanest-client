"""Fizzy #246 synthetic plan vocabulary and in-memory validation.

This is not an installer, authority or security boundary. Frozen dataclasses merely keep fictional test inputs convenient.
No parser, executor, path handling, I/O, signing or cryptographic verification.
SPDX-License-Identifier: MIT
"""

from dataclasses import dataclass
from hashlib import sha256


@dataclass(frozen=True)
class PackageManifest:
    """Reusable fictional package metadata, separate from enrollment expiry.

    Release numbers are synthetic ordering markers, not a package version parser.
    Metadata provenance is assumed, not authenticated by this model.
    """

    architecture: str
    os: str
    release: int
    sha256: str | None


@dataclass(frozen=True)
class SyntheticSignatureEvidence:
    """Explicit caller evidence, NOT a signature or a verifier receipt.

    A true boolean and a trusted-looking signer name confer no real authority.
    The digest check only compares supplied evidence to artifact bytes.
    """

    signer: str
    artifact_sha256: str
    signature_valid: bool


@dataclass(frozen=True)
class EnrollmentBundle:
    """Fictional expiry/replay metadata; invitation_id is a nonsecret marker.

    No actual invitation, parent credential or reusable device secret is modeled.
    Validity is intended as issued_at <= now < expires_at, at the exact current
    generation. No redemption, consumption persistence or trusted time is supplied.
    """

    device: str
    generation: int
    issued_at: int
    expires_at: int
    invitation_id: str


@dataclass(frozen=True)
class Assumptions:
    """Caller-supplied synthetic context; protected state is assumed, not supplied.

    No OS detection, authenticated identity, trust store, monotonic clock,
    durable replay protection or independent security-floor storage exists here.
    """

    architecture: str
    os: str
    device: str
    now: int
    current_bundle_generation: int
    used_invitation_ids: frozenset[str]
    installed_release: int | None
    security_floor: int
    trusted_signers: frozenset[str]


@dataclass(frozen=True)
class Plan:
    """Proposed lifecycle assertions; booleans are NOT proven guarantees.

    retain_* asserts preserving verified policy, counters and freshness across
    replacement/reboot; no state contents or persistence are implemented.
    independent_parent_authorized is separate from package signing evidence.
    preserve_omarchy means leaving /usr/share/omarchy untouched, never a path
    to open or execute. Nothing actually backs up, restores or removes files.
    """

    action: str
    manifest: PackageManifest | None
    payload: bytes
    signature: SyntheticSignatureEvidence | None
    bundle: EnrollmentBundle | None
    backup_available: bool
    compatible: bool
    atomic_transaction: bool
    offline_parent_recovery: bool
    retain_policy: bool
    retain_counters: bool
    retain_freshness: bool
    independent_parent_authorized: bool
    restore_prior_setup: bool
    preserve_personal_files: bool
    preserve_omarchy: bool


def validate(plan: Plan, assumptions: Assumptions) -> tuple[str, ...]:
    """Return () or one fixed first-failure reason, without changing any state.

    Typed fictional inputs only, not an external-input parser. Checks proceed
    from action, package integrity/evidence, enrollment and version direction
    to lifecycle assertions. Caller-supplied authority remains an assumption.
    """
    if plan.action not in ("install", "upgrade", "rollback", "uninstall"):
        return ("action",)

    if plan.action != "uninstall":
        manifest = plan.manifest
        if manifest is None:
            return ("manifest_missing",)
        if manifest.architecture != assumptions.architecture:
            return ("architecture",)
        if manifest.os != assumptions.os:
            return ("os",)
        digest = manifest.sha256
        if digest is None:
            return ("sha256_missing",)
        if (not isinstance(digest, str) or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)):
            return ("sha256_malformed",)
        actual_digest = sha256(plan.payload).hexdigest()
        if digest != actual_digest:
            return ("sha256_mismatch",)
        evidence = plan.signature
        if evidence is None:
            return ("signature_missing",)
        if evidence.signature_valid is not True:
            return ("signature_invalid",)
        if evidence.signer not in assumptions.trusted_signers:
            return ("signer_untrusted",)
        if evidence.artifact_sha256 != actual_digest:
            return ("signature_digest",)
        if manifest.release < assumptions.security_floor:
            return ("security_floor",)

    bundle = plan.bundle
    if plan.action == "install" and bundle is None:
        return ("bundle_missing",)
    if bundle is not None:
        if bundle.device != assumptions.device:
            return ("bundle_device",)
        if bundle.generation != assumptions.current_bundle_generation:
            return ("bundle_generation",)
        if bundle.issued_at > assumptions.now:
            return ("bundle_future",)
        if bundle.expires_at <= assumptions.now:
            return ("bundle_expired",)
        if bundle.invitation_id in assumptions.used_invitation_ids:
            return ("bundle_replayed",)

    installed = assumptions.installed_release
    if plan.action == "install":
        if installed is not None:
            return ("action_state",)
    elif installed is None:
        return ("action_state",)
    if plan.action == "upgrade" and plan.manifest.release <= installed:
        return ("upgrade_direction",)
    if plan.action == "rollback" and plan.manifest.release >= installed:
        return ("rollback_direction",)

    # These booleans assert prerequisites; they prove no authority or operation.
    prerequisites = [
        (plan.independent_parent_authorized, "parent_authorization"),
        (plan.backup_available, "backup"),
        (plan.compatible, "compatibility"),
        (plan.atomic_transaction, "atomic"),
        (plan.offline_parent_recovery, "recovery"),
        (plan.preserve_personal_files, "personal_files"),
        (plan.preserve_omarchy, "omarchy_files"),
    ]
    if plan.action in ("upgrade", "rollback"):
        prerequisites.extend([
            (plan.retain_policy, "retain_policy"),
            (plan.retain_counters, "retain_counters"),
            (plan.retain_freshness, "retain_freshness"),
        ])
    if plan.action == "uninstall":
        prerequisites.append((plan.restore_prior_setup, "restore_setup"))
    for asserted, reason in prerequisites:
        if asserted is not True:
            return (reason,)
    return ()
