"""Fizzy #246 RED contract; fictional inputs, plan assertions only.

Standard-library unittest harness: no filesystem executor, real clocks, keys,
services or credentials. Each denial changes one risk from an accepted baseline.
Acceptance never means that an installation or other lifecycle action occurred.
SPDX-License-Identifier: MIT
"""

from dataclasses import replace
from hashlib import sha256
import unittest

from model import (
    Assumptions, EnrollmentBundle, PackageManifest, Plan,
    SyntheticSignatureEvidence, validate,
)


PAYLOAD = b"Fictional OmaNest artifact for #246; not an executable or package."
DIGEST = sha256(PAYLOAD).hexdigest()
OTHER_DIGEST = sha256(b"A different fictional artifact.").hexdigest()
NOW = 1000  # Fixed synthetic seconds, never wall-clock time.


def assumptions():
    return Assumptions(
        architecture="x86_64",
        os="fictional-omarchy-test-os",
        device="fictional-device-a",
        now=NOW,
        current_bundle_generation=7,
        used_invitation_ids=frozenset({"fictional-consumed-marker"}),
        installed_release=5,
        security_floor=3,
        trusted_signers=frozenset({"fictional-release-authority"}),
    )


def upgrade():
    return Plan(
        action="upgrade",
        manifest=PackageManifest(
            architecture="x86_64", os="fictional-omarchy-test-os",
            release=6, sha256=DIGEST,
        ),
        payload=PAYLOAD,
        signature=SyntheticSignatureEvidence(
            signer="fictional-release-authority",
            artifact_sha256=DIGEST, signature_valid=True,
        ),
        bundle=None,
        backup_available=True,
        compatible=True,
        atomic_transaction=True,
        offline_parent_recovery=True,
        retain_policy=True,
        retain_counters=True,
        retain_freshness=True,
        independent_parent_authorized=True,
        restore_prior_setup=True,
        preserve_personal_files=True,
        preserve_omarchy=True,
    )


def install():
    return replace(
        upgrade(), action="install",
        bundle=EnrollmentBundle(
            device="fictional-device-a", generation=7,
            issued_at=900, expires_at=1100,
            invitation_id="fictional-unused-marker",
        ),
    )


def rollback():
    base = upgrade()
    return replace(base, action="rollback", manifest=replace(base.manifest, release=4))


def uninstall():
    return replace(
        upgrade(), action="uninstall", manifest=None, payload=b"", signature=None
    )


class DistributionPlanTests(unittest.TestCase):
    def assert_rejected(self, baseline, candidate, reason, context=None):
        context = assumptions() if context is None else context
        self.assertEqual(validate(baseline, context), (), "baseline must be valid")
        self.assertEqual(validate(candidate, context), (reason,))

    def test_positive_install_plan(self):
        self.assertEqual(
            validate(install(), replace(assumptions(), installed_release=None)), ()
        )

    def test_positive_upgrade_plan(self):
        self.assertEqual(validate(upgrade(), assumptions()), ())

    def test_positive_explicitly_authorized_compatible_rollback(self):
        self.assertEqual(validate(rollback(), assumptions()), ())

    def test_positive_parent_uninstall_restores_setup_and_preserves_files(self):
        self.assertEqual(validate(uninstall(), assumptions()), ())

    def test_renewed_bundle_reuses_identical_package_and_signature_evidence(self):
        base = install()
        renewed = replace(
            base, bundle=replace(
                base.bundle, generation=8, invitation_id="fictional-new-marker"
            ),
        )
        context = replace(assumptions(), installed_release=None)
        self.assertEqual(validate(base, context), ())
        self.assertEqual(
            validate(renewed, replace(context, current_bundle_generation=8)), ()
        )
        self.assertIs(renewed.manifest, base.manifest)
        self.assertIs(renewed.payload, base.payload)
        self.assertIs(renewed.signature, base.signature)

    def test_architecture_mismatch(self):
        base = upgrade()
        changed = replace(base.manifest, architecture="aarch64")
        self.assert_rejected(base, replace(base, manifest=changed), "architecture")

    def test_os_mismatch(self):
        base = upgrade()
        changed = replace(base.manifest, os="fictional-other-os")
        self.assert_rejected(base, replace(base, manifest=changed), "os")

    def test_missing_sha256(self):
        base = upgrade()
        changed = replace(base.manifest, sha256=None)
        self.assert_rejected(base, replace(base, manifest=changed), "sha256_missing")

    def test_malformed_sha256_length(self):
        base = upgrade()
        changed = replace(base.manifest, sha256="a" * 63)
        self.assert_rejected(base, replace(base, manifest=changed), "sha256_malformed")

    def test_malformed_sha256_nonhex(self):
        base = upgrade()
        changed = replace(base.manifest, sha256="z" * 64)
        self.assert_rejected(base, replace(base, manifest=changed), "sha256_malformed")

    def test_mismatched_sha256(self):
        base = upgrade()
        changed = replace(base.manifest, sha256=OTHER_DIGEST)
        self.assert_rejected(base, replace(base, manifest=changed), "sha256_mismatch")

    def test_altered_payload(self):
        base = upgrade()
        self.assert_rejected(
            base, replace(base, payload=PAYLOAD + b" altered"), "sha256_mismatch"
        )

    def test_unsigned_artifact_with_correct_checksum(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, signature=None), "signature_missing")

    def test_invalid_signature_with_correct_checksum(self):
        base = upgrade()
        changed = replace(base.signature, signature_valid=False)
        self.assert_rejected(base, replace(base, signature=changed), "signature_invalid")

    def test_untrusted_signer_with_correct_checksum_and_valid_signature(self):
        base = upgrade()
        changed = replace(base.signature, signer="fictional-untrusted-authority")
        self.assert_rejected(base, replace(base, signature=changed), "signer_untrusted")

    def test_signature_receipt_for_other_artifact(self):
        base = upgrade()
        changed = replace(base.signature, artifact_sha256=OTHER_DIGEST)
        self.assert_rejected(base, replace(base, signature=changed), "signature_digest")

    def assert_bundle_rejected(self, reason, **changes):
        base = install()
        candidate = replace(base, bundle=replace(base.bundle, **changes))
        self.assert_rejected(
            base, candidate, reason, replace(assumptions(), installed_release=None)
        )

    def test_stale_bundle_generation(self):
        self.assert_bundle_rejected("bundle_generation", generation=6)

    def test_unrecognized_future_bundle_generation(self):
        self.assert_bundle_rejected("bundle_generation", generation=8)

    def test_expired_bundle(self):
        self.assert_bundle_rejected("bundle_expired", expires_at=NOW - 1)

    def test_bundle_at_expiry_boundary(self):
        self.assert_bundle_rejected("bundle_expired", expires_at=NOW)

    def test_future_issued_bundle(self):
        self.assert_bundle_rejected("bundle_future", issued_at=NOW + 1)

    def test_replayed_bundle_from_caller_retained_consumption_assumption(self):
        self.assert_bundle_rejected(
            "bundle_replayed", invitation_id="fictional-consumed-marker"
        )

    def test_wrong_device_bundle(self):
        self.assert_bundle_rejected("bundle_device", device="fictional-device-b")

    def test_missing_install_bundle(self):
        base = install()
        self.assert_rejected(
            base, replace(base, bundle=None), "bundle_missing",
            replace(assumptions(), installed_release=None),
        )

    def test_upgrade_cannot_hide_downgrade(self):
        base = upgrade()
        changed = replace(base.manifest, release=4)
        self.assert_rejected(base, replace(base, manifest=changed), "upgrade_direction")

    def test_upgrade_requires_newer_release(self):
        base = upgrade()
        changed = replace(base.manifest, release=5)
        self.assert_rejected(base, replace(base, manifest=changed), "upgrade_direction")

    def test_upgrade_without_backup(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, backup_available=False), "backup")

    def test_upgrade_without_compatibility(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, compatible=False), "compatibility")

    def test_upgrade_without_atomic_transaction(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, atomic_transaction=False), "atomic")

    def test_upgrade_without_independent_offline_parent_recovery(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, offline_parent_recovery=False), "recovery")

    def test_upgrade_loses_retained_policy(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, retain_policy=False), "retain_policy")

    def test_upgrade_loses_retained_counters(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, retain_counters=False), "retain_counters")

    def test_upgrade_loses_retained_freshness(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, retain_freshness=False), "retain_freshness")

    def test_rollback_below_security_floor_even_with_parent_authorization(self):
        base = rollback()
        changed = replace(base.manifest, release=2)
        self.assert_rejected(base, replace(base, manifest=changed), "security_floor")

    def test_rollback_without_independent_parent_authorization(self):
        base = rollback()
        self.assert_rejected(
            base, replace(base, independent_parent_authorized=False), "parent_authorization"
        )

    def test_incompatible_rollback_even_with_parent_authorization(self):
        base = rollback()
        self.assert_rejected(base, replace(base, compatible=False), "compatibility")

    def test_rollback_cannot_hide_upgrade(self):
        base = rollback()
        changed = replace(base.manifest, release=6)
        self.assert_rejected(base, replace(base, manifest=changed), "rollback_direction")

    def test_rollback_loses_retained_policy(self):
        base = rollback()
        self.assert_rejected(base, replace(base, retain_policy=False), "retain_policy")

    def test_rollback_loses_retained_counters(self):
        base = rollback()
        self.assert_rejected(base, replace(base, retain_counters=False), "retain_counters")

    def test_rollback_loses_retained_freshness(self):
        base = rollback()
        self.assert_rejected(base, replace(base, retain_freshness=False), "retain_freshness")

    def test_uninstall_requires_independent_parent_authorization(self):
        base = uninstall()
        self.assert_rejected(
            base, replace(base, independent_parent_authorized=False), "parent_authorization"
        )

    def test_uninstall_must_restore_prior_setup(self):
        base = uninstall()
        self.assert_rejected(base, replace(base, restore_prior_setup=False), "restore_setup")

    def test_uninstall_must_preserve_personal_files(self):
        base = uninstall()
        self.assert_rejected(
            base, replace(base, preserve_personal_files=False), "personal_files"
        )

    def test_uninstall_must_preserve_usr_share_omarchy(self):
        base = uninstall()
        self.assert_rejected(base, replace(base, preserve_omarchy=False), "omarchy_files")

    def test_install_requires_independent_parent_authorization(self):
        base = install()
        self.assert_rejected(
            base, replace(base, independent_parent_authorized=False),
            "parent_authorization", replace(assumptions(), installed_release=None),
        )

    def test_install_must_preserve_usr_share_omarchy(self):
        base = install()
        self.assert_rejected(
            base, replace(base, preserve_omarchy=False), "omarchy_files",
            replace(assumptions(), installed_release=None),
        )

    def test_unknown_action(self):
        base = upgrade()
        self.assert_rejected(base, replace(base, action="repair-everything"), "action")


if __name__ == "__main__":
    unittest.main()
