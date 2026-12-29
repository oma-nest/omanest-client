use super::*;

// Synthetic trust assertions, not evidence of OS identity or parent approval.
fn account(uid: u32) -> TrustedLocalAccount {
    TrustedLocalAccount {
        uid,
        privilege: AccountPrivilege::NonAdmin,
    }
}

fn service() -> TrustedServicePolicy {
    TrustedServicePolicy {
        device_id: "synthetic-desktop".into(),
        policy: serde_json::from_value(serde_json::json!({
            "schemaVersion": 1, "deviceId": "synthetic-desktop", "revision": 7,
            "profiles": [
                {"id": "test-a", "revision": 3, "name": "Test A", "layout": "guided",
                 "dailyMinutes": 60, "paused": true, "allowedApps": ["drawing"],
                 "allowedHosts": ["school.example"]},
                {"id": "test-b", "revision": 5, "name": "Test B", "layout": "standard",
                 "dailyMinutes": 90, "paused": false, "allowedApps": ["drawing", "game"],
                 "allowedHosts": ["games.example"]}
            ]
        }))
        .unwrap(),
    }
}

fn binding(uid: u32, profile: &str, revision: u64) -> AccountBinding {
    AccountBinding {
        uid,
        profile_id: profile.into(),
        profile_revision: revision,
    }
}

fn approvals() -> ParentApprovedBindings {
    ParentApprovedBindings {
        device_id: "synthetic-desktop".into(),
        policy_revision: 7,
        assignments: vec![binding(10001, "test-a", 3), binding(10002, "test-b", 5)],
    }
}

fn selected<'a>(
    account: Option<&TrustedLocalAccount>,
    service: Option<&'a TrustedServicePolicy>,
    bindings: Option<&ParentApprovedBindings>,
) -> Result<&'a str, BindingError> {
    resolve_profile(account, service, bindings).map(|p| p.id.as_str())
}

#[test]
fn synthetic_a_b_a_selection_keeps_rules_separate_without_mutating_policy() {
    let service = service();
    let bindings = approvals();
    let original = serde_json::to_value(&service.policy).unwrap();
    for (uid, id, minutes, paused) in [
        (10001, "test-a", 60, true),
        (10002, "test-b", 90, false),
        (10001, "test-a", 60, true),
    ] {
        let profile =
            resolve_profile(Some(&account(uid)), Some(&service), Some(&bindings)).unwrap();
        assert_eq!(profile.id, id);
        assert_eq!(profile.daily_minutes, minutes);
        assert_eq!(profile.paused, paused);
        assert_eq!(profile.allowed_apps.contains(&"game".into()), uid == 10002);
    }
    assert_eq!(serde_json::to_value(&service.policy).unwrap(), original);
}

#[test]
fn every_trusted_input_is_required() {
    let account = account(10001);
    let service = service();
    let bindings = approvals();
    assert_eq!(
        selected(None, Some(&service), Some(&bindings)),
        Err(BindingError::MissingTrustedAccount)
    );
    assert_eq!(
        selected(Some(&account), None, Some(&bindings)),
        Err(BindingError::MissingTrustedPolicy)
    );
    assert_eq!(
        selected(Some(&account), Some(&service), None),
        Err(BindingError::MissingApprovedBindings)
    );
}

#[test]
fn no_binding_never_falls_back_to_a_profile() {
    let service = service();
    let mut bindings = approvals();
    assert_eq!(
        selected(Some(&account(10003)), Some(&service), Some(&bindings)),
        Err(BindingError::MissingBinding)
    );
    bindings.assignments.clear();
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Err(BindingError::MissingBinding)
    );
}

#[test]
fn root_admin_and_unknown_privilege_are_not_supported_child_accounts() {
    let service = service();
    for (uid, privilege) in [
        (0, AccountPrivilege::NonAdmin),
        (10001, AccountPrivilege::Admin),
        (10001, AccountPrivilege::Unknown),
    ] {
        let mut bindings = approvals();
        bindings.assignments[0].uid = uid;
        assert_eq!(
            selected(
                Some(&TrustedLocalAccount { uid, privilege }),
                Some(&service),
                Some(&bindings)
            ),
            Err(BindingError::UnsupportedAccount)
        );
    }
}

#[test]
fn repeated_uid_or_profile_is_ambiguous_even_for_another_account() {
    let service = service();
    for extra in [
        binding(10001, "test-a", 3), // Even identical duplicate entries are rejected.
        binding(10001, "test-b", 5),
        binding(10003, "test-b", 5),
    ] {
        let mut bindings = approvals();
        bindings.assignments.push(extra);
        assert_eq!(
            selected(Some(&account(10001)), Some(&service), Some(&bindings)),
            Err(BindingError::AmbiguousBindings)
        );
    }
}

#[test]
fn foreign_device_or_profile_cannot_supply_rules() {
    let mut service = service();
    let mut bindings = approvals();
    bindings.device_id = "other-device".into();
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Err(BindingError::DeviceMismatch)
    );
    bindings = approvals();
    service.policy.device_id = "other-device".into();
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Err(BindingError::DeviceMismatch)
    );
    service.policy.device_id = service.device_id.clone();
    bindings.assignments[1].profile_id = "unassigned-profile".into();
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Err(BindingError::UnknownProfile)
    );
}

#[test]
fn approval_must_pin_exact_policy_and_profile_revisions() {
    let service = service();
    for revision in [0, 6, 8] {
        let mut bindings = approvals();
        bindings.policy_revision = revision;
        assert_eq!(
            selected(Some(&account(10001)), Some(&service), Some(&bindings)),
            Err(BindingError::PolicyRevisionMismatch)
        );
    }
    for revision in [0, 4, 6] {
        let mut bindings = approvals();
        bindings.assignments[1].profile_revision = revision;
        assert_eq!(
            selected(Some(&account(10001)), Some(&service), Some(&bindings)),
            Err(BindingError::ProfileRevisionMismatch)
        );
    }
}

#[test]
fn policy_update_invalidates_old_approval_until_explicitly_replaced() {
    let mut service = service();
    let mut bindings = approvals();
    service.policy.revision += 1;
    service.policy.profiles[0].revision += 1;
    service.policy.profiles[0].paused = false;
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Err(BindingError::PolicyRevisionMismatch)
    );
    bindings.policy_revision = service.policy.revision;
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Err(BindingError::ProfileRevisionMismatch)
    );
    bindings.assignments[0].profile_revision = service.policy.profiles[0].revision;
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Ok("test-a")
    );
}

#[test]
fn layout_name_and_profile_order_do_not_select_an_account() {
    let mut service = service();
    let bindings = approvals();
    service.policy.profiles.swap(0, 1);
    for profile in &mut service.policy.profiles {
        profile.layout = "standard".into();
        profile.name = "Same synthetic display name".into();
    }
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), Some(&bindings)),
        Ok("test-a")
    );
    assert_eq!(
        selected(Some(&account(10002)), Some(&service), Some(&bindings)),
        Ok("test-b")
    );
}

#[test]
fn malformed_policy_is_rejected_even_with_asserted_trusted_inputs() {
    for case in 0..5 {
        let mut service = service();
        match case {
            0 => service.policy.schema_version = 2,
            1 => service.policy.revision = 0,
            2 => service.policy.profiles.clear(),
            3 => service.policy.profiles[1].id = "test-a".into(),
            _ => service.policy.profiles[0].revision = 0,
        }
        assert_eq!(
            selected(Some(&account(10001)), Some(&service), Some(&approvals())),
            Err(BindingError::InvalidPolicy)
        );
    }
}

#[test]
fn schema_one_round_trip_stays_compatible_and_does_not_create_approval() {
    let service = service();
    let json = serde_json::to_value(&service.policy).unwrap();
    assert_eq!(json.as_object().unwrap().len(), 4);
    let policy: Policy = serde_json::from_value(json).unwrap();
    assert!(policy.accepts(&service.device_id, Some(&service.policy)));
    let service = TrustedServicePolicy { policy, ..service };
    assert_eq!(
        selected(Some(&account(10001)), Some(&service), None),
        Err(BindingError::MissingApprovedBindings)
    );
}

#[test]
fn existing_retained_profile_revision_checks_still_reject_stale_or_conflicting_rules() {
    let old = service();
    let mut next = service();
    next.policy.revision += 1;
    next.policy.profiles[0].revision += 1;
    next.policy.profiles[0].paused = false;
    assert!(next.policy.accepts(&old.device_id, Some(&old.policy)));
    next.policy.profiles[1].revision -= 1;
    assert!(!next.policy.accepts(&old.device_id, Some(&old.policy)));
    next.policy.profiles[1].revision += 1;
    next.policy.profiles[1].daily_minutes = 120;
    assert!(!next.policy.accepts(&old.device_id, Some(&old.policy)));
    assert!(!old.policy.accepts(&old.device_id, Some(&next.policy)));
}
