use super::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

// Public, deterministic FICTIONAL TEST ONLY seeds. Never production identities.
fn key(role: u8) -> SigningKey {
    SigningKey::from_bytes(&[role; 32])
}

pub(crate) fn pin(role: u8) -> AuthorityPin {
    AuthorityPin {
        signer: format!("fiction-authority-{role}"),
        key_epoch: 3,
        public_key: key(role).verifying_key().to_bytes(),
    }
}

pub(crate) fn verifier() -> Verifier {
    Verifier::from_protected_configuration("fiction-device".into(), pin(1), pin(2)).unwrap()
}

pub(crate) fn signed<T: Serialize>(value: &T, role: u8) -> SignedDocument {
    signed_raw(serde_json::to_string(value).unwrap(), role)
}

fn signed_raw(payload: String, role: u8) -> SignedDocument {
    SignedDocument {
        signature: key(role).sign(payload.as_bytes()).to_bytes().to_vec(),
        payload,
    }
}

pub(crate) fn documents() -> (PolicyDocument, ApprovalDocument) {
    let p = PolicyDocument {
        kind: "omanest.policy".into(),
        version: 1,
        signer: pin(1).signer,
        key_epoch: 3,
        device_id: "fiction-device".into(),
        issued_at: 100,
        expires_at: 200,
        policy: serde_json::from_value(json!({
            "schemaVersion":1,"deviceId":"fiction-device","revision":7,
            "profiles":[
                {"id":"a","revision":4,"name":"Fiction A","layout":"guided","dailyMinutes":30,
                 "paused":true,"allowedApps":["drawing"],"allowedHosts":["school.example"]},
                {"id":"b","revision":5,"name":"Fiction B","layout":"standard","dailyMinutes":60,
                 "paused":false,"allowedApps":["game"],"allowedHosts":["games.example"]}
            ]
        }))
        .unwrap(),
    };
    let a = ApprovalDocument {
        kind: "omanest.parent-approvals".into(),
        version: 1,
        signer: pin(2).signer,
        key_epoch: 3,
        device_id: "fiction-device".into(),
        issued_at: 110,
        expires_at: 190,
        revision: 9,
        approved: true,
        complete: true,
        policy_revision: 7,
        signed_policy: signed(&p, 1),
        mappings: vec![
            Mapping {
                uid: 1001,
                profile_id: "a".into(),
                profile_revision: 4,
            },
            Mapping {
                uid: 1002,
                profile_id: "b".into(),
                profile_revision: 5,
            },
        ],
    };
    (p, a)
}

pub(crate) fn envelope(p: &PolicyDocument, a: &ApprovalDocument) -> Vec<u8> {
    serde_json::to_vec(&Envelope {
        policy: signed(p, 1),
        approvals: signed(a, 2),
    })
    .unwrap()
}

pub(crate) fn verify(bytes: &[u8]) -> Result<VerifiedStructure, VerificationError> {
    verifier().verify_structure(bytes, ClockAssessment::Known { unix_seconds: 150 })
}

fn denied(bytes: &[u8], error: VerificationError) {
    assert_eq!(verify(bytes).err(), Some(error));
}

#[test]
fn valid_envelope_preserves_exact_bytes_provenance_and_never_grants_access() {
    let (p, a) = documents();
    let bytes = envelope(&p, &a);
    let v = verify(&bytes).expect("valid signed structure");
    assert_eq!(v.exact_envelope_bytes(), bytes);
    assert_eq!(v.exact_policy_bytes(), serde_json::to_vec(&p).unwrap());
    assert_eq!(v.exact_approval_bytes(), serde_json::to_vec(&a).unwrap());
    assert_eq!(v.policy_authority().public_key, pin(1).public_key);
    assert_eq!(v.approval_authority().public_key, pin(2).public_key);
    assert_eq!(v.policy_authority().key_epoch, 3);
    assert_eq!(v.approval_authority().signer, pin(2).signer);
    assert_eq!(v.mapping_count(), 2);
    assert!(v.policy().profiles[0].paused);
    assert!(!v.access_granted());
    assert_eq!(
        v.access_blocker(),
        AccessBlocker::ProtectedFreshnessAnchorAndLocalAccountRequired
    );
}

#[test]
fn v1_encoding_has_fixed_field_order_and_escape_rules() {
    let (p, a) = documents();
    let expected = r#"{"kind":"omanest.policy","version":1,"signer":"fiction-authority-1","key_epoch":3,"device_id":"fiction-device","issued_at":100,"expires_at":200,"policy":{"schemaVersion":1,"deviceId":"fiction-device","revision":7,"profiles":[{"id":"a","revision":4,"name":"Fiction A","layout":"guided","dailyMinutes":30,"paused":true,"allowedApps":["drawing"],"allowedHosts":["school.example"]},{"id":"b","revision":5,"name":"Fiction B","layout":"standard","dailyMinutes":60,"paused":false,"allowedApps":["game"],"allowedHosts":["games.example"]}]}}"#;
    assert_eq!(serde_json::to_string(&p).unwrap(), expected);
    let approval = serde_json::to_string(&a).unwrap();
    assert!(approval.starts_with(r#"{"kind":"omanest.parent-approvals","version":1,"signer":"fiction-authority-2","key_epoch":3,"device_id":"fiction-device","issued_at":110,"expires_at":190,"revision":9,"approved":true,"complete":true,"policy_revision":7,"signed_policy":{"payload":"{\"kind\":\"omanest.policy\""#));
    assert!(approval.ends_with(r#""mappings":[{"uid":1001,"profile_id":"a","profile_revision":4},{"uid":1002,"profile_id":"b","profile_revision":5}]}"#));
    assert_eq!(
        serde_json::to_string("é/\"\\\n\u{0001}").unwrap(),
        "\"é/\\\"\\\\\\n\\u0001\""
    );
}

// Enumerate every scalar signed field, including both profiles/mappings and
// every byte of the approval's exact signed-policy pin. Also mutate containers.
fn mutations(value: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    match value {
        Value::Object(map) => {
            for (name, child) in map {
                for changed in mutations(child) {
                    let mut next = value.clone();
                    next[name] = changed;
                    out.push(next);
                }
            }
        }
        Value::Array(array) => {
            let mut next = value.clone();
            next.as_array_mut().unwrap().push(json!(0));
            out.push(next);
            for (index, child) in array.iter().enumerate() {
                for changed in mutations(child) {
                    let mut next = value.clone();
                    next[index] = changed;
                    out.push(next);
                }
            }
        }
        Value::String(s) => out.push(json!(format!("{s}-changed"))),
        Value::Bool(b) => out.push(json!(!b)),
        Value::Number(n) => out.push(json!(n.as_u64().unwrap() + 1)),
        Value::Null => panic!("no nullable signed fields"),
    }
    out
}

#[test]
fn every_signed_field_mutation_invalidates_its_signature() {
    let (p, a) = documents();
    for role in [1, 2] {
        let original = if role == 1 {
            serde_json::to_value(&p).unwrap()
        } else {
            serde_json::to_value(&a).unwrap()
        };
        for changed in mutations(&original) {
            let mut e: Envelope = serde_json::from_slice(&envelope(&p, &a)).unwrap();
            let doc = if role == 1 {
                &mut e.policy
            } else {
                &mut e.approvals
            };
            // Serialize through the typed layout when possible, so well-formed
            // mutations aren't rejected merely because Value sorts object keys.
            doc.payload = if role == 1 {
                serde_json::from_value::<PolicyDocument>(changed.clone())
                    .ok()
                    .map(|v| serde_json::to_string(&v).unwrap())
            } else {
                serde_json::from_value::<ApprovalDocument>(changed.clone())
                    .ok()
                    .map(|v| serde_json::to_string(&v).unwrap())
            }
            .unwrap_or_else(|| serde_json::to_string(&changed).unwrap());
            denied(
                &serde_json::to_vec(&e).unwrap(),
                VerificationError::Signature,
            );
        }
    }
}

#[test]
fn signatures_require_independent_correct_signers_and_exact_lengths() {
    let (p, a) = documents();
    for role in [1, 2] {
        for case in 0..5 {
            let mut e: Envelope = serde_json::from_slice(&envelope(&p, &a)).unwrap();
            let doc = if role == 1 {
                &mut e.policy
            } else {
                &mut e.approvals
            };
            doc.signature = match case {
                0 => key(3).sign(doc.payload.as_bytes()).to_bytes().to_vec(),
                1 => key(3 - role)
                    .sign(doc.payload.as_bytes())
                    .to_bytes()
                    .to_vec(),
                2 => vec![0; 64],
                3 => vec![0; 63],
                _ => vec![0; 65],
            };
            denied(
                &serde_json::to_vec(&e).unwrap(),
                VerificationError::Signature,
            );
        }
    }
}

#[test]
fn signed_wrong_version_domain_signer_epoch_or_device_is_rejected_for_each_authority() {
    for role in [1, 2] {
        for field in ["kind", "version", "signer", "key_epoch", "device_id"] {
            let (mut p, mut a) = documents();
            let mut value = if role == 1 {
                serde_json::to_value(&p).unwrap()
            } else {
                serde_json::to_value(&a).unwrap()
            };
            value[field] = match field {
                "version" | "key_epoch" => json!(2),
                _ => json!("foreign"),
            };
            if role == 1 {
                p = serde_json::from_value(value).unwrap();
                a.signed_policy = signed(&p, 1);
            } else {
                a = serde_json::from_value(value).unwrap();
            }
            denied(&envelope(&p, &a), VerificationError::Metadata);
        }
    }
}

#[test]
fn separate_protected_pins_are_required_and_cannot_be_substituted_by_payload() {
    for case in 0..7 {
        let mut p = pin(1);
        let mut a = pin(2);
        let mut device = "fiction-device".to_owned();
        match case {
            0 => a.public_key = p.public_key,
            1 => a.signer = p.signer.clone(),
            2 => p.key_epoch = 0,
            3 => a.key_epoch = 0,
            4 => p.signer.clear(),
            5 => device.clear(),
            _ => a.public_key = [0; 32],
        }
        assert_eq!(
            Verifier::from_protected_configuration(device, p, a).err(),
            Some(VerificationError::Configuration)
        );
    }
    let (p, a) = documents();
    for role in [1, 2] {
        let mut pp = pin(1);
        let mut ap = pin(2);
        if role == 1 {
            pp.public_key = pin(3).public_key;
        } else {
            ap.public_key = pin(3).public_key;
        }
        let v = Verifier::from_protected_configuration("fiction-device".into(), pp, ap).unwrap();
        assert_eq!(
            v.verify_structure(
                &envelope(&p, &a),
                ClockAssessment::Known { unix_seconds: 150 }
            )
            .err(),
            Some(VerificationError::Signature)
        );
    }
}

#[test]
fn both_signed_time_windows_and_suspect_clock_fail_closed() {
    for role in [1, 2] {
        for (issued, expiry) in [
            (151, 200),
            (100, 150),
            (0, 200),
            (200, 100),
            (100, 100),
            (100, 0),
        ] {
            let (mut p, mut a) = documents();
            if role == 1 {
                p.issued_at = issued;
                p.expires_at = expiry;
                a.signed_policy = signed(&p, 1);
            } else {
                a.issued_at = issued;
                a.expires_at = expiry;
            }
            denied(&envelope(&p, &a), VerificationError::Clock);
        }
    }
    let (p, a) = documents();
    let bytes = envelope(&p, &a);
    assert_eq!(
        verifier()
            .verify_structure(&bytes, ClockAssessment::Suspect)
            .err(),
        Some(VerificationError::Clock)
    );
    assert_eq!(
        verifier()
            .verify_structure(&bytes, ClockAssessment::Known { unix_seconds: 0 })
            .err(),
        Some(VerificationError::Clock)
    );
    assert!(
        verifier()
            .verify_structure(&bytes, ClockAssessment::Known { unix_seconds: 110 })
            .is_ok()
    );
    assert_eq!(
        verifier()
            .verify_structure(&bytes, ClockAssessment::Known { unix_seconds: 190 })
            .err(),
        Some(VerificationError::Clock)
    );
}

#[test]
fn malformed_policy_is_rejected_even_when_both_authorities_signed_it() {
    for case in 0..5 {
        let (mut p, mut a) = documents();
        match case {
            0 => p.policy.schema_version = 2,
            1 => p.policy.device_id = "foreign".into(),
            2 => p.policy.profiles[1].id = "a".into(),
            3 => p.policy.profiles[1].daily_minutes = 0,
            _ => p.policy.revision = 0,
        }
        a.signed_policy = signed(&p, 1);
        denied(&envelope(&p, &a), VerificationError::Policy);
    }
}

#[test]
fn entire_approval_set_must_be_current_complete_nonrevoked_and_unambiguous() {
    for case in 0..13 {
        let (p, mut a) = documents();
        let error = match case {
            0 => {
                a.approved = false;
                VerificationError::Approval
            }
            1 => {
                a.complete = false;
                VerificationError::Approval
            }
            2 => {
                a.revision = 0;
                VerificationError::Approval
            }
            3 => {
                a.policy_revision = 6;
                VerificationError::PolicyPin
            }
            4 => {
                a.mappings.clear();
                VerificationError::Mapping
            }
            5 => {
                a.mappings.pop();
                VerificationError::Mapping
            }
            6 => {
                a.mappings[1].uid = 1001;
                VerificationError::Mapping
            }
            7 => {
                a.mappings[1].profile_id = "a".into();
                VerificationError::Mapping
            }
            8 => {
                a.mappings[1].profile_id = "foreign".into();
                VerificationError::Mapping
            }
            9 => {
                a.mappings[1].profile_revision = 4;
                VerificationError::Mapping
            }
            10 => {
                a.mappings[1].uid = 0;
                VerificationError::Mapping
            }
            11 => {
                a.mappings[1].profile_revision = 6;
                VerificationError::Mapping
            }
            _ => {
                a.mappings[1].uid = u32::MAX;
                VerificationError::Mapping
            }
        };
        denied(&envelope(&p, &a), error);
    }
}

#[test]
fn approval_pins_exact_signed_policy_bytes_and_signature_provenance() {
    for case in 0..4 {
        let (mut p, mut a) = documents();
        match case {
            0 => p.policy.profiles[0].paused = false, // same revision, different bytes
            1 => p.expires_at = 201, // same semantic policy, different signed metadata
            2 => a.signed_policy.signature[0] ^= 1,
            _ => a.signed_policy = signed(&p, 3),
        }
        denied(&envelope(&p, &a), VerificationError::PolicyPin);
    }
}

#[test]
fn unknown_missing_duplicate_fields_and_noncanonical_bytes_are_rejected() {
    let (p, a) = documents();
    let original = envelope(&p, &a);
    let mut trailing = original.clone();
    trailing.push(b'\n');
    denied(&trailing, VerificationError::Encoding);
    denied(
        &serde_json::to_vec_pretty(&serde_json::from_slice::<Envelope>(&original).unwrap())
            .unwrap(),
        VerificationError::Encoding,
    );
    denied(
        br#"{"policy":{},"policy":{},"approvals":{}}"#,
        VerificationError::Encoding,
    );
    for role in [1, 2] {
        let payload = if role == 1 {
            serde_json::to_string(&p).unwrap()
        } else {
            serde_json::to_string(&a).unwrap()
        };
        for raw in [
            payload.replacen('{', "{\"unknown\":1,", 1),
            payload.replacen('{', "{\"version\":1,", 1),
            payload.replace("\"version\":1,", ""),
            payload.replace("\"version\":1,", "\"version\":1.0,"),
            payload.replace("fiction-device", r"fiction-\u0064evice"),
            format!("{payload}\n"),
            // Object reordering is noncanonical even with a valid signature.
            serde_json::to_string(&serde_json::from_str::<Value>(&payload).unwrap()).unwrap(),
        ] {
            let mut e: Envelope = serde_json::from_slice(&original).unwrap();
            if role == 1 {
                e.policy = signed_raw(raw, 1);
            } else {
                e.approvals = signed_raw(raw, 2);
            }
            denied(
                &serde_json::to_vec(&e).unwrap(),
                VerificationError::Encoding,
            );
        }
    }
}

#[test]
fn nested_duplicate_or_unknown_keys_cannot_be_hidden_by_json_normalization() {
    let (p, a) = documents();
    for role in [1, 2] {
        let payload = if role == 1 {
            serde_json::to_string(&p).unwrap()
        } else {
            serde_json::to_string(&a).unwrap()
        };
        let marker = if role == 1 {
            "\"profiles\":[{"
        } else {
            "\"mappings\":[{"
        };
        for insertion in [
            "\"unknown\":0,",
            if role == 1 {
                "\"id\":\"a\","
            } else {
                "\"uid\":1001,"
            },
        ] {
            let mut e: Envelope = serde_json::from_slice(&envelope(&p, &a)).unwrap();
            let raw = payload.replacen(marker, &format!("{marker}{insertion}"), 1);
            if role == 1 {
                e.policy = signed_raw(raw, 1);
            } else {
                e.approvals = signed_raw(raw, 2);
            }
            denied(
                &serde_json::to_vec(&e).unwrap(),
                VerificationError::Encoding,
            );
        }
    }
}

#[test]
fn bounded_input_rejects_truncation_invalid_utf8_and_trailing_documents() {
    denied(&vec![b' '; MAX_BYTES + 1], VerificationError::Size);
    let (p, a) = documents();
    let bytes = envelope(&p, &a);
    for raw in [
        vec![],
        vec![255],
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.as_slice(), b"{}"].concat(),
    ] {
        denied(&raw, VerificationError::Encoding);
    }
}

#[test]
fn co_restored_valid_old_signed_snapshot_still_has_no_access_without_independent_anchor() {
    let (old_p, old_a) = documents();
    let old = envelope(&old_p, &old_a);
    let (mut newer_p, mut newer_a) = documents();
    newer_p.policy.revision += 1;
    newer_p.policy.profiles[0].revision += 1;
    newer_p.policy.profiles[0].paused = false;
    newer_a.revision += 1;
    newer_a.policy_revision += 1;
    newer_a.mappings[0].profile_revision += 1;
    newer_a.signed_policy = signed(&newer_p, 1);
    let instance = verifier();
    let newer = instance
        .verify_structure(
            &envelope(&newer_p, &newer_a),
            ClockAssessment::Known { unix_seconds: 150 },
        )
        .ok()
        .unwrap();
    assert!(!newer.access_granted());
    // Both authorities' old bytes restored together, still within their windows.
    // Neither the same instance nor a restart can establish monotonic freshness.
    for v in [instance, verifier()] {
        let restored = v
            .verify_structure(&old, ClockAssessment::Known { unix_seconds: 150 })
            .ok()
            .unwrap();
        assert_eq!(restored.policy().revision, 7);
        assert!(!restored.access_granted());
        assert_eq!(
            restored.access_blocker(),
            AccessBlocker::ProtectedFreshnessAnchorAndLocalAccountRequired
        );
    }
}
