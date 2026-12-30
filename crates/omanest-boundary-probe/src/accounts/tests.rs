use super::*;
use serde_json::{Value, json};

const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nfiction-a:x:1001:2400::/home/fiction-a:/bin/sh\nfiction-b:x:1002:2400::/home/fiction-b:/bin/sh\n";
const GROUPS: &str = "root:x:0:\nprobe:x:2400:\nsudo:x:27:\n";

fn documents() -> (Value, Value) {
    let accounts: Vec<_> = [(1001, "a"), (1002, "b")]
        .iter()
        .map(|(uid, name)| {
            json!({"uid":uid,"gid":2400,"name":format!("fiction-{name}"),
            "home":format!("/home/fiction-{name}"),"generation":format!("{uid:032x}")})
        })
        .collect();
    (
        json!({"version":1,"test_only":true,"accounts":accounts}),
        json!({"version":1,"external_generation":true,"accounts":accounts.iter().map(|a|
         json!({"pin":a,"active":true,"non_admin":true})).collect::<Vec<_>>()}),
    )
}
fn check(pins: &Value, current: &Value, passwd: &str, groups: &str) -> bool {
    matches(
        &serde_json::to_vec(pins).unwrap(),
        &serde_json::to_vec(current).unwrap(),
        passwd,
        groups,
        &[1001, 1002],
    )
}

#[test]
fn exact_accounts_require_external_generation_and_complete_current_set() {
    let (pins, current) = documents();
    assert!(check(&pins, &current, PASSWD, GROUPS));
    for case in 0..13 {
        let (mut p, mut c) = documents();
        match case {
            0 => c["accounts"][0]["pin"]["generation"] = json!("00000000000000000000000000001003"),
            1 => c["accounts"][1]["active"] = json!(false),
            2 => c["accounts"][1]["non_admin"] = json!(false),
            3 => c["external_generation"] = json!(false),
            4 => c["accounts"] = json!([]),
            5 => p["accounts"][0]["uid"] = json!(0),
            6 => p["accounts"][1] = p["accounts"][0].clone(),
            7 => c["accounts"][1] = c["accounts"][0].clone(),
            8 => p["accounts"][0]
                .as_object_mut()
                .unwrap()
                .remove("generation")
                .map(|_| ())
                .unwrap(),
            9 => {
                p["accounts"][0]["generation"] = json!("");
                c["accounts"][0]["pin"] = p["accounts"][0].clone();
            }
            10 => p["test_only"] = json!(false),
            11 => p["unknown"] = json!(true),
            _ => c["version"] = json!(2),
        }
        assert!(!check(&p, &c, PASSWD, GROUPS), "case {case}");
    }
}

#[test]
fn passwd_missing_reused_renamed_home_changed_or_ambiguous_accounts_deny() {
    let (pins, current) = documents();
    for passwd in [
        PASSWD.replace("fiction-a", "replacement"),
        PASSWD.replace("1001:2400", "1003:2400"),
        PASSWD.replace("/home/fiction-a", "/home/replacement"),
        PASSWD.replace("1001:2400", "1001:0"),
        PASSWD.replace("fiction-a:x:1001:2400::/home/fiction-a:/bin/sh\n", ""),
        format!("{PASSWD}alias:x:1001:2400::/home/alias:/bin/sh\n"),
        format!("{PASSWD}fiction-a:x:1003:2400::/home/alias:/bin/sh\n"),
        format!("{PASSWD}malformed\n"),
    ] {
        assert!(!check(&pins, &current, &passwd, GROUPS));
    }
}

#[test]
fn inactive_admin_membership_and_unknown_groups_deny() {
    let (pins, current) = documents();
    for groups in [
        GROUPS.replace("sudo:x:27:", "sudo:x:27:fiction-a"),
        format!("{GROUPS}custom-admin:x:800:fiction-b\n"),
        GROUPS.replace("probe:x:2400:", "sudo:x:2400:"),
        GROUPS.replace("probe:x:2400:\n", ""),
        format!("{GROUPS}alias:x:2400:\n"),
        format!("{GROUPS}malformed\n"),
    ] {
        assert!(!check(&pins, &current, PASSWD, &groups));
    }
}

#[test]
fn identical_passwd_recreation_is_not_proof_of_account_incarnation() {
    let (pins, mut current) = documents();
    // Linux records can be byte-identical after delete/recreate. Only the
    // required external lifecycle authority can distinguish this history.
    assert!(check(&pins, &current, PASSWD, GROUPS));
    current["accounts"][0]["pin"]["generation"] = json!("00000000000000000000000000009999");
    assert!(!check(&pins, &current, PASSWD, GROUPS));
    assert!(!matches(
        &serde_json::to_vec(&pins).unwrap(),
        b"{}",
        PASSWD,
        GROUPS,
        &[1001, 1002]
    ));
}

#[test]
fn refreshing_account_pins_cannot_refresh_an_old_process_fixture() {
    let f: crate::Fixture = serde_json::from_value(crate::tests::fixture()).unwrap();
    let (mut pins, _) = documents();
    for (pin, mapping) in pins["accounts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(&f.mappings)
    {
        pin["generation"] = json!(mapping.account_generation);
    }
    assert!(mapping_matches(
        &serde_json::to_vec(&pins).unwrap(),
        &f.mappings
    ));
    pins["accounts"][0]["generation"] = json!("c".repeat(32));
    assert!(!mapping_matches(
        &serde_json::to_vec(&pins).unwrap(),
        &f.mappings
    ));
}
