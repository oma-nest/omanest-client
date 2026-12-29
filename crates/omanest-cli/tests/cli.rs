use std::process::Command;

#[test]
fn preview_cli_has_no_secret_arguments() {
    let run = |arg: &str| {
        Command::new(env!("CARGO_BIN_EXE_omanest"))
            .arg(arg)
            .output()
            .unwrap()
    };
    let ver = run("version");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains(env!("CARGO_PKG_VERSION")));
    let usage = String::from_utf8(run("--help").stdout).unwrap();
    for cmd in [
        "status", "profiles", "sync", "watch", "enroll", "doctor", "preview",
    ] {
        assert!(usage.contains(cmd))
    }
    let out = run("mistyped-secret");
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("mistyped-secret"));
}

#[test]
fn account_preview_is_explicit_and_has_no_caller_identity_argument() {
    let binary = env!("CARGO_BIN_EXE_omanest");
    let help = Command::new(binary).arg("help").output().unwrap();
    assert!(String::from_utf8_lossy(&help.stdout).contains("account-preview"));
    let directory = std::env::temp_dir().join(format!("omanest-cli-test-{}", std::process::id()));
    let out = Command::new(binary)
        .arg("account-preview")
        .env("OMANEST_STATE_DIR", &directory)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("PREVIEW NOT ENFORCED"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Not enrolled"));
    for args in [
        vec!["--uid", "1001"],
        vec!["1001"],
        vec!["--user", "fiction-a"],
    ] {
        let out = Command::new(binary)
            .arg("account-preview")
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
    std::fs::remove_dir(directory).unwrap();
}
