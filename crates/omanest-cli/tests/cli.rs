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
