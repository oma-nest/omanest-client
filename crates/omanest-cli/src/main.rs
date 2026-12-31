use omanest_agent::{Store, SyncError};
use omanest_api::Hub;
use std::{
    env,
    io::{self, BufRead, IsTerminal, Read},
    path::PathBuf,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn watch(seconds: u64) -> Result<(), String> {
    if !(1..=3600).contains(&seconds) {
        return Err("Interval must be 1–3600 seconds".into());
    }
    let store = open()?;
    let mut last = None;
    let mut delay = seconds;
    println!("Watching • preview only • no enforcement or applied acknowledgements");
    loop {
        match store.sync() {
            Ok(rev) => {
                if last != Some(rev) {
                    println!("Revision {rev} downloaded");
                    last = Some(rev);
                }
                delay = seconds;
            }
            Err(e @ (SyncError::Offline | SyncError::Rejected)) => {
                last = None;
                delay = (delay * 2).min(seconds.max(60));
                eprintln!("{e}; retry in {delay}s");
            }
            Err(e) => return Err(e.to_string()),
        }
        thread::sleep(Duration::from_secs(delay));
    }
}

fn open() -> Result<Store, String> {
    let path = env::var_os("OMANEST_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .or_else(|| env::var_os("HOME").map(|v| PathBuf::from(v).join(".local/state")))
                .map(|d| d.join("omanest"))
        })
        .ok_or("No local state path available")?;
    Store::open(path).map_err(|e| e.to_string())
}
fn invitation() -> Result<String, String> {
    let input = if io::stdin().is_terminal() {
        rpassword::prompt_password("One-time invitation: ")
    } else {
        let mut text = String::new();
        io::stdin()
            .lock()
            .take(128)
            .read_line(&mut text)
            .map(|_| text)
    }
    .map_err(|_| "Could not read invitation")?;
    Ok(input.trim().into())
}
fn enroll(port: u16) -> Result<(), String> {
    let db = open()?;
    let revision = db.enroll(port, &invitation()?).map_err(|e| e.to_string())?;
    println!("Enrolled • Revision {revision} downloaded • preview only, not enforced");
    Ok(())
}
fn account_preview() -> Result<(), String> {
    println!("PREVIEW NOT ENFORCED • unsigned online selection; no access granted");
    let p = open()?.account_preview().map_err(|e| e.to_string())?;
    let flag = if p.paused { "paused" } else { "active" };
    println!(
        "{} • {} • {} min/day • {flag} (requested)",
        p.name, p.layout, p.daily_minutes
    );
    println!(
        "  Apps: {:?}\n  Sites: {:?}",
        p.allowed_apps, p.allowed_hosts
    );
    Ok(())
}
fn show(cmd: &str) -> Result<(), String> {
    let state = open()?.load().map_err(|e| e.to_string())?;
    if cmd == "doctor" {
        let port = state.as_ref().map_or(8787, |s| s.port);
        println!("Local storage accessible. Checking loopback port {port}.");
        if !Hub::new(port).healthy() {
            return Err("Hub unavailable".into());
        }
        println!("Hub healthy (health only, not device authentication)");
    }
    println!("OmaNest • preview only • no enforcement");
    let Some(s) = state else {
        if cmd == "profiles" {
            return Err("Not enrolled".into());
        }
        println!("Not enrolled");
        return Ok(());
    };
    println!("Local enrollment: http://127.0.0.1:{}", s.port);
    let Some(policy) = s.policy else {
        return Err("No cached policy. Run omanest sync.".into());
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let age = now
        .checked_sub(s.last_sync)
        .map_or_else(|| "unknown (check clock)".into(), |v| format!("{v}s ago"));
    println!(
        "Cached: Revision {} • {} profiles • last successful sync {age}",
        policy.revision,
        policy.profiles.len()
    );
    if cmd == "profiles" {
        for p in policy.profiles {
            let flag = if p.paused { "paused" } else { "active" };
            println!(
                "{} • {} • {} min/day • {flag} (requested)",
                p.name, p.layout, p.daily_minutes
            );
            println!(
                "  Apps: {:?}\n  Sites: {:?}",
                p.allowed_apps, p.allowed_hosts
            );
        }
    }
    Ok(())
}
const HELP: &str = "OmaNest • local preview (no enforcement)
  omanest enroll [--port PORT]  Pair via hidden prompt or stdin; default port 8787
  omanest sync                  Fetch the latest assigned rules once
  omanest sync-website-mode     Fetch once with explicit approved-only negotiation
  omanest watch [SECONDS]       Poll in the foreground (default 15, minimum 1)
  omanest status                Show local enrollment and cache status
  omanest profiles              List downloaded rules, even offline
  omanest account-preview       Select online rules for the effective UID; NOT ENFORCED
  omanest doctor                Check local storage and Hub health
  omanest version               Print the version";
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::ExitCode::FAILURE
        }
    }
}
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let words: Vec<_> = args.iter().map(|s| s.to_str().unwrap_or("")).collect();
    match words.as_slice() {
        [] | ["help" | "--help" | "-h"] => println!("{HELP}"),
        ["version" | "--version"] => println!("omanest {} (preview)", env!("CARGO_PKG_VERSION")),
        ["enroll"] => return enroll(8787),
        ["enroll", "--port", p] => {
            return enroll(p.parse().ok().filter(|v| *v > 0).ok_or("Invalid port")?);
        }
        [cmd @ ("status" | "doctor" | "profiles")] => return show(cmd),
        ["account-preview"] => return account_preview(),
        ["sync"] => {
            let rev = open()?.sync().map_err(|e| e.to_string())?;
            println!("Revision {rev} downloaded • preview only, not enforced");
        }
        ["sync-website-mode"] => {
            let rev = open()?.sync_website_mode().map_err(|e| e.to_string())?;
            println!(
                "Revision {rev} downloaded • approved-only website rules • preview only, not enforced"
            );
        }
        ["watch"] => return watch(15),
        ["watch", value] => return watch(value.parse().map_err(|_| "Invalid interval")?),
        _ => return Err(HELP.into()),
    }
    Ok(())
}
