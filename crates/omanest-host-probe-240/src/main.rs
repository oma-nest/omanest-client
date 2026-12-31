//! Binary-only TEST-ONLY host experiment. No library runtime entry points.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod contract;
mod inspection;
#[cfg(all(test, unix))]
mod lifecycle_model;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(unix)]
mod nss;
#[cfg(unix)]
mod paths;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Serve,
    Client,
}
fn command(words: &[&str]) -> Option<Command> {
    match words {
        ["serve", "--test-only"] => Some(Command::Serve),
        ["client", "--test-only"] => Some(Command::Client),
        _ => None,
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let words: Vec<_> = args.iter().map(String::as_str).collect();
        let result = match command(&words) {
            Some(Command::Serve) => linux::serve(),
            Some(Command::Client) => linux::client(),
            _ => Err(std::io::Error::other("explicit test-only command required")),
        };
        if result.is_ok() {
            return std::process::ExitCode::SUCCESS;
        }
    }
    eprintln!("TEST ONLY host probe unavailable or denied; access_granted=false applied=false");
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_explicit_test_only_commands_parse() {
        assert_eq!(command(&["serve", "--test-only"]), Some(Command::Serve));
        assert_eq!(command(&["client", "--test-only"]), Some(Command::Client));
        for args in [
            vec![],
            vec!["serve"],
            vec!["client"],
            vec!["--test-only"],
            vec!["--test-only", "serve"],
            vec!["serve", "--test-only=true"],
            vec!["client", "--test-only", "extra"],
            vec!["setup", "--test-only"],
            vec!["cleanup", "--test-only"],
            vec!["recover", "--test-only"],
        ] {
            assert_eq!(command(&args), None, "{args:?}");
        }
    }
}
