fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let words: Vec<_> = args.iter().map(String::as_str).collect();
        let result = match words.as_slice() {
            ["serve", "--test-only"] => omanest_boundary_probe::linux::serve(),
            ["client", "--test-only"] => omanest_boundary_probe::linux::client(),
            _ => Err(std::io::Error::other("explicit test-only command required")),
        };
        if result.is_ok() {
            return std::process::ExitCode::SUCCESS;
        }
    }
    eprintln!("TEST ONLY probe unavailable or denied; no access granted");
    std::process::ExitCode::FAILURE
}
