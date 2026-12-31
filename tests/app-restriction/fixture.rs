//! Fizzy #242 disposable native fixture. Never built into the Cargo workspace.
//! Prints a fictional marker, or starts one harness-supplied child and waits.
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if cfg!(drawing) && args.len() == 2 && args[0] == "--launch" {
        return match Command::new(&args[1]).status() {
            Ok(status) if status.success() => ExitCode::SUCCESS,
            _ => ExitCode::FAILURE,
        };
    }
    println!(
        "{}",
        if cfg!(drawing) {
            "FICTION_DRAWING_EXECUTED"
        } else {
            "FICTION_GAME_EXECUTED"
        }
    );
    ExitCode::SUCCESS
}
