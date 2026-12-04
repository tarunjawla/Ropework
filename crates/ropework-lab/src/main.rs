//! The `ropework-lab` command.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use ropework_lab::{Algorithm, LARGEST, Outcome, Referee, SMALLEST, groups};

/// Break Ropework's algorithms on purpose, and see whether a file stays protected.
///
/// Your file isn't changed. The lab uses a copy of its first 64 KiB.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Any file of at least 16 bytes
    file: PathBuf,
    /// Break only these, such as: --break ml-kem --break rsa [default: every one, then every pair]
    #[arg(long = "break", value_name = "ALGORITHM")]
    broken: Vec<Algorithm>,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut data = std::fs::read(&cli.file)?;
    data.truncate(LARGEST);
    if data.len() < SMALLEST {
        return Err(format!("choose a file of at least {SMALLEST} bytes").into());
    }
    let referee = Referee::new(&data)?;

    if !cli.broken.is_empty() {
        show(&cli.broken, referee.judge(&cli.broken));
        return Ok(());
    }
    for (size, title) in [(1, "One algorithm broken"), (2, "Two algorithms broken")] {
        println!("{title}");
        let groups = groups(size);
        let mut survived = 0;
        for group in &groups {
            let outcome = referee.judge(group);
            survived += usize::from(outcome.protected());
            show(group, outcome);
        }
        println!("  Survived {survived} of {}\n", groups.len());
    }
    Ok(())
}

fn show(broken: &[Algorithm], outcome: Outcome) {
    let names = broken
        .iter()
        .map(|a| a.name())
        .collect::<Vec<_>>()
        .join(" + ");
    let result = match (outcome.read, outcome.forged) {
        (false, false) => "protected",
        (true, false) => "BROKEN: the attacker read the file",
        (false, true) => "BROKEN: the attacker changed the file unnoticed",
        (true, true) => "BROKEN: the attacker read the file and changed it unnoticed",
    };
    println!("  {names:<22} {result}");
}
