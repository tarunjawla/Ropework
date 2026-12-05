//! The `ropework-lab` command.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use ropework_core::SecretKey;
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
    let referee = Referee::new(SecretKey::generate()?, &data)?;

    if !cli.broken.is_empty() {
        show(&cli.broken, &referee.judge(&cli.broken));
        return Ok(());
    }
    for (size, title) in [(1, "One algorithm broken"), (2, "Two algorithms broken")] {
        println!("{title}");
        let groups = groups(size);
        let mut survived = 0;
        for group in &groups {
            let outcome = referee.judge(group);
            survived += usize::from(outcome.protected());
            show(group, &outcome);
        }
        println!("  Survived {survived} of {}\n", groups.len());
    }
    Ok(())
}

fn show(broken: &[Algorithm], outcome: &Outcome) {
    let names: Vec<_> = broken.iter().map(|a| a.name()).collect();
    let wins = [
        (outcome.read, "read the file"),
        (outcome.changed, "changed it unnoticed"),
        (outcome.faked, "faked the sender"),
    ];
    let wins: Vec<_> = wins
        .iter()
        .filter(|(won, _)| *won)
        .map(|(_, what)| *what)
        .collect();
    let result = match wins.is_empty() {
        true => "protected".to_string(),
        false => format!("BROKEN: the attacker {}", wins.join(", ")),
    };
    println!("  {:<24} {result}", names.join(" + "));
}
