//! The "break it" lab: sabotages Ropework's algorithms and checks whether a file stays safe.
//!
//! A referee encrypts a file with the real Ropework library. For each broken algorithm, it
//! hands the attacker everything that algorithm was protecting. The attacker then tries to
//! read the file, and to change it without being noticed.
//!
//! Nothing here is used by the real `ropework` command.
#![forbid(unsafe_code)]

mod attacker;
mod crypto;
mod referee;

use clap::ValueEnum;
pub use referee::{LARGEST, Referee, SMALLEST};

/// The seven algorithms that can be broken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Algorithm {
    MlKem,
    Hqc,
    Rsa,
    Aes,
    #[value(name = "chacha20")]
    ChaCha20,
    #[value(name = "sha-2")]
    Sha2,
    #[value(name = "sha-3")]
    Sha3,
}

impl Algorithm {
    pub const ALL: [Self; 7] = [
        Self::MlKem,
        Self::Hqc,
        Self::Rsa,
        Self::Aes,
        Self::ChaCha20,
        Self::Sha2,
        Self::Sha3,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::MlKem => "ML-KEM",
            Self::Hqc => "HQC",
            Self::Rsa => "RSA",
            Self::Aes => "AES-256",
            Self::ChaCha20 => "ChaCha20",
            Self::Sha2 => "SHA-2",
            Self::Sha3 => "SHA-3",
        }
    }
}

/// What the attacker managed to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Recovered the original contents.
    pub read: bool,
    /// Changed the file, and Ropework accepted the change.
    pub forged: bool,
}

impl Outcome {
    pub fn protected(self) -> bool {
        !self.read && !self.forged
    }
}

/// Every group of `size` different algorithms.
pub fn groups(size: usize) -> Vec<Vec<Algorithm>> {
    (0_u32..1 << Algorithm::ALL.len())
        .filter(|bits| bits.count_ones() as usize == size)
        .map(|bits| {
            let chosen = Algorithm::ALL
                .iter()
                .enumerate()
                .filter(|(i, _)| bits >> i & 1 == 1);
            chosen.map(|(_, algorithm)| *algorithm).collect()
        })
        .collect()
}
