//! The design predicts exactly which failures Ropework survives. These tests hold it to that.

use ropework_lab::Algorithm::{self, *};
use ropework_lab::{Outcome, Referee, groups};

fn referee() -> Referee {
    Referee::new(b"pay Ana 100 euros on Friday").unwrap()
}

fn fatal(size: usize) -> (usize, Vec<Vec<Algorithm>>) {
    let (referee, groups) = (referee(), groups(size));
    let total = groups.len();
    (
        total,
        groups
            .into_iter()
            .filter(|g| !referee.judge(g).protected())
            .collect(),
    )
}

#[test]
fn survives_with_nothing_broken() {
    assert!(referee().judge(&[]).protected());
}

#[test]
fn survives_any_one_algorithm_breaking() {
    assert_eq!(fatal(1), (7, vec![]));
}

#[test]
fn survives_18_of_21_pairs() {
    let expected = vec![vec![Aes, ChaCha20], vec![Rsa, Sha3], vec![Sha2, Sha3]];
    assert_eq!(fatal(2), (21, expected));
}

#[test]
fn survives_19_of_35_triples() {
    let (total, fatal) = fatal(3);
    assert_eq!((total, total - fatal.len()), (35, 19));
}

/// Proves the attacker is able to win, so "protected" means something.
#[test]
fn the_attacker_wins_when_everything_is_broken() {
    assert_eq!(
        referee().judge(&Algorithm::ALL),
        Outcome {
            read: true,
            forged: true
        }
    );
    assert_eq!(
        referee().judge(&[MlKem, Hqc, Rsa]),
        Outcome {
            read: true,
            forged: true
        }
    );
    assert_eq!(
        referee().judge(&[Aes, ChaCha20]),
        Outcome {
            read: true,
            forged: false
        }
    );
}
