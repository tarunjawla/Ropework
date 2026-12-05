//! The design predicts exactly which failures Ropework survives. These tests hold it to that.

use std::sync::LazyLock;

use ropework_core::SecretKey;
use ropework_lab::Algorithm::{self, *};
use ropework_lab::{Referee, groups};

static REFEREE: LazyLock<Referee> = LazyLock::new(|| {
    Referee::new(
        SecretKey::generate().unwrap(),
        b"pay Ana 100 euros on Friday",
    )
    .unwrap()
});

/// What the attacker can do: read the file, change it, and fake the sender.
fn wins(broken: &[Algorithm]) -> [bool; 3] {
    let outcome = REFEREE.judge(broken);
    [outcome.read, outcome.changed, outcome.faked]
}

fn fatal(always_broken: &[Algorithm], size: usize) -> Vec<Vec<Algorithm>> {
    let mut groups = groups(size);
    groups.retain(|group| !REFEREE.judge(&[always_broken, group].concat()).protected());
    groups
}

#[test]
fn survives_with_nothing_broken() {
    assert_eq!(wins(&[]), [false; 3]);
}

#[test]
fn survives_any_one_algorithm_breaking() {
    assert_eq!((groups(1).len(), fatal(&[], 1)), (10, vec![]));
}

#[test]
fn survives_any_one_more_after_quantum_computers_break_rsa() {
    assert_eq!(fatal(&[Rsa], 1), Vec::<Vec<Algorithm>>::new());
}

#[test]
fn survives_40_of_45_pairs() {
    assert_eq!(groups(2).len(), 45);
    let mut found = fatal(&[], 2);
    found.sort_by_key(|pair| format!("{pair:?}"));
    let expected = [
        [Aes, ChaCha20],
        [MlDsa, Sha2],
        [MlDsa, SlhDsa],
        [Sha2, Sha3],
        [SlhDsa, Sha3],
    ];
    assert_eq!(found, expected);
}

/// Proves the attacker is able to win each way, so "protected" means something.
#[test]
fn the_attacker_wins_when_a_whole_layer_is_broken() {
    assert_eq!(wins(&[MlKem, Hqc, Rsa, Ntru]), [true, true, false]);
    assert_eq!(wins(&[Aes, ChaCha20]), [true, false, false]);
    assert_eq!(wins(&[MlDsa, SlhDsa]), [false, false, true]);
    assert_eq!(wins(&[Sha2, Sha3]), [true, true, true]);
}
