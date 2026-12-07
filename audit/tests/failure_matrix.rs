//! Phase 7: reproduce the published survival matrix with the project's own lab, then ask
//! the questions it doesn't: every triple, every pair after RSA falls, and failures that
//! come together because algorithms share an assumption.
//!
//! This uses `ropework_lab::Referee`, i.e. the project's own model of "broken" (a broken
//! algorithm hands over everything it protects, and a broken hash breaks the algorithms
//! that use it). The model itself is challenged in SECURITY_AUDIT_REPORT.md; here it is
//! only applied to more cases. Run with --nocapture for the tables.

use std::sync::LazyLock;

use ropework_core::SecretKey;
use ropework_lab::Algorithm::{self, *};
use ropework_lab::{Referee, groups};

static REFEREE: LazyLock<Referee> = LazyLock::new(|| {
    Referee::new(SecretKey::generate().unwrap(), b"pay Ana 100 euros on Friday, signed Ben").unwrap()
});

fn wins(broken: &[Algorithm]) -> [bool; 3] {
    let o = REFEREE.judge(broken);
    [o.read, o.changed, o.faked]
}

fn fatal_among(base: &[Algorithm], size: usize) -> (usize, Vec<(Vec<Algorithm>, [bool; 3])>) {
    let candidates: Vec<Vec<Algorithm>> = groups(size)
        .into_iter()
        .filter(|g| g.iter().all(|a| !base.contains(a)))
        .collect();
    let total = candidates.len();
    let fatal = candidates
        .into_iter()
        .filter_map(|g| {
            let w = wins(&[base, &g].concat());
            w.iter().any(|&x| x).then_some((g, w))
        })
        .collect();
    (total, fatal)
}

fn show(title: &str, total: usize, fatal: &[(Vec<Algorithm>, [bool; 3])]) {
    println!("{title}: {} of {total} survived", total - fatal.len());
    for (g, [r, c, f]) in fatal {
        let names: Vec<_> = g.iter().map(|a| a.name()).collect();
        let what: Vec<&str> = [(r, "read"), (c, "change"), (f, "fake sender")]
            .iter()
            .filter(|(w, _)| **w)
            .map(|(_, s)| *s)
            .collect();
        println!("    {:<36} {}", names.join(" + "), what.join(", "));
    }
}

#[test]
fn published_claims_reproduce_in_the_projects_model() {
    assert_eq!(fatal_among(&[], 1).1.len(), 0, "10 of 10 singles");
    assert_eq!(fatal_among(&[Rsa], 1).1.len(), 0, "9 of 9 after RSA");
    let (total, fatal) = fatal_among(&[], 2);
    assert_eq!((total, fatal.len()), (45, 5), "40 of 45 pairs");
}

#[test]
fn what_the_matrix_does_not_say() {
    let (t, f) = fatal_among(&[], 2);
    show("Pairs", t, &f);

    let (t, f) = fatal_among(&[], 3);
    show("Triples", t, &f);
    let triples_fatal = f.len();

    // After a quantum computer breaks RSA: every pair of the other nine.
    let (t, f) = fatal_among(&[Rsa], 2);
    show("RSA broken, then any pair of the other nine", t, &f);
    let after_rsa_pairs_fatal = f.len();

    // Shared assumptions. A module-lattice advance (MLWE/MSIS) is one event that breaks
    // ML-KEM and ML-DSA; a general lattice advance also breaks NTRU Prime.
    let lattice = [MlKem, MlDsa, Ntru];
    let (t, f) = fatal_among(&lattice, 1);
    show("Lattice event (ML-KEM, ML-DSA, NTRU Prime), then any one more", t, &f);
    let after_lattice = f.len();

    let pq = [Rsa, MlKem, MlDsa, Ntru];
    let (t, f) = fatal_among(&pq, 1);
    show("Quantum computer (RSA) and lattice event, then any one more", t, &f);
    let after_pq = f.len();

    // The table counts 10 algorithms. A SHA-3 break is "one" failure but takes out four
    // of them at once (SHA-3, ML-KEM, HQC, ML-DSA).
    assert_eq!(wins(&[Sha3, Rsa, Ntru]), [true, true, false]);
    assert_eq!(wins(&[Sha3, Rsa]), [false, false, false]);

    println!(
        "\nSummary: {triples_fatal} fatal triples of 120; {after_rsa_pairs_fatal} fatal pairs of 36 \
         after RSA; {after_lattice} of 7 single failures fatal after a lattice event; \
         {after_pq} of 6 after RSA and a lattice event."
    );
    assert!(after_rsa_pairs_fatal > 5, "after RSA, more pairs are fatal than before");
    assert!(after_pq >= 3);
}
