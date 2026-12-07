//! Refuses public keys whose key-sharing parts are degenerate: keys for which anyone who
//! sees a file, not only the key's owner, can recover that part's shared secret (security
//! audit finding RW-AUDIT-05).
//!
//! A real key looks random, so these checks never refuse one; the chance is below 2^-60
//! for each. They are not a proof that a key is good: only its owner knows whether it was
//! made properly, and a dishonest key generator can always make a key that looks random
//! and still leaks. They stop keys that are broken in ways anyone can see and exploit.

use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Limb, NonZero, Odd, U3072};

/// ML-KEM-1024: the public key is t, four polynomials of 256 coefficients mod q = 3329
/// packed 12 bits each, then a 32-byte seed. For a real key t is uniform mod q, and among
/// 1024 coefficients no value appears more than 16 times (probability below 2^-60). A t
/// of zeros, of one repeated value, or with few non-zero coefficients sends the shared
/// secret almost in the clear.
pub(crate) fn ml_kem_is_sound(public: &[u8]) -> bool {
    const MAX_REPEATS: u16 = 16;
    let mut counts = [0u16; 4096];
    for packed in public[..1536].as_chunks::<3>().0 {
        let first = u16::from(packed[0]) | (u16::from(packed[1] & 0x0f) << 8);
        let second = u16::from(packed[1] >> 4) | (u16::from(packed[2]) << 4);
        for coefficient in [first, second] {
            counts[usize::from(coefficient)] += 1;
        }
    }
    counts.iter().all(|&count| count <= MAX_REPEATS)
}

/// HQC-256: the public key is a 32-byte seed, then s, a vector of n = 57 637 bits. For a
/// real key, s looks random: about n/2 bits are set, give or take a few hundred. An s with
/// few bits set (such as zero), or almost all of them, leaves the encrypted message's
/// codeword with an error anyone can remove.
pub(crate) fn hqc_is_sound(public: &[u8]) -> bool {
    const N: u32 = 57_637;
    let set: u32 = public[32..].iter().map(|byte| byte.count_ones()).sum();
    (N / 4..=3 * N / 4).contains(&set)
}

/// RSA-3072 with e = 65537: the modulus must be odd, exactly 3072 bits, have no prime
/// factor below 50 000, and be neither a prime nor a square. A prime or a square modulus
/// lets anyone compute the private exponent; a small factor makes it easy to factor.
///
/// A modulus with a larger but still findable factor (say 100 bits) is not caught; nor is a
/// higher power of a prime. Finding those takes far more work than checking a key should.
pub(crate) fn rsa_is_sound(modulus: &[u8]) -> bool {
    if modulus.len() != 384 || modulus[0] < 0x80 {
        return false;
    }
    let n = U3072::from_be_slice(modulus);
    let Some(odd) = Odd::new(n).into_option() else {
        return false;
    };
    let has_small_factor = small_primes(50_000)
        .into_iter()
        .any(|p| n.rem_limb(NonZero::<Limb>::new_unwrap(Limb::from(p))) == Limb::ZERO);
    if has_small_factor {
        return false;
    }
    // Fermat's test with base 2: a prime always gives 1, a real RSA modulus essentially
    // never does.
    let params = FixedMontyParams::new_vartime(odd);
    let two = FixedMontyForm::new(&U3072::from_u8(2), &params);
    let looks_prime = two.pow_vartime(&n.wrapping_sub(&U3072::ONE)).retrieve() == U3072::ONE;
    let root = n.floor_sqrt_vartime();
    let is_square = root.wrapping_mul(&root) == n;
    !looks_prime && !is_square
}

/// The primes below `limit`, by the sieve of Eratosthenes.
fn small_primes(limit: u32) -> Vec<u32> {
    let mut composite = vec![false; limit as usize];
    let mut primes = Vec::new();
    for i in 2..limit {
        if !composite[i as usize] {
            primes.push(i);
            (i * i..limit)
                .step_by(i as usize)
                .for_each(|j| composite[j as usize] = true);
        }
    }
    primes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sieve_finds_the_primes() {
        let primes = small_primes(50_000);
        assert_eq!(primes.len(), 5133);
        assert_eq!(&primes[..6], &[2, 3, 5, 7, 11, 13]);
        assert_eq!(primes.last(), Some(&49_999));
    }
}
