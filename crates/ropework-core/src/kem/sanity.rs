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

/// Streamlined NTRU Prime sntrup1277: the public key is h, p = 1277 coefficients mod
/// q = 7879, packed by the specification's Encode. For a real key h looks uniform mod q,
/// and among its 1277 coefficients no value appears more than 13 times (probability below
/// 2^-60; real keys have 3 or 4 at most). An h with few non-zero coefficients, or one that
/// takes only a few values, such as a small constant, can let anyone recover the random
/// r, and so the shared secret, from the ciphertext Round(hr).
pub(crate) fn ntru_is_sound(public: &[u8]) -> bool {
    const P: usize = 1277;
    const Q: u32 = 7879;
    const MAX_REPEATS: u16 = 13;
    let mut counts = vec![0u16; Q as usize];
    for coefficient in decode(public, &[Q; P]) {
        counts[coefficient as usize] += 1;
    }
    counts.iter().all(|&count| count <= MAX_REPEATS)
}

/// The NTRU Prime specification's Decode (round 3, section 3.5): the values, each below its
/// modulus, that `data` encodes. Every input decodes to something; bytes past the end read
/// as zero.
fn decode(data: &[u8], moduli: &[u32]) -> Vec<u32> {
    match moduli {
        [] => Vec::new(),
        [m] => {
            let m = u64::from(*m);
            let r = data
                .iter()
                .rev()
                .fold(0, |r, &byte| (r * 256 + u64::from(byte)) % m);
            vec![u32::try_from(r).unwrap_or(0)]
        }
        _ => {
            let (pairs, odd) = moduli.as_chunks::<2>();
            let odd = odd.first().copied();
            let (mut k, mut bottom, mut moduli2) = (0, Vec::new(), Vec::new());
            for &[low, high] in pairs {
                let (mut m, mut r, mut t) = (u64::from(low) * u64::from(high), 0, 1);
                while m >= 16384 {
                    r += u64::from(data.get(k).copied().unwrap_or(0)) * t;
                    (t, k, m) = (t * 256, k + 1, m.div_ceil(256));
                }
                bottom.push((r, t));
                moduli2.push(u32::try_from(m).unwrap_or(0));
            }
            moduli2.extend(odd);
            let top = decode(data.get(k..).unwrap_or_default(), &moduli2);
            let mut out = Vec::with_capacity(moduli.len());
            for (([low, high], (r, t)), above) in pairs.iter().zip(bottom).zip(&top) {
                let r = r + t * u64::from(*above);
                let (low, high) = (u64::from(*low), u64::from(*high));
                out.push(u32::try_from(r % low).unwrap_or(0));
                out.push(u32::try_from(r / low % high).unwrap_or(0));
            }
            if odd.is_some() {
                out.extend(top.last());
            }
            out
        }
    }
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
    use sha2::{Digest, Sha256};

    use super::*;

    const P: usize = 1277;
    const Q: u32 = 7879;
    const Q12: i64 = (Q as i64 - 1) / 2;

    /// The specification's Encode, the inverse of `decode`.
    fn encode(values: &[u32], moduli: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        if let [m] = moduli {
            let (mut r, mut m) = (values[0], *m);
            while m > 1 {
                out.push((r % 256) as u8);
                (r, m) = (r / 256, m.div_ceil(256));
            }
            return out;
        }
        let (mut values2, mut moduli2) = (Vec::new(), Vec::new());
        for (v, m) in values
            .as_chunks::<2>()
            .0
            .iter()
            .zip(moduli.as_chunks::<2>().0)
        {
            let (mut r, mut m) = (
                u64::from(v[0]) + u64::from(m[0]) * u64::from(v[1]),
                u64::from(m[0]) * u64::from(m[1]),
            );
            while m >= 16384 {
                out.push((r % 256) as u8);
                (r, m) = (r / 256, m.div_ceil(256));
            }
            values2.push(r as u32);
            moduli2.push(m as u32);
        }
        if moduli.len() % 2 == 1 {
            values2.extend(values.last());
            moduli2.extend(moduli.last());
        }
        if !moduli.is_empty() {
            out.extend(encode(&values2, &moduli2));
        }
        out
    }

    /// The public key for h, with coefficients from -(q-1)/2 to (q-1)/2.
    fn public_key(h: &[i64]) -> Vec<u8> {
        let values: Vec<u32> = h.iter().map(|x| (x + Q12) as u32).collect();
        encode(&values, &[Q; P])
    }

    /// A deterministic stand-in for random numbers below `m`.
    fn numbers(m: u32) -> impl FnMut() -> u32 {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            ((state >> 33) % u64::from(m)) as u32
        }
    }

    #[test]
    fn decode_undoes_encode() {
        for m in [Q, Q.div_ceil(3), 2, 3, 16_383, 16_384, 65_536] {
            let mut next = numbers(m);
            for len in [1, 2, 3, 7, P] {
                let values: Vec<u32> = (0..len).map(|_| next()).collect();
                let moduli = vec![m; len];
                assert_eq!(
                    decode(&encode(&values, &moduli), &moduli),
                    values,
                    "m {m}, {len}"
                );
            }
        }
        // The sizes in the specification: a public key and a ciphertext.
        assert_eq!(encode(&[0; P], &[Q; P]).len(), 2067);
        assert_eq!(encode(&[0; P], &[Q.div_ceil(3); P]).len(), 1815);
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The public keys in `vectors/ntru-prime/sntrup1277.txt` decode to the same h as in
    /// `tools/check_ntru.py`, which was written separately from the specification: the
    /// SHA-256 of every coefficient, as two big-endian bytes, key after key.
    #[test]
    fn decode_matches_the_second_implementation() {
        let vectors = include_str!("../../../../vectors/ntru-prime/sntrup1277.txt");
        let mut digest = Sha256::new();
        let mut keys = 0;
        for line in vectors
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let secret = line.split(' ').next().unwrap();
            let public = unhex(&secret[2 * 640..2 * (640 + 2067)]);
            for x in decode(&public, &[Q; P]) {
                digest.update((x as u16).to_be_bytes());
            }
            assert!(ntru_is_sound(&public));
            keys += 1;
        }
        assert_eq!(keys, 8);
        assert_eq!(
            crate::file::tests::hex(&digest.finalize()),
            "82c14136f54d89559d1b01f672184a4d25f8a963f05d491b8ab926bf17885fe0"
        );
    }

    #[test]
    fn degenerate_ntru_keys_are_refused() {
        let mut next = numbers(Q);
        let uniform: Vec<i64> = (0..P).map(|_| i64::from(next()) - Q12).collect();
        assert!(ntru_is_sound(&public_key(&uniform)));
        let mut small = numbers(3);
        let degenerate: [(&str, Vec<i64>); 5] = [
            ("zero", vec![0; P]),
            ("constant 2", vec![2; P]),
            (
                "2 x^5",
                (0..P).map(|i| if i == 5 { 2 } else { 0 }).collect(),
            ),
            ("small", (0..P).map(|_| i64::from(small()) - 1).collect()),
            ("14 repeats", {
                let mut h = uniform.clone();
                h[..14].fill(1234);
                h
            }),
        ];
        for (what, h) in degenerate {
            assert!(!ntru_is_sound(&public_key(&h)), "{what}");
        }
    }

    #[test]
    fn the_sieve_finds_the_primes() {
        let primes = small_primes(50_000);
        assert_eq!(primes.len(), 5133);
        assert_eq!(&primes[..6], &[2, 3, 5, 7, 11, 13]);
        assert_eq!(primes.last(), Some(&49_999));
    }
}
