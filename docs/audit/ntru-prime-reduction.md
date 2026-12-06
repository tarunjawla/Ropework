# Finding: sntrup-kem reduces mod q wrongly for sntrup1277

| | |
| --- | --- |
| Found | 2026-12-06, by `tools/check_ntru.py`, a second implementation of sntrup1277 |
| Library | `sntrup-kem` 0.1.0-rc.0 (RustCrypto), and its `master` branch on that date |
| Affects | sntrup1277, the parameter set Ropework uses. sntrup653 and sntrup857 also have wrong constants |
| Ropework files | Not affected while Ropework keeps this exact library version (it is pinned with `=`) |
| Status | Reported upstream on 2026-12-06 as [RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437). Still pinned |

## What is wrong

Streamlined NTRU Prime works with numbers mod q, written from -(q-1)/2 to (q-1)/2. For
sntrup1277, q = 7879, so that range is -3939 to 3939. The library reduces with two Barrett
steps (`src/rq/modq.rs`):

```rust
b -= q * ((barrett1 * b) >> 20);
b -= q * ((barrett2 * b + 134_217_728) >> 28);
```

The second step needs `barrett2` = round(2^28 / q). For q = 7879 that is 34070, but
`src/params.rs` has 34064. Because of this, any input that is -3939 mod q and small, such
as -3939 itself, comes out as **3940**, which is one more than the largest allowed value.
Other inputs reduce correctly.

A scan over every input the multiplication can produce, |x| <= p(q-1)/2 + 2q, gives these
counts of wrong results:

| Parameter set | q | `barrett2` in the library | round(2^28/q) | Wrong results |
| --- | --- | --- | --- | --- |
| sntrup653 | 4621 | 58084 | 58090 | 204, all large inputs |
| sntrup761 | 4591 | 58470 | 58470 | 0 |
| sntrup857 | 5167 | 51943 | 51952 | 532, all large inputs |
| sntrup953 | 6343 | 42319 | 42320 | 0 |
| sntrup1013 | 7177 | 37398 | 37402 | 0 in this range |
| sntrup1277 | 7879 | 34064 | 34070 | 1,280, including -3939 itself |

With round(2^28/q), all six give 0 wrong results over the same range.

## What it changes for sntrup1277

The last reduction in each polynomial multiplication sees small inputs. So every output
coefficient that should be -3939 comes out as 3940 instead. There are 1,277 coefficients,
each -3939 with probability about 1/7879, so this happens in about **15% of operations**.

- **Public keys.** If h = g/(3f) has a coefficient that should be -3939, the encoder is
  given 3940. It stores q in that slot, and the extra q is carried into a neighbouring
  coefficient. The published key is then h + x^k rather than h. In the test vectors this is
  line 6, where the coefficient is 552 and k = 553.
- **Ciphertexts.** If a coefficient of h·r should be -3939, rounding gives 3939 rather than
  -3939. The rounding error is still -1, 0 or 1, so the ciphertext still decrypts. But it is
  not the ciphertext the specification defines. This is line 1 of the test vectors.
- **Between implementations.** A decapsulator that follows the specification re-encrypts,
  gets the specified ciphertext, and sees that it differs. It then returns the
  implicit-rejection secret, so the two sides end up with different secrets. The same
  happens the other way round: the library rejects about 15% of correct ciphertexts from
  other implementations.
- **Security.** This is not a known weakness. The rounding error is still small, and the
  key is still a correct NTRU key for a slightly different h. However, the scheme's proof
  that decryption never fails assumes the published key is exactly g/(3f). For the affected
  keys there is an extra term 3f·x^k·r. It is far too small to matter in practice, but it is
  no longer covered by that proof.

## What it means for Ropework

- **Existing files open.** The sender and the receiver both use this library, so they agree
  with each other even where they disagree with the specification. Every Ropework test, the
  fuzzers and the break-it lab exercise this.
- **The NTRU Prime keys aren't used outside Ropework,** so there is nothing to interoperate
  with.
- **Upgrading the library is a trap.** A version with the bug fixed would reject the ~15% of
  stored NTRU Prime ciphertexts that the old version made differently. The file's key needs
  all four shared secrets, so those files would not open. `Cargo.toml` pins
  `=0.1.0-rc.0` for this reason, and `tests/ntru_prime.rs` fails with a pointer to this page
  if the library's output changes.
- **The plan for a fix.** Keep 0.1.0-rc.0 as a renamed dependency, used only to open files
  and keys made by Ropework 0.5 and earlier. Use the fixed library for a new file format
  version. Until then, the README's claim is narrowed to say that Ropework's NTRU Prime is
  the library's, and that it differs from the specification in this one way.

## How it was found, and how to check

There are no official test vectors for sntrup1277 that this library can be checked
against. So Ropework now makes its own:

- `crates/ropework-core/tests/ntru_prime.rs` makes 8 keys and ciphertexts with the library,
  using a predictable random generator, and checks them against
  `vectors/ntru-prime/sntrup1277.txt`.
- `tools/check_ntru.py` decapsulates each one with a Python implementation written from the
  round 3 specification. It also checks that each key's parts fit together (h·3f is small,
  and v·g = 1 in R3).

With the specification as written, lines 1 and 6 do not match. With the specification plus
"-3939 becomes 3940", all 8 match exactly, key bytes included. That shows this is the only
difference in these vectors. CI runs both checks, and changing any byte of the file makes
the checker fail.

```bash
python3 tools/check_ntru.py vectors/ntru-prime/sntrup1277.txt
```

## Report filed upstream

Filed on 2026-12-06 as [RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437).
The issue follows this draft and adds a short Rust reproduction and the corrected
constants for all six parameter sets.

> **sntrup-kem: `barrett2` constants are wrong for sntrup1277, 653 and 857**
>
> `modq::freeze` needs `barrett2 = round(2^28 / q)`. `params.rs` has 34064 for q = 7879
> (should be 34070), 58084 for q = 4621 (58090) and 51943 for q = 5167 (51952).
>
> For sntrup1277, every small input that is -3939 mod q comes out as 3940, outside
> [-(q-1)/2, (q-1)/2]; for example `freeze(-3939, 7879, 133, 34064) == 3940`. As a result:
>
> - about 15% of public keys encode h with a carry into the next coefficient, and
> - about 15% of ciphertexts round a -3939 coefficient to 3939 rather than -3939.
>
> In these cases keys and ciphertexts differ from the round 3 reference. Decapsulation in
> other implementations then falls back to implicit rejection, and the reverse happens too.
> For sntrup653 and sntrup857 the wrong constants give wrong results only for large
> intermediate values (204 and 532 inputs within |x| <= p(q-1)/2 + 2q); we haven't measured
> how often those occur.
>
> With `barrett2 = round(2^28/q)` for all six sets, an exhaustive scan of that input range
> finds no wrong results. An exhaustive test like that in the crate would catch it in the
> future. The fix changes keys and ciphertexts, so users who stored ciphertexts made with
> 0.1.0-rc.0 will need the old version to decapsulate them.
>
> Found by comparing against an independent implementation of the round 3 specification.
> Vectors and the checker:
> https://github.com/tarunjawla/Ropework/tree/main/vectors/ntru-prime
