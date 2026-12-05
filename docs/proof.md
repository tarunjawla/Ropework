# Why Ropework survives a broken algorithm

This is the security argument for format version 3 ([SPEC.md](../SPEC.md)). It is a
pen-and-paper proof sketch by the project's author, in the random oracle model. It has not
been checked by a cryptographer or by a proof assistant. Please report mistakes as issues.

## 1. What is claimed

An attacker sees encrypted files, can ask the recipient to open files of their choice, and
can ask any sender to sign and send files of their choice. Ropework aims for three things:

- **Secrecy.** The attacker learns nothing about a file's contents beyond its length.
- **Integrity.** The recipient rejects any file that wasn't made by someone who knows its
  keys. In particular, a changed, cut or reordered file is rejected.
- **Sender proof.** If the recipient names an expected sender, they accept only files that
  sender signed for them.

**Theorem (informal).** Each property holds as long as one algorithm in each of the
layers it needs is unbroken, where an algorithm also counts as broken when the hash it uses
inside is broken:

| Property | Needs one unbroken | And one unbroken | And one unbroken |
|---|---|---|---|
| Secrecy | KEM: ML-KEM, HQC, RSA or NTRU Prime | hash: SHA-2 or SHA-3 | cipher: AES or ChaCha20 |
| Integrity | KEM | hash | — |
| Sender proof | signature: ML-DSA or SLH-DSA | hash: SHA-2 or SHA-3 | — |

Section 6 checks this table against every single algorithm and every pair. It gives the
same 10 of 10 and 40 of 45 that the lab measures.

## 2. Model and assumptions

**What "broken" means.** A broken algorithm is assumed to give the attacker everything it
protects. A broken KEM reveals its shared secret for any ciphertext. A broken cipher reveals
its keystream. A broken signature lets the attacker sign anything. A broken hash is any
public function the attacker fully understands: they can find collisions, invert it, and
predict its HMAC outputs. This is the worst case, so it covers every weaker break.

**What "unbroken" means.** For an unbroken algorithm we use its standard security goal.

- KEM: IND-CCA2. This is proven for ML-KEM, HQC and NTRU Prime under their hardness
  assumptions, and for RSA-OAEP under the RSA assumption, in the random oracle model.
- Stream cipher: its keystream for a random key is indistinguishable from random.
- Signature: existential unforgeability under chosen-message attack (EUF-CMA).
- Hash: modelled as a random oracle. HMAC with that hash is then modelled as a keyed
  random oracle.

**Why every HMAC key is 32 bytes.** HMAC behaves like a keyed random oracle only if all
keys have one fixed length shorter than the hash's block size. Mixing lengths creates
related key pairs, for example a key and the same key followed by zero bytes. See
Dodis, Ristenpart, Steinberger and Tessaro, "To Hash or Not to Hash Again?", CRYPTO 2012.
Version 1 used the 96-byte secret as the key. Version 3 uses the fixed 32-byte `KDF_KEY` and
moves the secrets into the message, so the KDF, the seals and the passphrase step all use
32-byte keys.

**Independence.** A broken hash family is assumed to be an independent function. It can't
make queries to the unbroken one. SHA-2 and SHA-3 share no design, so this is reasonable,
but it is an assumption.

**Not covered.** Quantum attackers making superposition queries to the hash (the quantum
random oracle model), side channels, bugs in the libraries, and bad random numbers.

## 3. Secrecy and integrity

Let `i` be an unbroken KEM whose internal hash is also unbroken, let `H` be an unbroken
hash family, and let `E` be an unbroken cipher. Consider the usual chosen-ciphertext game:
the attacker picks two equal-length messages, receives an encryption of one of them, and
may ask the recipient to decrypt any other file. Count `q_H` hash queries and `q_D`
decryption queries.

**Game 0** is the real game.

**Game 1.** Replace the challenge secret `s_i*` with 32 random bytes. An attacker who
notices the change breaks the IND-CCA2 security of KEM `i`. The reduction makes every
other key itself, so it knows `s_j` for `j != i`. To answer a decryption query, it uses
the KEM's own decapsulation oracle when the query's `c_i` differs from `c_i*`, and the
challenge value when it matches. It forwards hash queries to its own random oracle. The
RSA fallback of SPEC section 9, step 2, returns fresh random bytes on failure, which the
reduction can copy without knowing whether OAEP failed.

```
|P1 - P0| <= Adv_KEM_i
```

**Game 2.** Replace the challenge keys `k1*` to `k4*` with independent random strings.
Each key is

```
k_j = F_SHA2(u8(j) || s || T) ^ F_SHA3(u8(j) || s || T)
```

where `F` is HMAC keyed with `KDF_KEY`. One of the two `F` is a random oracle, and the
other is a fixed function that doesn't depend on it. The XOR of a random oracle output and
an independent value is uniform. So the attacker can tell Game 2 from Game 1 only by
querying the random oracle on an input containing `s_i*`. That needs a guess of 32
uniformly random bytes.

The same holds for decryption queries. A query with the challenge `c_i*` but any other
change has a different `T`, because `T` contains the whole header. Its keys come from
fresh oracle points and are independent of the challenge keys. This is why `T` holds
every ciphertext: without them, a KEM combiner is not CCA-secure. See Giacon, Heuer and
Poettering, "KEM Combiners", PKC 2018.

```
|P2 - P1| <= (q_H + 4 q_D) / 2^256
```

**Game 3.** Make the decryption oracle reject every changed file that uses the challenge
header. A file with that header is accepted only if every block's 64-byte seal matches.
The half made with `H` is a random oracle output under a uniform 32-byte key, `k3` or
`k4`. A new input `x_i` that the attacker didn't see sealed has an unpredictable seal.

The input `x_i = u64(i) || u8(last) || C_i` fixes each block's position and whether it is
last. So an accepted file must consist of the original blocks, in order, ending at the
original last block. That is the original file.

```
|P3 - P2| <= (q_H + q_D) / 2^256
```

**Game 4.** In Game 3, decryption queries reveal nothing about the challenge, and the keys
are uniform. The data is `M ^ A ^ B`, where one of `A` and `B` comes from the unbroken
cipher `E` under a uniform key. Replace that keystream with random bytes. The data is now
a one-time pad, so the attacker's chance of guessing which message was encrypted is
exactly one half.

```
|P4 - P3| <= Adv_E
```

Adding up:

```
Adv_secrecy <= Adv_KEM_i + Adv_E + (2 q_H + 5 q_D) / 2^256
```

**Integrity** follows from Games 1 to 3 alone. An attacker who doesn't know the keys can
make an accepted file with a new header only by choosing all four KEM ciphertexts
themselves. That is allowed, and it is why an unsigned file proves nothing about who sent
it. What they can't do is change someone else's file.

## 4. Sender proof

The recipient accepts a signed file from sender `A` only if both signatures verify on

```
summary = SIGN_LABEL || SHA-512(X) || SHA3-512(X),   X = header || pk_R || pk_A || M
```

Suppose the attacker produces a file that recipient `R` accepts as coming from `A`, and
whose `X` was never signed by `A`. Then either:

- **Two different `X` give the same summary.** That is a collision in both SHA-512 and
  SHA3-512 at once, which requires breaking both hash families.
- **The summary is new.** Then the attacker forged a signature on a new message, for both
  signature schemes. The unbroken scheme makes this succeed with probability at most its
  forgery advantage.

So `Adv_sender <= Adv_sig + Adv_collision`, where the signature and hash are the unbroken
ones of section 1.

Because `X` contains the header, it contains the KEM ciphertexts for this recipient. A
recipient can't decrypt a file from `A` and re-encrypt it to someone else under `A`'s name:
the new header changes `X`. Because `X` contains `pk_A`, a signature can't be moved to a
different sender's key.

Replay isn't prevented. Sending the same file again gives the same `X`, and it verifies.

## 5. Private keys under a passphrase

A protected key file is a one-block Ropework file whose secrets come from the passphrase,
not from KEMs. The argument of section 3 applies with `s = p1 || p2 || p3`. Without the
passphrase, all three are unknown. Argon2id makes each guess cost 256 MiB of memory. The
two HMACs are backups: if Argon2id were broken, an attacker would still need to guess the
passphrase, but each guess would be fast. A weak passphrase is not protected by any of
this.

## 6. Checking the table against every case

A broken hash also breaks the algorithms that use it:

| Broken hash | Also broken |
|---|---|
| SHA-3 | ML-KEM, HQC, ML-DSA |
| SHA-2 | RSA, NTRU Prime, SLH-DSA |

**Any one of the 10 algorithms.** Each row shows what is still standing:

| Broken | KEM layer | Hash layer | Cipher layer | Signature layer |
|---|---|---|---|---|
| ML-KEM, HQC, RSA or NTRU Prime | three others | both | both | both |
| AES or ChaCha20 | all four | both | the other | both |
| ML-DSA or SLH-DSA | all four | both | both | the other |
| SHA-2 | ML-KEM, HQC | SHA-3 | both | ML-DSA |
| SHA-3 | RSA, NTRU Prime | SHA-2 | both | SLH-DSA |

Every layer keeps at least one unbroken algorithm, so all 10 cases are survived.

**After quantum computers break RSA.** Add RSA to each row. The only row that changes is
SHA-3, which still has NTRU Prime. Version 1 had no NTRU Prime, so SHA-3 was then a single
point of failure. Removing that was the main change in version 3.

**Any two of the 10.** A pair is fatal only if it empties a layer:

| Fatal pair | Layer emptied | What the attacker can do |
|---|---|---|
| AES + ChaCha20 | cipher | read the file |
| SHA-2 + SHA-3 | hash | everything |
| ML-DSA + SLH-DSA | signature | fake the sender |
| ML-DSA + SHA-2 | signature | fake the sender |
| SLH-DSA + SHA-3 | signature | fake the sender |

No pair empties the KEM layer. That needs both an SHA-3 KEM and an SHA-2 KEM to fail, and
only breaking both hashes does that with two algorithms. So 40 of 45 pairs are survived.
The lab test `survives_40_of_45_pairs` checks this list against the real code.

## 7. What this argument does not show

- **The random oracle model is a heuristic.** Real hash functions are not random oracles.
- **Quantum attackers.** The bounds above count classical hash queries. A quantum attacker
  can query in superposition, which needs the quantum random oracle model. Grover-style
  search roughly squares the query term, which 256-bit secrets absorb, but this is not
  proven here.
- **Dependent failures.** The table assumes algorithms fail one by one. ML-KEM and NTRU
  Prime are both lattice-based, so one discovery could break both. That still leaves HQC
  and RSA, but after quantum computers it would leave only HQC.
- **Implementation.** The proof is about the format, not the code. Bugs, side channels and
  weak random numbers are outside it. The tests, the lab and a second implementation in
  Python reduce, but don't remove, that risk.
- **Tightness.** The bounds are loose. They show the structure is sound, not exact security
  levels.
