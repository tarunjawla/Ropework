# Proposal: file format 5

**Status: proposal for review. Nothing here is implemented.** Ropework still writes format
4 (SPEC.md). This page explains what format 5 would change and why, specifies it in enough
detail to review and to model, and lists what is still open. It needs an independent attack
on the design before any code is written.

## 1. Why a new format

Two problems need a format change. Neither can be fixed in format 4.

**Sender proof arrives too late for streams (audit finding RW-AUDIT-01).** In format 4, a
signed file's signature is at the end of its data. The seals on each block don't identify
the sender: every recipient knows the file key, and so does anyone who encrypts a file to
you. So a reader that streams, such as `ropework decrypt … --from ana.pub --out - | tar -x`,
only learns who sent the data after it has all been written. Format 4 readers now hold the
data until the signature checks out (the command-line tool, the C library and Python, and
a verified decrypt function in the Rust library). That works, but it costs disk or memory
equal to the file, and the reader can't act on data as it arrives.

**NTRU Prime doesn't match its specification.** `sntrup-kem` 0.1.0-rc.0 reduces mod q
wrongly, so about 15% of keys and ciphertexts differ from the round 3 specification
([finding](../audit/ntru-prime-reduction.md),
[RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437)). A fixed library
would not open about one in seven format 3 and 4 files. So the fix has to come with a new
format version, while format 3 and 4 files keep being opened with the current library.

Format 5 also removes a known limit of format 4 for signed files: recipients can no longer
change a file for each other, even block by block, as it streams.

## 2. Goals and non-goals

Goals:

1. **Streaming sender proof.** A reader that requires a sender releases each block only
   after checking that the sender made it, for this recipient, in this file, at this
   position. The sender still streams: they don't need to know the whole input before
   writing the header.
2. **Nothing gets weaker than format 4.** Every confidentiality, integrity and sender
   claim of format 4 still holds under the same breaks. In particular, sender proof still
   survives all four KEMs being broken once the whole file has been read.
3. **Spec-compliant NTRU Prime**, checked by the second implementation
   (`tools/check_ntru.py`).
4. Unsigned files cost the same as in format 4.

Non-goals: forward secrecy, deniability, hiding the number of recipients or the file
size, and detecting replay. Format 4's limits on these are unchanged (SPEC section 10).

## 3. The idea

1. **The sender signs the header before any data.** The header holds only the stanzas,
   never the data, so it is known before the first block. The header signature is
   encrypted, as the first bytes of the data, so the file still doesn't reveal its sender
   to anyone but its recipients.
2. **Each block carries a short tag for each recipient.** A recipient's stanza already
   holds four KEM secrets that only the sender and that recipient know. From them, derive
   two tag keys. Each block then carries, for each recipient, an HMAC-SHA-512 tag and an
   HMAC-SHA3-256 tag over the block's position, last-block flag and digest.
3. **The reader checks the header signature, then each block's tag for its own stanza, and
   releases each block once it passes.** The signature at the end stays, as in format 4.

Why another recipient, or anyone else, can't forge Ben's tags: Ana's signature covers the
whole header, so Ben's stanza can't be changed or swapped. Only someone who made the stanza
or can open it knows its tag keys: the sender and Ben. Ben can forge tags for himself, but
he is the reader, so that gains him nothing.

Saltpack's encryption format uses per-recipient tags on every payload packet in the same
way. There, the sender's long-term key takes part in a Diffie-Hellman exchange with each
recipient. KEMs don't authenticate the sender, so Ropework signs the header instead.

## 4. Specification draft

Sections not mentioned are as in SPEC.md for format 4.

### 4.1 Constants

```
PREFIX     = "ROPEWORK" || 0x00 0x05        (version 5)
WRAP_KEY   = "Ropework format 5: wrap file key"   (32 bytes of ASCII)
DATA_KEY   = "Ropework format 5: file data key"
TAG_KEY    = "Ropework format 5: block tag key"
HEAD_LABEL = "Ropework format 5 head signature"
SIGN_LABEL = "Ropework format 5 file signature"
TAG        = 32                             (one recipient's tag on one block)
```

`BLOCK`, `SEAL`, `STANZA`, `SIGNATURE` and `MAX` are unchanged. Each label is exactly 32
bytes, so every HMAC key is still 32 bytes.

### 4.2 Algorithms

As in format 4, except that KEM 4 is Streamlined NTRU Prime sntrup1277 **exactly as in the
round 3 specification**: keys and ciphertexts must match `tools/check_ntru.py`. See
section 7 for keys made with the current library.

### 4.3 Stanzas and header

As in format 4 sections 5 and 6, with the format 5 labels. The header is

```
header = PREFIX || u8(signed) || u8(n) || stanza_1 || ... || stanza_n
```

### 4.4 Tag keys

Only for signed files. For the recipient of stanza `r`, with its KEM secrets `s`, its
ciphertexts `c` and its public key `pk`:

```
h          = SHA-512(header) || SHA3-512(header)                          (128 bytes)
a1, a2, _, _ = KDF(TAG_KEY, s, PREFIX || c || pk || h)
```

`h` binds the tag keys to this whole file, so a stanza copied into another file gets
different keys. It is computed once per file, so the cost doesn't grow with the square of
the number of recipients, as hashing the whole header per recipient would.

### 4.5 The header signature

```
Z     = header || pk_A
hsum  = HEAD_LABEL || SHA-512(Z) || SHA3-512(Z)                           (160 bytes)
hsig  = ML-DSA-87.Sign(hsum) || SLH-DSA.Sign(hsum)                        (SIGNATURE bytes)
```

`pk_A` is the sender's public key (section 4 of SPEC.md). Both signatures use pure mode
with an empty context, hedged, as in format 4.

### 4.6 Data and blocks

The data is

```
D = hsig || M || sig      if signed
D = M                     otherwise
```

where `sig` is the end signature of section 4.7. `D` is split into blocks and encrypted
and sealed as in format 4 section 7, except that both the seal and the tags are computed
over a digest of the block:

```
x_i     = u64(i) || u8(last) || C_i
d_i     = SHA-512(x_i) || SHA3-512(x_i)                                   (128 bytes)
S_i     = HMAC-SHA-512(k3, d_i)[..32] || HMAC-SHA3-256(k4, d_i)
T_i,r   = HMAC-SHA-512(a1_r, d_i)[..16] || HMAC-SHA3-256(a2_r, d_i)[..16]  (TAG bytes)
```

A signed file's block is `C_i || S_i || T_i,1 || ... || T_i,n`, with tags in stanza order.
An unsigned file's block is `C_i || S_i`, as in format 4.

Hashing each block once into `d_i`, then MACing the 128-byte digest, costs two hash passes
over the block, as format 4's two seal HMACs already do. Without it, each block would need
two HMAC passes per recipient: with 255 recipients, about 33 MB of hashing per 64 KiB
block.

### 4.7 The end signature

As in format 4 section 8, with the format 5 `SIGN_LABEL`:

```
X       = header || pk_A || M
summary = SIGN_LABEL || SHA-512(X) || SHA3-512(X)
sig     = ML-DSA-87.Sign(summary) || SLH-DSA.Sign(summary)
```

### 4.8 Decrypting

1. Check the prefix and fields, and recover `F` from the stanzas, as in format 4. Remember
   `r`, the position of the stanza that opened.
2. Derive the data keys. If `signed` is 1, compute `h` and the tag keys `a1`, `a2` for
   stanza `r`.
3. If the reader requires sender `A` and `signed` is 0, reject the file now, before
   reading any block.
4. For each block, compute `d_i`, check the seal `S_i` in constant time, and if `signed` is
   1 check the tag `T_i,r` in constant time, all before decrypting it. Ignore the other
   recipients' tags.
5. Block 0 starts with `hsig`. If a sender is required, check both signatures in `hsig`
   on `Z = header || pk_A` before releasing any data. Reject the file if either fails.
6. **Streaming:** once steps 4 and 5 pass for a block, its data may be released. Every
   released byte then came from `A`, for this recipient, in order, unless the breaks in
   section 5 have happened. The reader can't know the data is complete until the last
   block passes, and must treat a missing last block as a failure.
7. At the end, check the end signature as in format 4. A reader that writes to a file
   checks it before keeping the file, as now. A streaming reader reports a failure, which
   only happens if all four KEMs are broken (section 5) or the sender is faulty.

A reader that doesn't require a sender may still check `T_i,r`. That shows the block came
from whoever made stanza `r`, which is anyone who can encrypt to the recipient.

### 4.9 Sizes and speed

| | Format 4 | Format 5 |
|---|---|---|
| Unsigned file | header + 64 bytes per block | the same |
| Signed file, extra | 34,419 bytes (end signature) | 68,838 bytes (header and end signatures) |
| Signed file, per block | 64 bytes | 64 + 32 per recipient: +0.05% for one, +12.5% for 255 |
| Signing time | about 0.15 s | about 0.3 s (two signatures) |
| Hashing per block, sender | two passes | two passes, plus two tiny HMACs per recipient |

## 5. Security argument (sketch)

This is a sketch to review. The full argument would go in docs/proof.md.

**Claim (streaming sender proof).** If recipient `R` releases a block as coming from `A` in
file header `H`, at position `i`, with flag `last`, then `A` made exactly that block for
`R` in a file with header `H`, unless (a) both signature schemes are broken, (b) all four
KEMs are broken, or (c) both hash families are broken. The attacker may know the file key:
another recipient of the same file may be the attacker.

Argument, by the cases a forger could use:

1. **A header `A` never signed.** Then the attacker forged `hsig`: both signatures on a new
   `hsum`, or a second `Z` with the same `hsum`, which is a collision in SHA-512 and
   SHA3-512 at once. Each needs one family or scheme broken on both sides: (a), or (c).
2. **A header `A` signed, and a block `A` never tagged for `R`.** `R`'s stanza is in `H`, so
   it is the stanza `A` made. The attacker needs `T_i,r` on a new `d_i`, or a second block
   with the same `d_i`.
   - New `d_i`: both halves of the tag must be right. A half is an HMAC with a key the
     attacker doesn't know unless they recovered `a1` (or `a2`). By the combiner argument
     (docs/proof.md section 3, and the Tamarin lemma `file_key_secret`), the tag keys stay
     secret unless all four KEMs or both hash families are broken. With the key secret, a
     16-byte half is forged with probability 2^-128 per try. A broken hash family is
     assumed to give the attacker that family's half (section 2 of the proof), so they
     still need the other half: (b) or (c).
   - Same `d_i`: a collision in SHA-512 and SHA3-512 at once: (c).

So `Adv_stream_sender <= Adv_sig + Adv_collision + n * Adv_KEM_i + q_D / 2^128 + (hash
terms)`, where `Adv_sig` is for the unbroken signature scheme and `Adv_KEM_i` for any one
unbroken KEM, with a hybrid over recipients as in the secrecy proof.

**What the end signature adds.** It doesn't depend on the KEMs, so once the last block
is checked, sender proof survives (b), all four KEMs broken, exactly as format 4. Streaming
readers have the stronger guarantee only at the end.

**Tag length.** Each half is 16 bytes. Tags are checked online, one try per decryption
attempt, so a forger without the key needs about 2^128 tries per half. Grover's algorithm
doesn't help with online tries. Recovering the key is as hard as for the 32-byte keys. A
shorter tag keeps a 255-recipient file at +12.5% rather than +25%.

**Hashing blocks first.** Format 4 seals are HMACs over the whole block, which needs only
pseudorandomness from HMAC. Format 5 seals and tags MAC a digest, which also needs the
digest to be collision resistant. `d_i` concatenates SHA-512 and SHA3-512, so a collision
needs both families broken, the same condition as everywhere else in Ropework. Against a
quantum attacker, collision search on 512-bit outputs costs about 2^170 (Brassard, Høyer
and Tapp).

### 5.1 What survives which breaks

For "a released block is the sender's":

| Broken | Format 4, streaming | Format 4, buffered | Format 5, streaming | Format 5, at the end |
|---|---|---|---|---|
| Nothing | Not checked until the end | Survives | Survives | Survives |
| Any one algorithm | Not checked until the end | Survives | Survives | Survives |
| Both signature schemes (or ML-DSA with SHA-2, or SLH-DSA with SHA-3) | Fatal | Fatal | Fatal | Fatal |
| All four KEMs | Not checked until the end | Survives | **Fatal** | Survives |
| SHA-2 and SHA-3 | Fatal | Fatal | Fatal | Fatal |

Format 5 never does worse than format 4: in a stream, format 4 had no sender check at all
before the end.

## 6. Tamarin model

[`proofs/format5_sender.spthy`](../../proofs/format5_sender.spthy) models the streaming
sender check: a signed header, Ben's tag keys from his stanza, and blocks tagged on
request. The attacker knows the file key and every data key, so the shared seals and the
encryption give no help and are left out.

| Lemma | What it shows | Result |
|---|---|---|
| `block_accepted` | The model works: an honest block is accepted, with nothing broken | Verified (17 steps) |
| `both_signatures_broken_allow_forgery` | Breaking both signature schemes is fatal, as it should be | Verified (20 steps) |
| `all_four_kems_broken_allow_forgery` | Breaking all four KEMs is fatal while streaming, as it should be | Verified (30 steps) |
| `both_hashes_broken_allow_forgery` | Breaking SHA-2 and SHA-3 is fatal, as it should be | Verified (16 steps) |
| `tag_keys_secret` | Ben's tag keys stay secret unless all four KEMs, or both hash families, are broken | Verified (206 steps) |
| `block_authentic` | **Every block Ben accepts as Ana's was tagged by Ana, for Ben, in that file, unless both signature schemes, all four KEMs or both hash families are broken** | Verified (790 steps) |

Tamarin 1.12.0 proves all six in about 150 seconds:

```bash
tools/check_proofs.sh proofs/format5_sender.spthy
```

The three "fatal" lemmas show the attacker in the model is strong enough to win when the
design says it should. Two weakened versions of the model check that `block_authentic`
depends on the right things. Both are falsified, with a forged block found:

- Ben doesn't check the header signatures: forged in 15 steps.
- The tag keys come from the header alone, not the stanza's KEM secrets: forged in 20
  steps.

Not modelled: the hash of the header (Ana signs the header itself), the block digest `d_i`
(tags are over the block itself), truncation of the tags, several stanzas, and the end
signature. A collision in both SHA-512 and SHA3-512 is the only way around the first two,
and needs both hash families broken.

## 7. Moving to a compliant NTRU Prime

**Library.** Readers keep the current `sntrup-kem` 0.1.0-rc.0, pinned and renamed, for
format 3 and 4 files. Format 5 uses a version with the constants fixed. As of 2026-12-07,
[RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437) is open and there is no
newer release. Until there is, the options are to wait, or to carry a patched copy of the
crate (three constants) in the repository, checked by `tools/check_ntru.py` in CI.

**Keys.** About 15% of NTRU Prime public keys made by the current library are encoded
differently from the specification. A compliant library encapsulating to one of them would
produce ciphertexts its owner can't open. The sender can't tell from the public key, but
the owner can, with the private key (`check_key` in `tools/check_ntru.py` does this).

So:

- **Key cards get version 5** (`"ROPEWPUB" || 0x00 0x05`), meaning "this key's NTRU Prime
  part matches the specification".
- `ropework key upgrade` checks the private key. If it matches, it re-signs the same key
  as a version 5 card. If not, about one key in seven, it says the key must be rotated,
  using the existing rotation and revocation (SPEC section 4.2).
- Senders write format 5 only if every recipient's card is version 5, and format 4
  otherwise. Ropework says why when it falls back.
- Private key files keep their format. The NTRU Prime part is the full secret key, which
  includes the public key, so nothing about decryption changes.

## 8. Open questions for review

1. Is the header signature in block 0 the right place, or should it be its own encrypted
   record between the header and the blocks?
2. 16-byte tag halves: enough, or keep 32-byte halves at +25% for 255 recipients?
3. MACing a digest instead of the whole block (section 5): accept the added
   collision-resistance assumption, or keep format 4's seals over the whole block and pay
   for per-recipient tags another way?
4. Should a reader that doesn't require a sender still check its tag, and say so?
5. Should the command-line tool stream with `--from --out -` by default in format 5, given
   that "all four KEMs broken" only shows up at the end?
6. Mixed recipient sets fall back to format 4. Is that acceptable, or should format 5 allow
   per-recipient NTRU Prime versions?

## 9. Plan

1. Review this proposal, then have the audit session attack it, before any code.
2. Write the full argument into docs/proof.md and finish the Tamarin model, including
   several stanzas.
3. Implement behind the format version: readers open 3, 4 and 5; writers write 5 when every
   recipient allows it.
4. Add format 5 test vectors and extend `tools/check_spec.py` to reproduce them.
5. Key card version 5 and `ropework key upgrade`.
6. Switch NTRU Prime once a fixed library exists, or carry the patched copy.
