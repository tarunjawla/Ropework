# Proposal: file format 5

**Status: proposal for review. Nothing here is implemented.** Ropework still writes format
4 (SPEC.md). This page explains what format 5 would change and why, and specifies it in
enough detail to review and to model.

This is the second draft. The first used a tag on every block for each recipient. An
independent review ([audit/FORMAT5_DESIGN_REVIEW.md](../../audit/FORMAT5_DESIGN_REVIEW.md))
showed that anyone holding a recipient's private key could forge those tags as the sender
(finding F5-01). This draft uses **signed segments** instead, and takes up the review's
other findings. Section 9 lists how each one is handled.

## 1. Why a new format

Two problems need a format change. Neither can be fixed in format 4.

**Sender proof arrives too late for streams (audit finding RW-AUDIT-01).** In format 4, a
signed file's signature is at the end of its data. The seals on each block don't identify
the sender: every recipient knows the file key, and so does anyone who encrypts a file to
you. Format 4 readers that require a sender now hold all the data until the signature
checks out. That covers the command-line tool, the C library, Python and
`decrypt_verified`. It is safe, but it costs disk or memory equal to the file, and nothing
can be acted on until the end.

**NTRU Prime doesn't match its specification.** `sntrup-kem` 0.1.0-rc.0 reduces mod q
wrongly, so about 15% of keys and ciphertexts differ from the round 3 specification
([finding](../audit/ntru-prime-reduction.md),
[RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437)). A fixed library
would not open about one in seven format 3 and 4 files. So the fix has to come with a new
format version, while format 3 and 4 files keep being opened with the current library.

## 2. Goals and non-goals

Goals:

1. **Sender proof before release, in bounded memory.** A reader that requires a sender
   holds at most one segment, 16 MiB, before checking that the sender signed it.
2. **Sender proof never depends on the recipient's key or on any KEM**, as in format 4.
   Stealing a recipient's private key, or breaking all four KEMs, must not let anyone make
   that recipient accept data as someone else's.
3. **Nothing gets weaker than format 4.** Every confidentiality, integrity and sender
   claim of format 4 still holds under the same breaks.
4. **Spec-compliant NTRU Prime**, checked by the second implementation
   (`tools/check_ntru.py`).
5. Unsigned files and small signed files cost the same as in format 4.

Non-goals: forward secrecy, deniability, hiding the number of recipients or the file
size, and detecting replay. Format 4's limits on these are unchanged (SPEC section 10).

## 3. The idea

The sender splits the data into **segments** of `SEGMENT` = 16 MiB, and signs each one,
with both signature schemes, as soon as it is complete. The signature covers the header,
the sender's public key, the segment's position, whether it is the last segment, and its
content. It goes into the encrypted data straight after the segment.

A reader that requires a sender decrypts one segment, checks both of its signatures, and
only then releases it. So:

- **The sender needs 16 MiB of buffer, not the whole input.** Pipes such as
  `tar -cz photos | ropework encrypt - --to ben.pub --from ana.key` keep working.
- **The reader needs 16 MiB of buffer, not the whole file**, and can act on each segment
  as soon as it is checked.
- **Sender proof rests only on the signatures and the hashes**, exactly as in format 4. A
  thief with Ben's private key can open files sent to Ben, as in format 4, but can't make
  Ben accept a single byte as Ana's.
- **No per-recipient overhead, and no change to the blocks or their seals.** A signed
  file smaller than 16 MiB is the same size as in format 4: one signature.

## 4. Specification draft

Sections not mentioned are as in SPEC.md for format 4.

### 4.1 Constants

```
PREFIX     = "ROPEWORK" || 0x00 0x05        (version 5)
WRAP_KEY   = "Ropework format 5: wrap file key"   (32 bytes of ASCII)
DATA_KEY   = "Ropework format 5: file data key"
SEG_LABEL  = "Ropework format 5 signed segment"
SEGMENT    = 16777216                       (16 MiB of file contents per segment)
```

`BLOCK`, `SEAL`, `STANZA`, `SIGNATURE` and `MAX` are unchanged. Each label is exactly 32
bytes. A unit test must check that every label in the code is distinct and 32 bytes long.

### 4.2 Algorithms

As in format 4, except that KEM 4 is Streamlined NTRU Prime sntrup1277 **exactly as in the
round 3 specification**: keys and ciphertexts must match `tools/check_ntru.py`. See
section 7.

### 4.3 Stanzas, header and blocks

As in format 4 sections 5 to 7, with the format 5 labels:

```
header = PREFIX || u8(signed) || u8(n) || stanza_1 || ... || stanza_n
file   = header || C_0 || S_0 || C_1 || S_1 || ...
```

The blocks and their 64-byte seals are exactly as in format 4: HMACs over the whole block,
keyed with data keys derived from the file key and the whole header.

### 4.4 Segments

The file contents `M` are split into segments `M_0, M_1, ..., M_k` of `SEGMENT` bytes each,
except the last, which holds what remains. The last segment is empty only if `M` is empty,
in which case there is one empty segment. So there are `max(1, ceil(|M| / SEGMENT))`
segments. If `|M|` is a non-zero multiple of `SEGMENT`, the last segment is full.

For segment `j`, with `last` = 1 for the final segment and 0 otherwise, and the sender's
public key `pk_A` (SPEC section 4):

```
G_j    = header || pk_A || u64(j) || u8(last) || M_j
ssum_j = SEG_LABEL || SHA-512(G_j) || SHA3-512(G_j)                     (160 bytes)
sig_j  = ML-DSA-87.Sign(ssum_j) || SLH-DSA.Sign(ssum_j)                 (SIGNATURE bytes)
```

Both signatures use pure mode with an empty context, hedged, as in format 4.

`header || pk_A` is the same for every segment. An implementation hashes it once and
copies the two hash states for each segment, so the cost doesn't grow with the header's
size times the number of segments.

### 4.5 The data

```
D = M_0 || sig_0 || M_1 || sig_1 || ... || M_k || sig_k      if signed
D = M                                                       otherwise
```

`D` is encrypted and sealed in blocks as in format 4 section 7. Segments and blocks are
independent: a segment may start and end anywhere inside a block.

Every segment but the last takes exactly `SEGMENT + SIGNATURE` bytes of `D`, so the reader
always knows where each signature is. The last segment is whatever remains: at least
`SIGNATURE` bytes, and more than that unless `j` = 0.

### 4.6 Writing

The sender keeps one segment in a buffer. When the buffer is full, it reads ahead to see
whether more input follows, which decides `last`, then signs the segment and writes the
segment and its signature. Signing a segment can overlap with encrypting the next one.

### 4.7 Reading

1. Check the prefix and fields, and recover `F` from the stanzas, as in format 4.
2. Derive the data keys.
3. **If the reader requires sender `A` and `signed` is 0:** read block 0 and check its
   seal. If the seal holds, refuse the file as not from `A`. If not, refuse it as damaged.
   Release nothing either way. The `signed` byte is only authenticated through the data
   keys, so this check must come after block 0's seal.
4. Check each block's seal before decrypting it, as in format 4.
5. If `signed` is 1 and the reader requires sender `A`, collect each segment and its
   signature from the decrypted data:
   - A segment is **not** the last if `SEGMENT + SIGNATURE` bytes of it have been read
     and more data follows, in this block or in a later one. The block layer's `last`
     flag shows whether the data ends there.
   - Otherwise it is the last. Refuse the file if it is shorter than `SIGNATURE` bytes,
     or if it is empty with `j` > 0.
   - Check both signatures on `ssum_j`, built with `A`'s public key and the `last` value
     found above. Refuse the file if either fails.
6. **What is released, and when.**
   - **By default, nothing is released until the last segment has been checked**, as
     format 4 readers do now. The held data can be up to the whole file, in a temporary
     file.
   - **Streaming, only if the caller asks for it** (`--stream` on the command line, or a
     streaming function in the library): release each segment as soon as its signatures
     verify. Every released byte is then `A`'s, in order, at the right position. But the
     stream may stop at a segment boundary, if the file was cut short. The reader must
     treat a missing last segment as a failure of the whole stream, and tell the caller
     so.
   - **Only format 5 signed files may be streamed this way.** For format 3 and 4 files
     with a required sender, a reader holds everything until the end signature passes,
     even if streaming was requested. Otherwise an attacker could choose the older format
     to get the behaviour of finding RW-AUDIT-01 back.
7. If `signed` is 1 and no sender is required, the reader checks the seals, removes the
   signatures from the output, and reports that the file is signed but the sender wasn't
   checked.

### 4.8 Sizes and speed

| | Format 4 | Format 5 |
|---|---|---|
| Unsigned file | header + 64 bytes per block | the same |
| Signed file under 16 MiB | one signature, 34,419 bytes | the same |
| Signed file, per 16 MiB | — | one signature, +0.21% |
| Reader's buffer with a required sender | the whole file | one segment, 16 MiB (or the whole file by default; streaming is opt-in) |
| Sender's buffer | none | one segment, 16 MiB |
| Signing time | about 0.15 s per file | about 0.15 s per 16 MiB segment |

Signing is the cost to watch. One core signs about 100 MiB/s of segments, while it
encrypts at about 490 MB/s. So a large signed file on one core encrypts at about 100 MiB/s.
Segments are independent, so they can be signed on other cores while encryption goes on.
Unsigned files are unaffected.

## 5. Security argument (sketch)

**Claim (segment sender proof).** If a recipient `R` releases segment `j` as coming from
`A`, with flag `last`, in a file with header `H`, then `A` signed exactly that segment, at
that position, with that flag, for header `H`, unless both signature schemes are broken, or
both hash families are. This holds even if `R`'s private key has been stolen, and whatever
happens to the KEMs.

Argument. `R` checks both signatures on `ssum_j`, which `R` computes from `H`, `pk_A`, `j`,
`last` and the segment it received. If `A` never signed a `G_j` with that summary, then
either:

- **The summary is new.** Then the attacker forged signatures on a new message for both
  schemes. The unbroken scheme allows this with probability at most its forgery
  advantage.
- **Two different `G_j` give the same summary.** That is a collision in SHA-512 and
  SHA3-512 at once, which needs both hash families broken.

So, for `q_S` released segments, `Adv_segment <= Adv_sig + Adv_collision`, with the
signature and hash being the unbroken ones, exactly as format 4's sender bound
(docs/proof.md section 4). Neither term involves a KEM or `R`'s private key.

**What the bindings give.**
- `u64(j)`: segments can't be reordered, dropped from the middle or repeated.
- `u8(last)`: the end of the file can't be moved, so a truncated file never passes as
  complete. It can still release a genuine prefix of whole segments when streaming (section
  4.7, step 6).
- `header`: segments can't be moved to another file. The header holds every stanza, so a
  segment is tied to these recipients, as format 4's signature is.
- `pk_A`: a signature can't be moved to another sender's key.

**Secrecy and integrity** are exactly as in format 4. Stanzas, data keys, encryption and
seals don't change, and the segment signatures are inside the encrypted data. So outsiders
still can't tell who sent a file.

### 5.1 What survives which breaks

For "every released byte is the sender's":

| Broken | Format 4, buffered | First draft (tags), streaming | Format 5, streaming |
|---|---|---|---|
| Nothing, or any one algorithm | Survives | Survives | Survives |
| Recipient's private key stolen or shared | Survives | **Fatal** (F5-01) | Survives |
| All four KEMs | Survives | **Fatal** | Survives |
| Both signature schemes (or ML-DSA with SHA-2, or SLH-DSA with SHA-3) | Fatal | Fatal | Fatal |
| SHA-2 and SHA-3 | Fatal | Fatal | Fatal |

Format 5 streaming matches format 4 buffered in every row, and holds 16 MiB instead of the
whole file.

## 6. Tamarin model

[`proofs/format5_sender.spthy`](../../proofs/format5_sender.spthy) models signed segments.
The attacker may steal Ben's private key at any time, so can open the file and make valid
seals, may break either signature scheme, and chooses every segment Ana signs: content,
position and flag. The header has the real layout: stanzas, not the recipients' public
keys.

| Lemma | What it shows | Result |
|---|---|---|
| `segment_released` | The model works: an honest segment is released, with nothing broken or stolen | Verified (9 steps) |
| `stolen_key_opens_the_file` | A stolen recipient key really gives the attacker the file key | Verified (7 steps) |
| `both_signatures_broken_allow_forgery` | Breaking both signature schemes is fatal, as it should be | Verified (11 steps) |
| `segment_authentic` | **Every segment Ben releases as Ana's was signed by Ana for that header, position, flag and content, unless both signature schemes are broken, even if Ben's key is stolen** | Verified (18 steps) |

Tamarin 1.12.0 proves all four in about a second:

```bash
tools/check_proofs.sh proofs/format5_sender.spthy
```

Four weakened versions check that `segment_authentic` depends on each part of what is
signed. Each one is falsified, with a forged segment found:

| Weakened version | Attack found |
|---|---|
| The signature leaves out the header | A segment moved to another file (7 steps) |
| The signature leaves out the position | A segment moved to another position (8 steps) |
| The signature leaves out the last-segment flag | A segment passed off as the last, or as not the last (8 steps) |
| The reader checks only the ML-DSA signature | A forgery after breaking ML-DSA alone (9 steps) |

Not modelled:
- **The hashes in the summary.** Ana signs `G_j` itself. A second `G_j` with the same
  summary needs both hash families broken.
- **The four-KEM combiner.** It is one term here; `combiner.spthy` models it. The sender
  claim doesn't use it.
- **Several recipients**, the `signed` byte, and the block layer. Section 4.7 step 3
  handles the `signed` byte. The blocks are format 4's.

## 7. Moving to a compliant NTRU Prime

**Library.** Readers keep the current `sntrup-kem` 0.1.0-rc.0, pinned and renamed, for
format 3 and 4 files. Format 5 uses a version with the constants fixed. As of 2026-12-07,
[RustCrypto/KEMs#437](https://github.com/RustCrypto/KEMs/issues/437) is open and there is no
newer release. Until there is, the options are to wait, or to carry a patched copy of the
crate (three constants) in the repository, checked by `tools/check_ntru.py` in CI.

**Keys.** About 15% of NTRU Prime keys made by the current library don't match the
specification. A compliant library encapsulating to one of them would produce ciphertexts
its owner can't open. The sender can't tell from the public key, but the owner can, with
the private key. So:

- **Key cards get version 5** (`"ROPEWPUB" || 0x00 0x05`), meaning "this key's NTRU Prime
  part matches the specification".
- `ropework key upgrade` checks the **whole** NTRU Prime secret key against the
  specification: recompute every derived field (`f`, `1/g`, the stored public key and
  its hash) and compare, then round-trip an encapsulation with the fixed library. If all
  of that passes, it re-signs the same key as a version 5 card. If not, about one key in
  seven, it says the key must be rotated, using the existing rotation and revocation
  (SPEC section 4.2).
- **Senders write format 5 if every recipient's card is version 5.** Otherwise they fall
  back to format 4, warn, and name the card that caused it. They prefer the newest card
  for each key. A `--format 5` option refuses to fall back.
- Private key files keep their format. The NTRU Prime part is the full secret key, which
  includes the public key, so nothing about decryption changes.

**Why fall back, rather than mark NTRU Prime per stanza.** The review suggested a flag in
each stanza saying which NTRU Prime encoding it uses, so that one stale card doesn't move a
whole file back to format 4 (F5-04). With signed segments, falling back to format 4 no
longer costs any sender proof. Section 4.7 step 6 means the file is held until the end
rather than streamed, which costs memory, not security. A per-stanza flag would instead
carry the non-compliant NTRU Prime into the new format for good, with one more combination
to test. The fallback is the smaller risk.

**One key under two libraries.** After `key upgrade`, the same NTRU Prime key is used by
the old library for format 3 and 4 files and by the fixed one for format 5. Anyone can send
a format 4 file, so attacker-chosen ciphertexts reach both libraries' decapsulation.
A reaction attack that recovered the NTRU Prime key would count as that one KEM broken for
the key's files, not as a file opened, because the combiner needs all four. Both libraries
need implicit-rejection and error-uniformity tests. Old-library decapsulation should be
retired for version 5 keys once format 4 traffic stops.

## 8. Alternatives considered

**Per-recipient tags on every block (the first draft).** The sender signs the header at
the start, and every block carries a short MAC for each recipient, keyed from that
recipient's stanza. It released data every 64 KiB, but:
- whoever holds a recipient's private key can compute that recipient's tag keys, and so
  forge any sender's stream to them, with nothing broken (F5-01, shown in Tamarin);
- it added 32 bytes per recipient per block, up to 12.5%;
- it needed a hash-then-MAC change to the seals, a new assumption (T5-1).

**A commitment to all the data in the header.** The sender hashes every block and signs
the list up front. Readers can stream, but the sender needs the whole input before writing
the header, which breaks pipes.

**A signature on every block.** The two signatures take 34,419 bytes and about 0.15 s to
make. At 64 KiB per block, that would add 52% to the size and limit signed files to under
1 MB/s. Signed segments are the same idea at a size where the cost is 0.21%.

## 9. How the review's findings are handled

| Finding | Handling in this draft |
|---|---|
| F5-01 Key-compromise impersonation (High) | Gone: tags replaced by signed segments. Sender proof doesn't use any recipient secret (section 5, model lemma `segment_authentic` with key theft) |
| F5-02 Step 3 trusts an unauthenticated byte | Section 4.7 step 3 checks block 0's seal first, as format 4 now does |
| F5-03 Downgrade by the file | Section 4.7 step 6: only format 5 signed files may be streamed. A test vector is needed: a format 4 file changed by a co-recipient, given to a streaming reader, must release nothing |
| F5-04 One stale card downgrades every recipient | Loud fallback, newest card preferred, `--format 5` to refuse. The fallback costs streaming, not sender proof (section 7) |
| F5-05 Truncation releases a genuine prefix | Streaming is opt-in; holding everything is the default. Documented in section 4.7 step 6 |
| F5-06 Model gaps | The new model has key theft, the real header layout and position and flag binding. Several stanzas and the `signed` byte are still not modelled (section 6) |
| F5-07 Model's header named the recipient | The model now uses the real layout |
| T5-1 Hash-then-MAC | Gone: seals are unchanged from format 4 |
| T5-2 One NTRU Prime key under two libraries | Section 7 |
| T5-3 `check_key` coverage | Section 7: the whole secret key is checked, plus a round trip |
| T5-4 Header-level non-repudiation | A recipient can show a single signed segment, with the header, to others. Format 4 already reveals more with its whole-file signature. Deniability stays a non-goal |
| T5-5 Label registry | Section 4.1: a test that every label is distinct and 32 bytes long |
| T5-6 Tag length | Gone: no tags |

## 10. Open questions

1. Is 16 MiB the right segment size? Larger means less signing overhead and fewer
   signatures, and more buffering and latency. It could be a header field, but a fixed
   size is simpler and leaves nothing to choose.
2. Should signing run on several cores by default, so large signed files aren't limited
   to about 100 MiB/s?
3. Should `--stream` also be allowed when writing to a file, or only to a pipe?

## 11. Plan

1. Review this draft: a second adversarial pass on signed segments.
2. Write the full argument into docs/proof.md, and extend the model to several stanzas and
   the `signed` byte.
3. Implement behind the format version: readers open 3, 4 and 5; writers write 5 when every
   recipient allows it. Add `--stream` and `--format`.
4. Add format 5 test vectors, including the downgrade vector of F5-03, and extend
   `tools/check_spec.py` to reproduce them.
5. Key card version 5 and `ropework key upgrade`.
6. Switch NTRU Prime once a fixed library exists, or carry the patched copy.
