# Format 5 design review

Adversarial review of the format 5 proposal: [docs/design/format-5.md](../docs/design/format-5.md)
(untracked draft, 346 lines, read 2026-12-07) and its Tamarin model
[proofs/format5_sender.spthy](../proofs/format5_sender.spthy). Nothing is implemented, so
every finding is about the design and the model. Neither was edited. Proposed changes are
in this review, mainly in the recommendations section.

Evidence is either a Tamarin run on a variant of the proposal's model, kept in
[audit/format5/](format5/), or a reasoned argument from the draft's own definitions. The
variants were run with Tamarin 1.12.0 / Maude 3, the version the proposal used.

## Summary

| ID | Kind | Severity (design) | Title |
|---|---|---|---|
| F5-01 | Confirmed (Tamarin trace) | **High** for the use case format 5 exists for | Key-compromise impersonation: whoever holds the recipient's private key can forge streamed blocks "from" any sender who ever sent them a signed file |
| F5-02 | Confirmed (by construction; same bug fixed in format 4 today) | Low | Step 3 refuses on the `signed` byte before anything has authenticated it |
| F5-03 | Confirmed (spec gap) | Medium | Nothing stops a streaming reader from streaming format 3 and 4 files, which have no streaming sender proof. That is a downgrade |
| F5-04 | Likely | Medium | Any one stale or replayed version 4 card turns the whole file into format 4: a downgrade any co-recipient can trigger |
| F5-05 | Confirmed (inherent, under-documented) | Medium for `\| sh`-style consumers | Truncation releases a genuine prefix. The headline example pipes into `tar -x` |
| F5-06 | Confirmed (model gap) | — | The model can't express ordering, completeness, recipient key theft, the `signed` byte, several stanzas or sender privacy. Some claims in section 5 are therefore unproven |
| F5-07 | Model gap, checked: no attack | — | The model's signed header contains the recipient's public key. The real header doesn't. Re-proved without it: all six lemmas still verify |
| T5-1 … T5-6 | Theoretical | — | Hash-then-MAC assumptions, NTRU Prime key used under two libraries, `check_key` coverage, header-level non-repudiation, label registry, tag length |

Answers to the six open questions in section 8 of the proposal come after the findings.

**Bottom line.** The per-recipient tag construction does what the proposal's model says
under the model's assumptions: co-recipients and outsiders can't forge Ben's tags. But the
streaming guarantee rests on Ben's *private key* as much as on Ana's signature. So it is
weaker than format 4's buffered guarantee against a realistic event, the theft or sharing
of a recipient's key, not only the unrealistic one, all four KEMs broken. The proposal's
survival table and its step 7 omit this. Before choosing the tag design, compare it with
**signed segments** (F5-01, option B). They avoid KCI, survive all four KEMs broken while
streaming, need no per-recipient overhead and no hash-then-MAC change, at the cost of
releasing data a segment at a time.

---

## Confirmed

### F5-01 — Key-compromise impersonation of the sender (High)

* **Claim attacked.** Section 3: "Ben can forge tags for himself, but he is the reader, so
  that gains him nothing." Section 4.8 step 7: an end-signature failure in a stream "only
  happens if all four KEMs are broken (section 5) or the sender is faulty."
* **Attack.** Ben's tag keys come only from his stanza's KEM secrets and public data:
  `a1, a2 = KDF(TAG_KEY, s, PREFIX || c || pk || h)`. Anyone who can decapsulate Ben's
  stanza can compute them, and that includes anyone holding Ben's private key file.
  Mallory has Ben's key: stolen, a backup, a shared team key, a decrypting mail gateway,
  or a compromised server holding a deploy key. Mallory takes any signed format 5 header
  Ana ever sent to Ben, which she can see in transit or in storage. She keeps the header
  and Ana's `hsig` (she can decrypt block 0, because she can open the stanza), and writes
  new blocks with any content. She seals them with the data keys and tags them with Ben's
  tag keys. Ben's streaming reader checks `hsig` (genuine), the seal (valid) and his tag
  (valid), and releases Mallory's data as Ana's. The end signature fails, after the
  consumer has acted. Mallory can do the same live: she intercepts a new file from Ana
  and replaces its data.
* **Evidence.** [`audit/format5/variant_a_kci.spthy`](format5/variant_a_kci.spthy) is the
  proposal's model plus one rule, `Reveal_recipient`, which outputs Ben's four KEM private
  keys. Tamarin 1.12.0, 489 s:
  * `stolen_recipient_key_allows_forgery` (exists-trace): **verified, 33 steps**. A block
    Ana never tagged is accepted as Ana's, in a header Ana really signed, with **no
    algorithm broken**. The trace uses only `Make_recipient`, `Make_sender`, `Send_header`
    and `Reveal_recipient`. Ana never tags a single block.
  * `no_forgery_without_theft_or_breaks` (all-traces): verified, 142 steps. Without the
    theft or a break there is no forgery, so the theft is exactly what makes the
    difference.
  * In the proposal's own model, theft is indistinguishable from "all four KEMs broken",
    because `Break_*` outputs the recipient's private keys. The lemma
    `all_four_kems_broken_allow_forgery` *is* this attack, labelled as cryptanalysis.
* **Why it matters.**
  * In format 4 with buffering (today's CLI, C library, Python and `decrypt_verified`),
    sender proof depends only on Ana's signing keys, not on Ben's. Stealing Ben's key
    breaks confidentiality of files sent to Ben (SPEC §10 says so), but it does not let
    the thief make Ben accept content as Ana's.
  * Format 5 streaming adds that capability: a recipient-side compromise becomes sender
    impersonation towards that recipient, for every sender who ever sent a signed file.
    Revoking Ben's key doesn't stop it, because decryption never looks at cards. Ana's old
    headers never expire.
  * The settings that want streaming are where recipient keys are most exposed. One is
    automated consumers on servers, such as `ropework decrypt --from release.pub --out - |
    tar -x` on a deploy host. Another is shared team keys: there, any holder of the team
    key can forge Ana's stream to every other member.
* **What the proposal should say, at minimum.**
  * Add a row to the survival table in §5.1: "Recipient's private key stolen or shared:
    format 4 buffered survives; format 5 streaming **fatal**; format 5 at the end
    survives."
  * Correct step 7 of §4.8.
  * Change the claim in §3.
* **Options.**
  * **A. Keep tags, contain the damage.**
    * Document the KCI.
    * Never stream by default (Q5).
    * Put an issue time in the signed header and have streaming readers refuse headers
      older than a limit. That stops the thief from replaying old headers offline, but not
      a thief who can intercept live traffic.
    * Recommend separate decryption keys for automated consumers.
  * **B. Signed segments instead of tags** (recommended to evaluate before choosing).
    * The sender buffers the data in segments of size `L`, with `L` in the signed header,
      for example 4 to 16 MiB. After each segment, the sender signs
      `SEG_LABEL || H(header || pk_A || u64(j) || u8(last) || segment_j)` with both
      schemes, and places the signature in the data after the segment.
    * The reader buffers one segment, at most `L` bytes in memory or a temporary file,
      checks its signature, and releases it.
    * Sender proof then never depends on any KEM or on Ben's key: it is KCI-resistant and
      survives all four KEMs broken while streaming. The "fatal" cell in §5.1 becomes
      "survives".
    * No per-recipient overhead, no 255-recipient +12.5%, no hash-then-MAC change, and no
      need for the end signature: the last segment's signature with `last = 1` replaces
      it.
    * Cost: 34,419 bytes and about 0.15 s of signing per segment. That is 0.2% size at
      16 MiB, and about 100 MiB/s of signing on one core, which can overlap with
      encryption. Data is released per segment rather than per 64 KiB block.
    * The sender needs `L` bytes of buffer, which the proposal's goal 1 ("they don't need
      to know the whole input") still allows.
  * **C. Both.** Tags for low-latency release, plus signed segments that bound how much
    forged data a key thief can push before detection. This is more complex. It only
    makes sense if per-block latency is a hard requirement.

### F5-02 — Step 3 trusts an unauthenticated byte (Low)

* **Claim attacked.** §4.8 step 3: "If the reader requires sender `A` and `signed` is 0,
  reject the file now, before reading any block."
* **Problem.** In format 5, as in format 4, nothing authenticates the header's `signed`
  byte before block 0. The data keys are derived from the header, so block 0's seal is
  the first check that covers it. `hsig` would also cover it, but `hsig` is inside
  block 0.
* **Attack.** Flip `signed` from 1 to 0 in a genuine signed file from Ana. Step 3 then
  reports "not from Ana" instead of "damaged". Nothing is released, but the verdict is
  wrong, and a reader that logs or acts on "wrong sender" is misled.
* **Evidence.** This is exactly the flaw found in the first RW-AUDIT-01 fix for format 4
  today. The project's `open_signed_file` fuzz target found it in 5 executions with the
  input `0a 00 01`. See SECURITY_REMEDIATION.md, RW-AUDIT-01. The fixed format 4 rule (SPEC
  §9 step 6) checks block 0's seal before refusing.
* **Fix.** Use format 4's corrected rule. If the reader requires a sender and `signed` is
  0, read block 0, check its seal, and refuse with "wrong sender" only if the seal holds.
  Release nothing either way.

### F5-03 — Version downgrade by the file (Medium)

* **Problem.** The proposal defines streaming release only for format 5 (§4.8 step 6).
  Readers must still open formats 3 and 4 (§9 step 3). An attacker chooses the format by
  choosing the file. If a reader asked to stream with a required sender (`--from … --out
  -` with streaming enabled, or a library "streaming verified" call) treats a format 4
  file the same way, the RW-AUDIT-01 behaviour returns. A co-recipient of a genuine format
  4 file from Ana changes its blocks for Ben (format 4's documented limit), and Ben's
  stream releases them before the end signature fails.
* **Why "confirmed".** The spec has no rule against this. Today's format 4
  `decrypt_stream` *does* stream signed data before verifying, so the obvious
  implementation dispatches on the version byte and streams.
* **Fix.** Add a rule to §4.8: "Release data before the end of the file only for format 5
  signed files whose `hsig` and tags pass. Format 3 and 4 files are held until the end
  signature passes, or refused when the caller asked for streaming." Add a test vector: a
  format 4 file signed by Ana and changed by a co-recipient, given to a streaming reader,
  must release nothing.

### F5-05 — Truncation releases a genuine prefix (Medium for exec-style consumers)

* **Problem.** §4.8 step 6 is accurate: every released byte came from Ana, in order. But
  an attacker who drops the tail of the stream (any network or storage attacker) makes
  the reader release a *prefix* of Ana's data and fail only at the end. For `| tar -x`,
  that is a partial extraction. For `| sh`, a script cut short. The cut can only fall on a
  block boundary, which is known in advance: data offsets `65,536·k − 34,419`.
* **Format 4 comparison.** Streaming format 4 has the same issue. Buffered format 4 does
  not.
* **Fix.** This is inherent to streaming. Document it next to the streaming option, and
  keep §1's examples honest: `tar -x` of a partial archive is often silent. Signed
  segments (F5-01 B) narrow the cut points to segment boundaries but don't remove them.

### F5-06 — What the model does not show (model gap)

The proposal's model proves per-block authenticity. It cannot express, and so does not
support, these parts of the design's claims:

1. **Ordering and completeness.** `Send_block` tags any term `x` the attacker supplies,
   with no counter and no uniqueness per index. So `block_authentic` only says "Ana tagged
   this `x` at some point". It does not say that the accepted sequence is a prefix of
   Ana's sequence, in order, with `last` meaning last. Index and `last` live inside the
   opaque `x`. Suggested lemma: model `x = <i, last, C>` with a per-file counter fact, and
   prove that accepted blocks form a prefix of the sent ones.
2. **Recipient key theft.** There is no reveal rule. Theft is only reachable as "all four
   KEMs broken", which hides F5-01. A `Reveal_recipient` rule should be standard (see
   variant A).
3. **The `signed` byte, `n` and the prefix** are not in the modelled header. F5-02 is
   invisible to the model.
4. **Several stanzas.** There is one stanza. A co-recipient is approximated by an
   attacker who knows the file key. That is sound for the shared seals, but the
   co-recipient's own stanza and tag keys, which she legitimately has, are not modelled.
   I found no attack here: Ben uses the stanza his key opens, and a co-recipient's tag
   keys are independent. But it is unproven, and the proposal lists it as future work.
5. **Sender privacy.** The model sends `hsig` in the clear. §3's claim that "the file
   still doesn't reveal its sender to anyone but its recipients" has no lemma. By
   inspection it holds: `hsig` is under the data keys, and nothing else depends on
   `pk_A`. See T5-4 for a weaker leak.
6. **Hash breaks are all-or-nothing per family.** The model can't separate collision
   resistance from PRF security, which is exactly the question §5 raises about hashing
   blocks first. See T5-1.
7. **The end signature** is not modelled. "Sender proof survives all four KEMs broken
   once the whole file has been read" rests on format 4's existing argument, not on this
   model.

### F5-07 — The model's signed header names the recipient; the real one doesn't

In the model, `hdr = <'ROPEWORK5', c, pk>`, so Ana's header signature covers Ben's public
key. The real header (§4.3) is `PREFIX || signed || n || stanzas`: the recipients' public
keys never appear. They are bound only through the tag-key and wrap transcripts. The model
therefore proves a stronger binding than the design has.

[`audit/format5/variant_b_real_header.spthy`](format5/variant_b_real_header.spthy) removes
`pk` from the signed header, keeps it in the tag-key transcript as §4.4 specifies, and
re-proves all six lemmas. Result: **all six verified** in 170 s (`block_authentic` in
1,352 steps, `tag_keys_secret` in 174). The binding through the tag-key transcript is
enough, and the abstraction hides no attack. The model should still use the real layout,
so that later changes are checked against what will be implemented.

---

## Likely

### F5-04 — One stale card downgrades every recipient (Medium)

* **Problem.** §7: "Senders write format 5 only if every recipient's card is version 5,
  and format 4 otherwise."
  * Cards are self-signed, and an old version 4 card of the same key stays valid until it
    expires. So anyone who can give Ana a card can replay Ben's old version 4 card: a key
    server, a mail thread, a co-recipient. A co-recipient can simply not upgrade.
  * Either way, every recipient of that file loses format 5's streaming proof and
    per-recipient tags. Inside format 4, a co-recipient can again change blocks for the
    others until the end signature.
* **Impact.** With F5-03's reader rule, this becomes availability and performance (the
  file is held, not streamed), not authenticity. Without it, the downgrade is an
  authenticity bypass.
* **Fix.** Treat the format choice as a security decision:
  * Warn loudly on fallback, and name the card that caused it.
  * Prefer the newest card for a key.
  * Allow a "format 5 or fail" sender option.
  * Better, decouple NTRU Prime compliance from format 5 (Q6).

---

## Theoretical

* **T5-1 — Hashing blocks first adds an assumption (§4.6, Q3).**
  * Format 4 seals need only that one of HMAC-SHA-512 and HMAC-SHA3-256 is a PRF. HMAC's
    PRF security doesn't need collision resistance.
  * Format 5 seals and tags need that too, *and* that `d = SHA-512 || SHA3-512` resists
    collisions or second preimages. So there are worlds, such as practical collisions in
    both families with HMAC still a PRF (as with HMAC-MD5 today), where format 4 seals
    survive and format 5's don't. The survival table hides this, because "broken" is
    all-or-nothing.
  * In practice, for this design, an attacker without the sender's cooperation needs
    *second* preimages. To use mere collisions, they would have to choose ciphertext
    blocks the sender later seals. The sender encrypts with a keystream from a fresh file
    key that even a co-recipient learns only afterwards, so they can't.
  * Recommendation: accept, but state it precisely in §5, and consider keeping format 4's
    whole-block seals for unsigned files. Those gain nothing from the digest, and the
    proposal's goal 4 says unsigned files should cost the same.
* **T5-2 — One NTRU Prime key under two libraries (§7).**
  * After `key upgrade`, the same private key is decapsulated by the old library for
    format 3 and 4 files and by the fixed one for format 5. Anyone can send a format 4
    file, so attacker-chosen ciphertexts reach the old library's decapsulation
    indefinitely.
  * The reader picks the library from the version byte, which is unauthenticated until
    the stanza seal. An attacker can therefore run either library's decapsulation on a
    ciphertext of their choice.
  * A failure in one KEM can't open a file, because the combiner needs all four. But a
    reaction attack that recovered the NTRU Prime key would count as one KEM broken for
    all of that key's files.
  * Recommendation: record this in the threat model, keep implicit rejection and
    error-uniformity tests for both libraries, and plan to retire old-library
    decapsulation for keys whose cards are version 5 once format 4 traffic stops.
* **T5-3 — `check_key` must check the whole NTRU Prime secret key, not only the public
  key encoding.** The secret key stores the public key and a hash of it, used in implicit
  rejection, along with `f` and `1/g`. Before `key upgrade` issues a version 5 card,
  `check_key` should recompute every derived field with the specification's arithmetic
  and compare it. It should also round-trip a fixed-library encapsulation. A dishonest
  owner can still get a version 5 card for a bad key, but only to their own loss: files to
  them would not open.
* **T5-4 — Header-level non-repudiation.** `hsig` signs only the header. A recipient can
  show a third party that Ana sent *some* file to the holders of these stanzas, without
  showing the content. Deniability is a non-goal and format 4 already reveals more with
  the end signature, so this is informational. Mention it in §10's list.
* **T5-5 — Label registry.** Format 5 adds three 32-byte labels (`HEAD_LABEL`,
  `SIGN_LABEL`, `TAG_KEY`).
  * I checked them against every label in the code: `LABEL_V3`, `LABEL_V4`, `WRAP`,
    `DATA`, `PLUGIN`, `V3`, `CARD_LABEL` and `REVOCATION_LABEL`. All are distinct and all
    are exactly 32 bytes, and all signatures go through the same `Summary`. So I found no
    cross-format or card/file signature confusion.
  * Recommendation: a unit test asserting that all labels are distinct and 32 bytes long,
    so a later label can't collide.
* **T5-6 — 16-byte halves (§5, Q2).** With neither hash family broken, a forger must hit
  both halves: 2^-256 per try. With one family broken, 2^-128 per online try, and Grover
  doesn't apply to online tries. Multi-target doesn't help beyond `q/2^128` in total.
  Sound. The draft's bound `q_D/2^128` is the one-family-broken case and should say so.

## Checked, no problem found

* **Forgery by a co-recipient or an outsider without Ben's key.** Not possible without
  breaking both signature schemes, all four KEMs or both hash families. The proposal's
  `block_authentic` covers this, and variant A's all-traces lemma re-proves it with theft
  as the only extra way.
* **Cross-file and cross-stanza tag keys.** `h` binds the tag keys to the whole header,
  including every stanza, `n` and `signed`. Distinct labels separate them from wrap and
  data keys. Every transcript field is fixed-length, so plain concatenation in `derive` is
  unambiguous.
* **Reordering.** The index is inside `d_i`.
* **Swapping tags between recipients.** Ben's tag is at his stanza's position and under
  his keys. Changing someone else's tag only breaks their copy, which anyone who changes
  bytes can already do.
* **Forwarding a signed file to someone else** (the classic sign-then-encrypt problem).
  Ana's `hsig` and end signature cover the header, which contains the stanzas, so a
  recipient can't re-address Ana's signature to a new recipient. This is as in format 4.
* **Cross-format signature reuse.** Labels differ (T5-5), and format 4's end signature
  can't be passed off as a format 5 `hsig` or the reverse.
* **Sender privacy against outsiders.** `hsig` is encrypted under the data keys. Tags are
  keyed with secrets and reveal nothing about `pk_A`.

---

## Answers to the open questions (§8)

1. **Header signature in block 0, or its own record?**
   * Block 0 is fine, and simpler: block 0's seal and Ben's tag already authenticate it,
     and it stays hidden from outsiders. A separate record would need its own seal and
     tag rules.
   * Specify that a signed file's `D` must be at least `2 · SIGNATURE` bytes (as format 4
     step 6 does for one signature), and that `hsig` is checked before *any* of block 0's
     31,117 data bytes is released.
   * If signed segments (F5-01 B) are adopted, the question goes away: the first segment
     carries its own signature.
2. **16-byte halves?** Enough (T5-6). Keep the 32-byte halves for the shared seal.
3. **MAC a digest?**
   * For signed files, accept it, with the assumption stated precisely (T5-1).
   * For unsigned files, keep format 4's whole-block seals. They cost the same and need
     no new assumption.
   * Signed segments would make the question moot: no per-recipient MACs at all.
4. **Check the tag when no sender is required?** Yes, always, for signed files. It costs
   two tiny HMACs per block. It gives every reader of a signed file protection against a
   co-recipient changing blocks, which format 4 only catches at the end. The CLI should
   still say "signed, sender not checked" when no sender was given. Don't present a passing
   tag as sender proof: without the `hsig` check, it shows only "made by whoever made
   stanza r".
5. **Stream by default with `--from --out -`?** **No.** Keep holding the data until the end
   signature, as now, and make streaming an explicit option, for example `--stream`.
   Document three caveats:
   * F5-01: the holder of your key can forge a stream from anyone who ever sent you a
     signed file.
   * F5-05: truncation releases a genuine prefix.
   * The "all four KEMs broken" case shows only at the end.

   With signed segments the default could be "stream by segment", because the first and
   third caveats go away.
6. **Mixed recipient sets.**
   * Falling back to format 4 lets one stale or replayed card remove the streaming proof
     for everyone (F5-04).
   * Prefer decoupling: a per-stanza NTRU Prime encoding flag, bound into that stanza's
     wrap and tag-key transcripts and so covered by `hsig`. The reader uses its own
     key's card version to pick the library, and refuses a flag that doesn't match its
     key.
   * This costs one more combination to test. It keeps the streaming proof independent of
     the slowest recipient's upgrade.

## Recommendations, in order

1. Decide between per-recipient tags and signed segments with F5-01 in view. If tags stay,
   add the KCI row to §5.1, correct §3 and §4.8 step 7, and add a recipient-key reveal
   rule to the model.
2. Use format 4's corrected unsigned-file rule in §4.8 step 3 (F5-02).
3. Add the reader rule that only format 5 may be released before the end (F5-03), and a
   test vector for it.
4. Make fallback to format 4 loud and avoidable, or decouple NTRU Prime per stanza
   (F5-04, Q6).
5. Extend the model:
   * the real header layout (F5-07);
   * ordering and completeness lemmas;
   * several stanzas;
   * the `signed` byte;
   * a reveal rule (F5-06).
6. State the digest assumption precisely, and keep whole-block seals for unsigned files
   (T5-1).
7. Before `key upgrade` ships: whole-secret-key `check_key` (T5-3), and error-uniformity
   tests for both NTRU Prime libraries (T5-2).
8. Never stream by default; document truncation (F5-05, Q5).

## Reproducing

```bash
tamarin-prover --prove audit/format5/variant_a_kci.spthy
```

```bash
tamarin-prover --prove audit/format5/variant_b_real_header.spthy
```

On this machine, variant A took 489 s and variant B 170 s. The proposal's own model
was not re-run here. Its author reports all six lemmas verified in about 150 s.
