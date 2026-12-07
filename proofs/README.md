# Machine-checked model of the key combiner

[`combiner.spthy`](combiner.spthy) models how a format 4 stanza gives a recipient the file
key (SPEC.md sections 5 and 6), for the [Tamarin prover](https://tamarin-prover.com). Run:

```bash
tools/check_proofs.sh proofs/combiner.spthy      # fails unless every lemma is verified
tamarin-prover interactive proofs/               # explore the proofs in a browser
```

CI runs it with Tamarin 1.12.0 on every push. All five lemmas take under a minute.

## What is proved

The attacker controls the network and may break any of these at any time:

- **a KEM**, which gives up every recipient's private key for it;
- **a hash family**, which gives the attacker every HMAC output computed with it, by the
  sender or the recipient, without needing the input.

| Lemma | Kind | Result |
| --- | --- | --- |
| `stanza_opens` | The model works: an honest stanza opens, with nothing broken | Verified |
| `all_four_kems_broken_reveals_the_key` | Breaking all four KEMs is fatal, as it should be | Verified |
| `both_hashes_broken_reveal_the_key` | Breaking SHA-2 and SHA-3 is fatal, as it should be | Verified |
| `file_key_secret` | **The file key stays secret unless all four KEMs are broken, or both hash families are** | Verified |
| `stanza_cannot_be_changed` | **No one can change the rest of an honest stanza, keeping its ciphertexts and recipient, so that it delivers a different file key**, under the same conditions | Verified |

The three "fatal" lemmas matter as much as the claims. They show the model's attacker is
strong enough to win when the design says it should, so the secrecy proof isn't true just
because the attacker can't do anything.

Breaking SHA-3 in reality also breaks ML-KEM and HQC, because they use it inside. The
model lets the attacker break those KEMs separately at any time, so every such
combination is covered: the proof allows any set of KEMs to be broken alongside one hash
family.

## Proposed format 5: signed segments

[`format5_sender.spthy`](format5_sender.spthy) models a **proposal**, not the current
format: the sender signs every 16 MiB segment of the data, so a reader can check the sender
of each segment before releasing it ([docs/design/format-5.md](../docs/design/format-5.md)).
All four of its lemmas are verified in about a second. The main one, `segment_authentic`,
says every segment Ben releases as Ana's was signed by Ana for that file, position, flag
and content, unless both signature schemes are broken. It holds even if Ben's private key
has been stolen, which a first draft with per-recipient tags did not survive (finding F5-01
in [audit/FORMAT5_DESIGN_REVIEW.md](../audit/FORMAT5_DESIGN_REVIEW.md)). The model isn't
run in CI until format 5 is adopted.

## What it doesn't show

This is a symbolic model. It checks the *structure* of the combiner against an attacker who
can only do what the rules allow. It is not a computational proof, and it doesn't replace
[docs/proof.md](../docs/proof.md). In particular:

- **Hashes are perfect.** A hash that isn't broken is a random function. Partial breaks,
  such as collisions or length extension, aren't modelled. A broken family is modelled by
  leaking its outputs, not by inverting it.
- **KEMs are perfect or broken.** Chosen-ciphertext attacks on a weak KEM, decryption
  failures and implicit rejection are idealised: decapsulating a made-up ciphertext gives
  a value no one else can compute.
- **Moving a key to another stanza.** A stronger lemma would say that an honest file key
  is only ever accepted from that sender's stanza, with the same ciphertexts and recipient.
  Tamarin did not finish that proof within 15 minutes, which is common with XOR. It is
  argued in docs/proof.md section 3 instead, and is left open here.
- **One stanza, one recipient.** Files with several stanzas, the data blocks, their seals,
  signatures and key files are not in the model. docs/proof.md covers them.
- **XOR is exact.** Tamarin's XOR theory treats `W = F XOR w1` as an exact one-time pad.
  Lengths and the truncation of SHA-512 aren't modelled.
- **No side channels**, and nothing about the code: this is a model of the specification.
  The Rust code is checked against the specification by test vectors and a second
  implementation (tools/check_spec.py).
