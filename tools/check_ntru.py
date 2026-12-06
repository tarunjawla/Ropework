#!/usr/bin/env python3
"""A second implementation of Streamlined NTRU Prime sntrup1277 decapsulation, in Python.

Ropework's NTRU Prime library (`sntrup-kem`) is a release candidate with no audit, and
fuzzing has already found a bug in it. This file is written from the NTRU Prime round 3
specification (https://ntruprime.cr.yp.to/nist/ntruprime-20201007.pdf, and the reference
code in SUPERCOP), not from the Rust code, and checks the library against it:

    python3 tools/check_ntru.py vectors/ntru-prime/sntrup1277.txt

Each line of the vector file is a private key, a ciphertext, the shared secret, and the
shared secret for the same ciphertext with its first byte changed (implicit rejection),
all made by the Rust library. For each line this checks that:

  - the private key is well formed: the public key inside it is h = g / (3f) for a small g,
    and v = 1/g in R3;
  - decapsulating the ciphertext gives the same shared secret;
  - decapsulating the damaged ciphertext gives the same rejection secret, which depends on
    the random value rho in the private key.
"""
import hashlib
import sys

P, Q, W = 1277, 7879, 492
Q12 = (Q - 1) // 2
SMALL_BYTES = (P + 3) // 4
RQ_BYTES = 2067
ROUNDED_BYTES = 1815
HASH_BYTES = 32


# Encoding (specification section 3.5: Encode and Decode).


def encode(values, moduli):
    if not moduli:
        return b""
    out = bytearray()
    if len(moduli) == 1:
        r, m = values[0], moduli[0]
        while m > 1:
            out.append(r % 256)
            r, m = r // 256, (m + 255) // 256
        return bytes(out)
    values2, moduli2 = [], []
    for i in range(0, len(moduli) - 1, 2):
        m, r = moduli[i] * moduli[i + 1], values[i] + moduli[i] * values[i + 1]
        while m >= 16384:
            out.append(r % 256)
            r, m = r // 256, (m + 255) // 256
        values2.append(r)
        moduli2.append(m)
    if len(moduli) % 2:
        values2.append(values[-1])
        moduli2.append(moduli[-1])
    return bytes(out) + encode(values2, moduli2)


def decode(data, moduli):
    if not moduli:
        return []
    if len(moduli) == 1:
        return [int.from_bytes(data, "little") % moduli[0]] if moduli[0] > 1 else [0]
    k, bottom, moduli2 = 0, [], []
    for i in range(0, len(moduli) - 1, 2):
        m, r, t = moduli[i] * moduli[i + 1], 0, 1
        while m >= 16384:
            r, t, k, m = r + data[k] * t, t * 256, k + 1, (m + 255) // 256
        bottom.append((r, t))
        moduli2.append(m)
    if len(moduli) % 2:
        moduli2.append(moduli[-1])
    top = decode(data[k:], moduli2)
    out = []
    for i in range(0, len(moduli) - 1, 2):
        r, t = bottom[i // 2]
        r += t * top[i // 2]
        out += [r % moduli[i], (r // moduli[i]) % moduli[i + 1]]
    if len(moduli) % 2:
        out.append(top[-1])
    return out


def rq_decode(data):
    return [x - Q12 for x in decode(data, [Q] * P)]


def rq_encode(poly):
    return encode([x + Q12 for x in poly], [Q] * P)


def rounded_encode(poly):
    return encode([(x + Q12) // 3 for x in poly], [(Q + 2) // 3] * P)


def rounded_decode(data):
    return [3 * x - Q12 for x in decode(data, [(Q + 2) // 3] * P)]


def small_encode(poly):
    out = bytearray()
    for i in range(0, P - P % 4, 4):
        out.append(sum((poly[i + j] + 1) << (2 * j) for j in range(4)))
    out.append(poly[-1] + 1)  # p = 1 mod 4: one coefficient left over
    return bytes(out)


def small_decode(data):
    out = []
    for byte in data[: P // 4]:
        out += [((byte >> (2 * j)) & 3) - 1 for j in range(4)]
    out.append((data[P // 4] & 3) - 1)
    return out


# Arithmetic in Z[x] / (x^p - x - 1), modulo q or 3, with balanced representatives.


def balanced(x, m):
    x %= m
    return x - m if x > m // 2 else x


def freeze_q(x, bug):
    """x mod q, from -(q-1)/2 to (q-1)/2. With `bug`, as sntrup-kem 0.1.0-rc.0 does it: its
    reduction constant for q = 7879 is 34064 where round(2^28 / q) = 34070, so the one value
    -3939 comes out as 3940, which is one more than the largest it should give."""
    x = balanced(x, Q)
    return 3940 if bug and x == -Q12 else x


def multiply(a, b, m, bug=False):
    """a * b mod (x^p - x - 1) and mod m. Packs each polynomial into one big integer, so
    Python's fast multiplication does the work."""
    slot = 40  # each product coefficient is below p * m^2 < 2^38
    pack = lambda poly: int.from_bytes(  # noqa: E731
        b"".join((c % m).to_bytes(slot // 8, "little") for c in poly), "little"
    )
    raw = (pack(a) * pack(b)).to_bytes((2 * P) * slot // 8, "little")
    c = [int.from_bytes(raw[i : i + slot // 8], "little") for i in range(0, len(raw), slot // 8)]
    for d in range(2 * P - 2, P - 1, -1):  # x^d = x^(d-p) * (x + 1)
        c[d - P + 1] += c[d]
        c[d - P] += c[d]
    if m == Q:
        return [freeze_q(x, bug) for x in c[:P]]
    return [balanced(x, m) for x in c[:P]]


def hash_prefix(b, data):
    return hashlib.sha512(bytes([b]) + data).digest()[:HASH_BYTES]


# The KEM (specification section 3.6, and kem.c in the reference code).


def hide(r, pk, cache, bug):
    """Encrypt r for pk: the rounded product, then a hash that confirms r."""
    r_enc = small_encode(r)
    hr = multiply(rq_decode(pk), r, Q, bug)
    rounded = [x - balanced(x, 3) for x in hr]
    confirm = hash_prefix(2, hash_prefix(3, r_enc) + cache)
    return rounded_encode(rounded) + confirm, r_enc


def parse(sk):
    f, v = small_decode(sk[:SMALL_BYTES]), small_decode(sk[SMALL_BYTES : 2 * SMALL_BYTES])
    pk = sk[2 * SMALL_BYTES : 2 * SMALL_BYTES + RQ_BYTES]
    rho = sk[2 * SMALL_BYTES + RQ_BYTES : 3 * SMALL_BYTES + RQ_BYTES]
    cache = sk[3 * SMALL_BYTES + RQ_BYTES :]
    return f, v, pk, rho, cache


def decapsulate(sk, c, bug=False):
    f, v, pk, rho, cache = parse(sk)
    # Decrypt: e = 3fc in R3, then r = ev, which must have weight w.
    cf = multiply(rounded_decode(c[:ROUNDED_BYTES]), f, Q, bug)
    e = [balanced(freeze_q(3 * x, bug), 3) for x in cf]
    ev = multiply(e, v, 3)
    if sum(1 for x in ev if x) == W:
        r = ev
    else:
        r = [1] * W + [0] * (P - W)
    # Re-encrypt, and use rho instead of r if the ciphertext doesn't match (implicit
    # rejection). Python compares in variable time; this is a check, not for real keys.
    again, r_enc = hide(r, pk, cache, bug)
    if again == c:
        return hash_prefix(1, hash_prefix(3, r_enc) + c)
    return hash_prefix(0, hash_prefix(3, rho) + c)


def times_x(poly):
    return [poly[-1]] + [poly[0] + poly[-1]] + poly[1:-1]


def check_key(sk, bug=False):
    """The public key is g / (3f) for a small g, v = 1/g in R3, and the cache matches.

    With `bug`, the public key may be the one sntrup-kem 0.1.0-rc.0 writes when a coefficient
    of h comes out as 3940 (see freeze_q): the encoder then carries the extra q into the next
    coefficient, so the key decodes as h + x^k. This finds that k and checks that encoding
    the library's h, 3940 included, gives exactly these bytes."""
    f, v, pk, _, cache = parse(sk)
    assert small_encode(f) == sk[:SMALL_BYTES], "f isn't in canonical form"
    assert sum(1 for x in f if x) == W, "f doesn't have weight w"
    assert cache == hash_prefix(4, pk), "wrong cache"
    h = rq_decode(pk)
    f3 = [3 * x for x in f]
    g = multiply(h, f3, Q)
    small = lambda poly: all(x in (-1, 0, 1) for x in poly)  # noqa: E731
    if small(g):
        assert rq_encode(h) == pk, "public key isn't in canonical form"
    else:
        assert bug, "h * 3f is not small"
        shifted = f3
        for k in range(P):  # g = 3f(h' - x^k) = g' - 3f x^k
            if small([a - b for a, b in zip(g, shifted)]):
                break
            shifted = times_x(shifted)
        else:
            raise AssertionError("h * 3f is not small, and not because of the known bug")
        g = [a - b for a, b in zip(g, shifted)]
        values = [x + Q12 for x in h]
        values[k] -= 1
        carried = [j for j in range(P) if values[j] == 0 and j != k]
        assert any(
            encode(values[:j] + [Q] + values[j + 1 :], [Q] * P) == pk for j in carried
        ), "the public key isn't h, even with the known bug"
    assert multiply(g, v, 3) == [1] + [0] * (P - 1), "v is not 1/g in R3"


def check(sk, c, k, k_damaged, bug):
    """None if the line matches, or what doesn't match."""
    damaged = bytes([c[0] ^ 1]) + c[1:]
    try:
        check_key(sk, bug)
    except AssertionError as error:
        return str(error)
    if decapsulate(sk, c, bug).hex() != k:
        return "wrong shared secret"
    if decapsulate(sk, damaged, bug).hex() != k_damaged:
        return "wrong secret for the damaged ciphertext"
    return None


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    lines = [line.split() for line in open(sys.argv[1]) if line.strip() and not line.startswith("#")]
    exact, known, failed = 0, [], []
    for number, (sk, c, k, k_damaged) in enumerate(lines, start=1):
        sk, c = bytes.fromhex(sk), bytes.fromhex(c)
        assert len(sk) == 3059 and len(c) == 1847, f"line {number}: wrong lengths"
        problem = check(sk, c, k, k_damaged, bug=False)
        if problem is None:
            exact += 1
        elif check(sk, c, k, k_damaged, bug=True) is None:
            known.append(f"{number} ({problem})")
        else:
            failed.append(f"line {number}: {problem}")
    print(f"{sys.argv[1]}: {exact} of {len(lines)} match the specification")
    if known:
        print(
            f"  {len(known)} differ only because of the known sntrup-kem 0.1.0-rc.0 bug, where "
            f"-3939 mod q comes out as 3940: lines {', '.join(known)}"
        )
    for line in failed:
        print(f"  FAILED {line}")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
