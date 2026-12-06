#!/usr/bin/env bash
# End-to-end check of a built ropework binary, as a user would run it.
#   tools/smoke.sh target/release/ropework
# CI runs it on Linux, macOS and Windows, and the release workflow runs it on every download
# before uploading it.
set -euo pipefail

bin="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT
cd "$work"
export ROPEWORK_PASSPHRASE="smoke test passphrase"

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo "== $*"; }

step "version"
"$bin" --version | grep -q "^ropework [0-9]" || fail "unexpected --version output"

step "keys"
"$bin" keygen --out ben > /dev/null
"$bin" keygen --out ana --no-passphrase > /dev/null
[ "$("$bin" fingerprint ben.pub | wc -w | tr -d ' ')" = 16 ] || fail "fingerprint is not 16 groups"

step "encrypt and decrypt a signed file spanning several blocks"
head -c 200000 /dev/urandom > data.bin
"$bin" encrypt data.bin --to ben.pub --from ana.key > /dev/null
"$bin" decrypt data.bin.rope --key ben.key --from ana.pub --out opened.bin | grep -q "Signed by the owner of ana.pub" \
  || fail "the sender was not confirmed"
cmp -s data.bin opened.bin || fail "decrypted data differs"

step "an empty file"
: > empty.txt
"$bin" encrypt empty.txt --to ben.pub > /dev/null
"$bin" decrypt empty.txt.rope --key ben.key --out empty.out > /dev/null
[ ! -s empty.out ] || fail "empty file came back non-empty"

step "a changed file is refused and leaves nothing behind"
cp data.bin.rope changed.rope
printf 'XXXXXXXX' | dd of=changed.rope bs=1 seek=30000 conv=notrunc 2> /dev/null
if "$bin" decrypt changed.rope --key ben.key --out changed.out 2> error.txt; then fail "accepted a changed file"; fi
grep -q "damaged, altered" error.txt || fail "unexpected error: $(cat error.txt)"
[ ! -e changed.out ] || fail "left a partial file behind"

step "the wrong sender is refused"
if "$bin" decrypt data.bin.rope --key ben.key --from ben.pub --out wrong.out 2> error.txt; then fail "accepted the wrong sender"; fi
grep -q "expected sender" error.txt || fail "unexpected error: $(cat error.txt)"

step "the wrong passphrase is refused"
if ROPEWORK_PASSPHRASE=wrong "$bin" decrypt data.bin.rope --key ben.key --out nope.out 2> error.txt; then fail "accepted a wrong passphrase"; fi
grep -q "wrong passphrase" error.txt || fail "unexpected error: $(cat error.txt)"

echo "smoke test passed"
