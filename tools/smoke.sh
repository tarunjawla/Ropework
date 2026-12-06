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
# Output is captured first: with pipefail, `cmd | grep -q` can fail when grep exits early.
version=$("$bin" --version)
grep -q "^ropework [0-9]" <<< "$version" || fail "unexpected --version output"

step "keys"
"$bin" keygen --out ben > /dev/null
"$bin" keygen --out ana --no-passphrase > /dev/null
[ "$("$bin" fingerprint ben.pub | wc -w | tr -d ' ')" = 16 ] || fail "fingerprint is not 16 groups"

step "encrypt and decrypt a signed file spanning several blocks"
head -c 200000 /dev/urandom > data.bin
"$bin" encrypt data.bin --to ben.pub --from ana.key > /dev/null
said=$("$bin" decrypt data.bin.rope --key ben.key --from ana.pub --out opened.bin)
grep -q "Signed by the owner of ana.pub" <<< "$said" || fail "the sender was not confirmed"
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

step "several recipients"
"$bin" keygen --out cleo --no-passphrase > /dev/null
"$bin" encrypt data.bin --to ana.pub --to cleo.pub --out shared.rope > /dev/null
"$bin" decrypt shared.rope --key ana.key --out for-ana.bin > /dev/null
"$bin" decrypt shared.rope --key cleo.key --out for-cleo.bin > /dev/null
cmp -s data.bin for-ana.bin || fail "ana got different data"
cmp -s data.bin for-cleo.bin || fail "cleo got different data"
if "$bin" decrypt shared.rope --key ben.key --out nope.bin 2> /dev/null; then fail "a non-recipient opened it"; fi

step "pipes and a passphrase file"
printf '%s\n' "$ROPEWORK_PASSPHRASE" > pass.txt
env -u ROPEWORK_PASSPHRASE "$bin" encrypt - --to ben.pub < data.bin 2> /dev/null \
  | env -u ROPEWORK_PASSPHRASE "$bin" decrypt - --key ben.key --passphrase-file pass.txt 2> /dev/null > piped.bin
cmp -s data.bin piped.bin || fail "data changed in a pipe"

step "inspect, and finding the right key among several"
said=$("$bin" inspect shared.rope --key ben.key --key cleo.key)
grep -q "Recipients: 2" <<< "$said" || fail "inspect miscounted recipients: $said"
grep -q "Opens with: cleo.key" <<< "$said" || fail "inspect didn't find the key: $said"
"$bin" decrypt shared.rope --key ben.key --key cleo.key --out found.bin > /dev/null
cmp -s data.bin found.bin || fail "data changed when trying several keys"

step "key cards: expiry, renewal, revocation and rotation"
"$bin" keygen --out dan --name "Dan Example" --expires 2y --no-passphrase > /dev/null
said=$("$bin" inspect dan.pub)
grep -q "Key card:    Dan Example" <<< "$said" || fail "card has no name: $said"
grep -q "Status:      valid" <<< "$said" || fail "new card not valid: $said"
"$bin" renew --key dan.key --card dan.pub --expires never --out dan-renewed.pub > /dev/null
grep -q "Expires:     never" <<< "$("$bin" inspect dan-renewed.pub)" || fail "renewal kept the expiry"
"$bin" revoke --key dan.key --card dan.pub --reason retired --out dan-retired.pub > /dev/null
if "$bin" encrypt data.bin --to dan-retired.pub --out no.rope 2> error.txt; then fail "encrypted for a revoked key"; fi
grep -q "revoked" error.txt || fail "unexpected error: $(cat error.txt)"
"$bin" rotate --key dan.key --card dan.pub --out dan2 --no-passphrase > /dev/null
new=$("$bin" fingerprint dan2.pub)
grep -q "$new" <<< "$("$bin" inspect dan2.replaces.pub)" || fail "old card doesn't name the new key"
"$bin" encrypt data.bin --to dan2.pub --out rotated.rope > /dev/null
"$bin" decrypt rotated.rope --key dan2.key --out rotated.bin > /dev/null
cmp -s data.bin rotated.bin || fail "the new key didn't work"

step "a recovery key"
"$bin" encrypt data.bin --to ana.pub --recovery cleo.pub --out recover.rope > /dev/null
"$bin" decrypt recover.rope --key cleo.key --out recovered.bin > /dev/null
cmp -s data.bin recovered.bin || fail "the recovery key couldn't open the file"

echo "smoke test passed"
