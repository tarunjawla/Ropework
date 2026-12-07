#!/usr/bin/env bash
# RW-AUDIT-06: the macOS keychain plugin overwrites an existing item (`-U`), so locking a
# second key under the same item name destroys the first key's unlock secret. The
# documented rotation, `ropework rotate --lock-with macos-keychain:NAME`, does exactly that
# when NAME is reused, and the old private key (which rotate says to keep, "to open files
# sent to the old key") can never be opened again.
#
# The real keychain is never touched: a stand-in `security` command, first on PATH, keeps
# items as files in a temporary folder and implements only the two calls the plugin makes.
# The secret-service plugin has the same pattern (`secret-tool store` replaces an item with
# the same attributes); it is not exercised here.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
bin=${ROPEWORK:-$repo/target/release/ropework}
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
mkdir -p "$work/mock" "$work/store"

cat > "$work/mock/security" <<'MOCK'
#!/bin/sh
# Stand-in for macOS `security`: just enough for ropework-plugin-macos-keychain.
store=${MOCK_STORE:?}
if [ "${1:-}" = "-i" ]; then
  while read -r cmd rest; do
    [ "$cmd" = "add-generic-password" ] || continue
    set -- $rest
    acct= ; pw= ; update=0
    while [ $# -gt 0 ]; do
      case $1 in -U) update=1 ;; -a) acct=$2; shift ;; -w) pw=$2; shift ;; -s) shift ;; esac
      shift
    done
    # Like the real `security -i`: a failed command is reported, and the next one runs.
    if [ -e "$store/$acct" ] && [ $update -eq 0 ]; then echo "already exists" >&2; continue; fi
    [ -e "$store/$acct" ] && echo "mock: item '$acct' replaced" >&2
    printf '%s' "$pw" > "$store/$acct"
  done
  exit 0
fi
if [ "${1:-}" = "find-generic-password" ]; then
  while [ $# -gt 0 ]; do [ "$1" = "-a" ] && acct=$2; shift; done
  # Like the real command: a missing item is an error (status 44).
  [ -e "$store/$acct" ] || { echo "security: The specified item could not be found." >&2; exit 44; }
  cat "$store/$acct"; echo; exit 0
fi
echo "mock security: unsupported $*" >&2; exit 2
MOCK
chmod +x "$work/mock/security"
export MOCK_STORE="$work/store"
export PATH="$work/mock:$repo/plugins:$PATH"
cd "$work"

echo "== Ana makes a key locked by the keychain item 'me', as in the plugin's own example"
"$bin" keygen --out old --lock-with macos-keychain:me >/dev/null
echo "hello" > note.txt
"$bin" encrypt note.txt --to old.pub --out note.rope >/dev/null
"$bin" decrypt note.rope --key old.key --out check1.txt >/dev/null && echo "old key opens note.rope: yes"

echo "== Ana rotates to a new key, locking it the same way"
"$bin" rotate --key old.key --card old.pub --out new --lock-with macos-keychain:me 2>&1 | grep -E "Keep|replaced|already|Error" || true

echo "== Ana tries to open a file sent to the old key"
set +e
"$bin" decrypt note.rope --key old.key --out check2.txt
status=$?
set -e
if [ $status -ne 0 ]; then
  echo "RESULT: VULNERABLE - old.key can no longer be unlocked; files sent to it are lost"
else
  echo "RESULT: not reproduced"
fi
