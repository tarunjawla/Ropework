#!/usr/bin/env bash
# Proves every lemma in a Tamarin theory, and fails unless all of them are verified.
# Tamarin itself exits 0 even when a lemma is false or the proof search gives up.
#
#   tools/check_proofs.sh proofs/combiner.spthy
set -euo pipefail

theory=${1:?usage: tools/check_proofs.sh THEORY.spthy}
log=$(mktemp)
trap 'rm -f "$log"' EXIT

tamarin-prover --prove "$theory" > "$log" 2>&1 || { cat "$log"; exit 1; }

# The summary at the end has one line per lemma: "name (all-traces): verified (N steps)".
summary=$(sed -n '/^summary of summaries:/,$p' "$log")
echo "$summary"
lemmas=$(grep -c '^lemma' "$theory")
verified=$(grep -cE '\((all-traces|exists-trace)\): verified' <<< "$summary" || true)
if [ "$verified" -ne "$lemmas" ]; then
  echo "Only $verified of $lemmas lemmas were verified." >&2
  exit 1
fi
echo "All $lemmas lemmas verified."
