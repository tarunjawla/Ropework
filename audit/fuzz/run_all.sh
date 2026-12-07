#!/usr/bin/env bash
# Runs the project's four fuzz targets and the audit's four, each under AddressSanitizer,
# for SECONDS_PER_TARGET seconds (default 120). New inputs and crashes go under audit/fuzz/,
# never into the project's own fuzz/corpus. Needs nightly Rust and cargo-fuzz.
#
# Cost: about 8 x SECONDS_PER_TARGET seconds plus ~1 minute of building.
set -uo pipefail
cd "$(dirname "$0")/../.."
secs=${SECONDS_PER_TARGET:-120}
out=audit/fuzz/results.txt
: > "$out"

run() { # fuzz-dir target corpus-dirs...
  local dir=$1 target=$2; shift 2
  mkdir -p "audit/fuzz/corpus/$target" "audit/fuzz/artifacts/$target"
  local log="audit/fuzz/artifacts/$target/log.txt"
  cargo +nightly fuzz run -O --fuzz-dir "$dir" "$target" "audit/fuzz/corpus/$target" "$@" -- \
    -max_total_time="$secs" -artifact_prefix="audit/fuzz/artifacts/$target/" -print_final_stats=1 \
    > "$log" 2>&1
  local status=$?
  local execs; execs=$(grep -E "stat::number_of_executed_units" "$log" | awk '{print $2}')
  local cov; cov=$(grep -oE "cov: [0-9]+" "$log" | tail -1)
  echo "$target: exit $status, executions ${execs:-?}, ${cov:-cov ?}" | tee -a "$out"
}

cargo +nightly fuzz build -O --fuzz-dir fuzz >/dev/null 2>&1
cargo +nightly fuzz build -O --fuzz-dir audit/fuzz >/dev/null 2>&1
for t in open_file open_signed_file read_keys read_cards; do
  run fuzz "$t" "fuzz/corpus/$t"
done
for t in seal_semantics open_multi open_v3 ffi_boundary; do
  run audit/fuzz "$t"
done
# The project's key and card targets start from 1-10 byte seeds with libFuzzer's default
# 4096-byte limit, so they can never build a 13 912-byte key or a 47 KB card. Run them
# again from real (throwaway) keys, cards and revocations, with room for whole inputs.
for t in read_keys read_cards; do
  mkdir -p "audit/fuzz/corpus/$t-seeded"
  run_seeded() {
    local log="audit/fuzz/artifacts/$t/log-seeded.txt"
    cargo +nightly fuzz run -O --fuzz-dir fuzz "$t" "audit/fuzz/corpus/$t-seeded" audit/fuzz/seeds -- \
      -max_len=100000 -max_total_time="$secs" -artifact_prefix="audit/fuzz/artifacts/$t/" \
      -print_final_stats=1 > "$log" 2>&1
    local status=$?
    echo "$t (seeded): exit $status, executions $(grep -E number_of_executed_units "$log" | awk '{print $2}'), $(grep -oE "cov: [0-9]+" "$log" | tail -1)" | tee -a "$out"
  }
  run_seeded
done
echo "done" | tee -a "$out"
