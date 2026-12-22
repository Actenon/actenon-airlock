#!/usr/bin/env bash
# Checks a built airlockd before it is released: smoke.sh path/to/airlockd
set -euo pipefail
binary=$1
here=$(cd "$(dirname "$0")" && pwd)
demo=$here/../../docs/demo
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$here/../Cargo.toml" | head -1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

test "$("$binary" --version)" = "airlockd $version"

# A real signed log verifies, and stops verifying when one receipt is removed.
"$binary" verify-log "$demo/receipts.jsonl" --pubkey "$demo/public-key.json"
sed 5d "$demo/receipts.jsonl" > "$work/receipts.jsonl"
if "$binary" verify-log "$work/receipts.jsonl" --pubkey "$demo/public-key.json"; then
  echo "accepted a log with a receipt removed" >&2
  exit 1
fi

# The starter policy from the README demo loads, with paths that exist here.
mkdir "$work/project"
sed "s|/[a-z/]*tmp/airlock-demo|$work|g" "$demo/airlock.toml" > "$work/airlock.toml"
"$binary" enforce --check --policy "$work/airlock.toml" --state-dir "$work/state"
echo "smoke test passed: $("$binary" --version)"
