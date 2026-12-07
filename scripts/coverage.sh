#!/usr/bin/env bash
# Measure Rust / C FFI, Python, and TypeScript coverage.
# Writes docs/coverage.md and refreshes the README snapshot.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck source=/dev/null
  . "$HOME/.cargo/env"
fi
# shellcheck source=/dev/null
. "${root}/scripts/require-node.sh"

mkdir -p target/coverage

echo "==> Rust + C FFI (cargo-llvm-cov)"
if ! command -v cargo-llvm-cov >/dev/null; then
  cargo install cargo-llvm-cov --locked
fi
rustup component add llvm-tools-preview >/dev/null
cargo test --workspace --locked -- --list > target/coverage/rust-test-list.txt
cargo llvm-cov --workspace --locked --lcov --output-path target/coverage/rust.lcov \
  > target/coverage/rust-tests.txt 2>&1 || {
  cat target/coverage/rust-tests.txt
  exit 1
}
cargo llvm-cov report --summary-only > target/coverage/rust-summary.txt

echo "==> Python"
# No venv: self-hosted images often lack ensurepip. Prefer coverage.py if
# already installed; otherwise scripts/run_python_coverage.py uses stdlib.
python3 scripts/run_python_coverage.py

echo "==> TypeScript (Node 24+)"
npm ci --ignore-scripts --prefix typescript
typescript/node_modules/.bin/tsc --strict --noEmit -p typescript/contract
node --experimental-strip-types --test --experimental-test-coverage \
  --test-coverage-include='typescript/src/**' \
  --test-coverage-include='typescript/contract/**' \
  --test-reporter=spec \
  typescript/tests/*.js \
  typescript/tests/test_encdisc_vectors.ts \
  typescript/tests/test_presentation.ts \
  typescript/tests/test_inbox.ts \
  typescript/tests/test_epoch.ts \
  typescript/tests/test_migration.ts \
  typescript/tests/test_account_key.ts \
  typescript/tests/test_account_keyring.ts \
  typescript/tests/test_recovery.ts \
  typescript/tests/test_contact_lane.ts \
  typescript/tests/test_consume.ts \
  > target/coverage/typescript-report.txt 2>&1 || {
  cat target/coverage/typescript-report.txt
  exit 1
}

python3 scripts/write_coverage.py

echo
echo "--- rust ---"
tail -n 3 target/coverage/rust-summary.txt
echo
echo "--- python ---"
cat target/coverage/python-report.txt
echo
echo "--- typescript ---"
tail -n 20 target/coverage/typescript-report.txt
