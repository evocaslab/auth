# shellcheck shell=bash
# Rust stages of the gate, sourced by gate.sh (HQ practices/shared-libraries.md, "Library repo layout").
# The prek hooks of the same names run cargo fmt/clippy on commit and the rest on push; the gate runs them itself.
# shellcheck disable=SC2034 # read by gate.sh, which sources this file
prek_skip=(cargo-fmt cargo-clippy cargo-doc cargo-test cargo-deny cargo-shear)
# shellcheck disable=SC2034 # as above: no Python package here, so no coverage run
pytest_args=()

extra_stages() {
  stage fix-cargo-fmt cargo fmt --all
  stage cargo-fmt cargo fmt --all --check
  stage cargo-clippy cargo clippy --all-targets --all-features --locked -- -D warnings
  if [[ "$1" == "full" ]]; then
    stage cargo-doc env RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
    stage cargo-test cargo nextest run --all-features --locked
    stage cargo-doctest cargo test --doc --all-features --locked # nextest runs no doctests
    stage cargo-deny cargo deny --all-features check # optional dependencies too
    stage cargo-shear cargo shear # unused dependencies
  fi
}
