#!/usr/bin/env bash
# Usage: scripts/docs/boundaries.sh
# Checks the invariant of ARCHITECTURE.md: no module in src/ reads the clock or the environment, and the crate
# declares no network, async runtime or database dependency (the app owns HTTP, storage and the time).
# Exit 0 when the boundary holds, 1 with one line per breach. Run by `dossier check` (boundaries in dossier.yaml).
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=0
if grep -rnE 'SystemTime::now|Instant::now|OffsetDateTime::now|Utc::now|Local::now|std::env::var|env::var\(' src; then
  echo "boundary: src/ reads the clock or the environment; the app passes them in" >&2
  bad=1
fi
if grep -nE '^(reqwest|hyper|ureq|tokio|async-std|sqlx|diesel|rusqlite|postgres|redis|lettre)[ .=]' Cargo.toml; then
  echo "boundary: Cargo.toml declares a network, runtime or database crate; the app owns those" >&2
  bad=1
fi
exit "${bad}"
