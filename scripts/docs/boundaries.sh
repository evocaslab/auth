#!/usr/bin/env bash
# Usage: scripts/docs/boundaries.sh
# Checks the invariant of ARCHITECTURE.md: no module in src/ reads the clock or the environment, and the crate
# declares no network, async runtime or database dependency (the app owns HTTP, storage and the time).
# Exit 0 when the boundary holds, 1 with one line per breach. Run by `dossier check` (boundaries in dossier.yaml).
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=0
# Three clock reads are meant (ARCHITECTURE.md, Invariants): the ceremony expiry, the testkit's timing check, and
# the overridable default of testkit::replace::App::now_unix (test-only; an app with a fake clock overrides it).
if grep -rnE 'SystemTime::now|Instant::now|OffsetDateTime::now|Utc::now|Local::now|std::env::var|env::var\(' src |
  grep -vE -e '^[^:]+:[0-9]+: *//' -e '^src/webauthn\.rs:[0-9]+: +SystemTime::now\(\)$' \
    -e '^src/testkit\.rs:[0-9]+: +let start = Instant::now\(\);$' \
    -e '^src/testkit/replace\.rs:[0-9]+: +SystemTime::now\(\)$'; then
  echo "boundary: src/ reads the clock or the environment; the app passes them in" >&2
  bad=1
fi
# Dev-dependencies never reach the app, so a test runtime there is fine.
if awk '/^\[/ { dev = /dev-dependencies/ } !dev { print NR ":" $0 }' Cargo.toml |
  grep -E '^[0-9]+:(reqwest|hyper|ureq|tokio|async-std|sqlx|diesel|rusqlite|postgres|redis|lettre)[ .=]'; then
  echo "boundary: Cargo.toml declares a network, runtime or database crate; the app owns those" >&2
  bad=1
fi
exit "${bad}"
