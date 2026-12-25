//! The policy and readiness sides of several relying parties (`docs/decisions/0003-passkeys-on-several-hosts.md`):
//! keys that exist only under another RP ID, removal guards per RP ID and the set-level readiness checks.

use auth::readiness::{ProblemKind, SetEntry, SetInput, check_set};
use auth::second_factor::{
    Account, Decision, Enrolled, Factor, KeyRemoval, Policy, RpIdKeys, decide, may_remove,
};
use time::{Duration, OffsetDateTime};

const A: &str = "a.example.com";
const B: &str = "b.example.net";

fn at(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).unwrap()
}

fn required() -> Policy {
    Policy::Required {
        since: at(0),
        grace: Duration::days(7),
    }
}

fn account(enrolled: Enrolled) -> Account {
    Account {
        created_at: at(0),
        enrolled,
    }
}

/// Keys only under another RP ID still make the account a two-factor one, and never an empty challenge.
#[test]
fn keys_only_elsewhere_send_the_user_to_the_other_address() {
    let elsewhere = Enrolled {
        webauthn_elsewhere: 1,
        ..Enrolled::default()
    };
    assert!(elsewhere.has_primary());
    assert_eq!(elsewhere.factors(), []);
    for policy in [Policy::Off, Policy::Optional, required()] {
        assert_eq!(
            decide(policy, &account(elsewhere), at(1_000_000)),
            Decision::UseOtherAddress,
            "{policy:?}"
        );
    }
    // Anything usable here is offered instead.
    for (enrolled, factors) in [
        (
            Enrolled {
                totp: true,
                ..elsewhere
            },
            vec![Factor::Totp],
        ),
        (
            Enrolled {
                recovery_codes: 2,
                ..elsewhere
            },
            vec![Factor::RecoveryCode],
        ),
    ] {
        assert_eq!(
            decide(required(), &account(enrolled), at(1_000_000)),
            Decision::Challenge(factors)
        );
    }
}

fn counts(a: (usize, usize), b: (usize, usize)) -> [RpIdKeys<'static>; 2] {
    [
        RpIdKeys {
            rp_id: A,
            keys: a.0,
            passkeys: a.1,
        },
        RpIdKeys {
            rp_id: B,
            keys: b.0,
            passkeys: b.1,
        },
    ]
}

/// `may_remove` of the key with `rp_id`, seen from the address of `A`.
fn removable(
    totp: bool,
    passwordless: bool,
    per_rp: &[RpIdKeys<'_>],
    factor: Factor,
    rp_id: &str,
) -> bool {
    let enrolled = Enrolled {
        totp,
        passwordless,
        webauthn: per_rp[0].keys,
        passkeys: per_rp[0].passkeys,
        webauthn_elsewhere: per_rp[1].keys,
        recovery_codes: 0,
        webauthn_without_rp_id: 0,
    };
    let key = KeyRemoval {
        rp_id,
        counts: per_rp,
    };
    may_remove(required(), &enrolled, factor, Some(&key))
}

#[test]
fn the_removal_guard_counts_under_the_removed_keys_rp_id() {
    // The last key at all stays, wherever it is.
    assert!(!removable(
        false,
        false,
        &counts((0, 0), (1, 0)),
        Factor::WebAuthn,
        B
    ));
    // One of two keys on different addresses may go.
    assert!(removable(
        false,
        false,
        &counts((1, 0), (1, 0)),
        Factor::WebAuthn,
        B
    ));
    assert!(removable(
        false,
        false,
        &counts((1, 0), (1, 0)),
        Factor::WebAuthn,
        A
    ));
    // Passwordless keeps a passkey on each address that has one.
    assert!(!removable(
        false,
        true,
        &counts((2, 2), (1, 1)),
        Factor::Passkey,
        B
    ));
    assert!(removable(
        false,
        true,
        &counts((2, 2), (1, 1)),
        Factor::Passkey,
        A
    ));
    assert!(!removable(
        true,
        true,
        &counts((1, 1), (2, 2)),
        Factor::Passkey,
        "A.example.com."
    ));
    // A key of an RP ID no longer in the set is dead: removing it loses nothing.
    assert!(removable(
        false,
        true,
        &counts((1, 1), (0, 0)),
        Factor::Passkey,
        "old.example.org"
    ));
    // A passkey without an RP ID works on no address: removing it loses nothing, passwordless or not.
    let per_rp = [
        RpIdKeys {
            rp_id: A,
            keys: 1,
            passkeys: 1,
        },
        RpIdKeys {
            rp_id: B,
            keys: 0,
            passkeys: 0,
        },
        RpIdKeys {
            rp_id: "",
            keys: 1,
            passkeys: 1,
        },
    ];
    assert!(removable(false, true, &per_rp, Factor::Passkey, ""));
    // A blank RP ID written as a space or a dot is still blank, so no key is left to sign in with.
    for blank in [" ", "."] {
        let per_rp = [
            RpIdKeys {
                rp_id: A,
                keys: 1,
                passkeys: 0,
            },
            RpIdKeys {
                rp_id: blank,
                keys: 1,
                passkeys: 0,
            },
        ];
        assert!(
            !removable(false, false, &per_rp, Factor::WebAuthn, A),
            "{blank:?}"
        );
    }
    // TOTP may go while a key exists on any address.
    let enrolled = Enrolled {
        totp: true,
        webauthn_elsewhere: 1,
        ..Enrolled::default()
    };
    assert!(may_remove(required(), &enrolled, Factor::Totp, None));
}

fn entry<'a>(rp_id: &'a str, origins: &'a [&'a str]) -> SetEntry<'a> {
    SetEntry { rp_id, origins }
}

fn input<'a>(entries: &'a [SetEntry<'a>], public_url: &'a str) -> SetInput<'a> {
    SetInput {
        entries,
        legacy_rp_id: None,
        public_url: Some(public_url),
        secrets_key_present: true,
        stored_rows: &[],
    }
}

fn kinds(input: &SetInput<'_>) -> Vec<ProblemKind> {
    check_set(input).problems().iter().map(|p| p.kind).collect()
}

#[test]
fn a_set_is_ready_when_the_public_url_is_one_of_its_hosts() {
    let entries = [
        entry(A, &["https://a.example.com"]),
        entry(B, &["https://b.example.net"]),
    ];
    assert_eq!(kinds(&input(&entries, "https://b.example.net")), vec![]);
    assert_eq!(
        kinds(&input(&entries, "https://c.example.org")),
        vec![ProblemKind::PublicUrlNotOneEntry]
    );
    // No origins: the default one, `https://<rp_id>`.
    let plain = [entry(A, &[])];
    assert_eq!(kinds(&input(&plain, "https://a.example.com")), vec![]);
}

#[test]
fn a_set_reports_duplicates_and_bad_entries() {
    assert!(kinds(&input(&[], "https://a.example.com")).contains(&ProblemKind::NoEntries));
    let twice = [
        entry(A, &["https://a.example.com"]),
        entry("A.example.com.", &["https://x.a.example.com"]),
    ];
    assert_eq!(
        kinds(&input(&twice, "https://a.example.com")),
        vec![ProblemKind::DuplicateRpId]
    );
    let shared = [
        entry(A, &["https://a.example.com"]),
        entry("example.com", &["https://a.example.com"]),
    ];
    assert!(kinds(&input(&shared, "https://a.example.com")).contains(&ProblemKind::DuplicateHost));
    let outside = [entry(A, &["https://b.example.net"])];
    assert_eq!(
        kinds(&input(&outside, "https://b.example.net")),
        vec![ProblemKind::OriginOutsideRpId]
    );
}

/// An app with one relying party that skips the backfill refuses every key. `check` sees no rows, so the
/// docs send such an app to `check_set` with its one entry, which reports them.
#[test]
fn a_one_entry_set_reports_rows_without_an_rp_id() {
    let entries = [entry(A, &["https://a.example.com"])];
    for blank in [None, Some("")] {
        let rows = [(blank, 2)];
        assert_eq!(
            kinds(&SetInput {
                stored_rows: &rows,
                legacy_rp_id: Some(A),
                ..input(&entries, "https://a.example.com")
            }),
            vec![ProblemKind::KeysWithoutRpId],
            "{blank:?}"
        );
    }
}

/// Keys of an RP ID that left the set no longer count, so their accounts look password-only: a problem
/// while any row is left, and only then.
#[test]
fn readiness_reports_keys_of_a_retired_rp_id() {
    let entries = [entry(A, &["https://a.example.com"])];
    for (rows, expected) in [(1, vec![ProblemKind::KeysOfUnknownRpId]), (0, vec![])] {
        let stored = [(Some("old.example.org"), rows)];
        assert_eq!(
            kinds(&SetInput {
                stored_rows: &stored,
                ..input(&entries, "https://a.example.com")
            }),
            expected,
            "{rows}"
        );
    }
}

/// Only one trailing dot names the same host.
#[test]
fn readiness_strips_one_trailing_dot_only() {
    let entries = [entry(A, &["https://a.example.com"])];
    assert_eq!(kinds(&input(&entries, "https://a.example.com./")), vec![]);
    assert_eq!(
        kinds(&input(&entries, "https://a.example.com../")),
        vec![ProblemKind::PublicUrlNotOneEntry]
    );
}

#[test]
fn readiness_counts_rows_per_rp_id() {
    let entries = [entry(A, &["https://a.example.com"])];
    let rows = [(Some(A), 3), (None, 2), (Some("old.example.org"), 1)];
    let report = check_set(&SetInput {
        stored_rows: &rows,
        legacy_rp_id: Some(B),
        ..input(&entries, "https://a.example.com")
    });
    let got: Vec<ProblemKind> = report.problems().iter().map(|p| p.kind).collect();
    assert_eq!(
        got,
        vec![
            ProblemKind::LegacyRpIdUnknown,
            ProblemKind::KeysWithoutRpId,
            ProblemKind::KeysOfUnknownRpId
        ]
    );
    let counts: Vec<_> = report
        .key_rows()
        .iter()
        .map(|r| (r.rp_id.as_deref(), r.rows, r.known))
        .collect();
    assert_eq!(
        counts,
        vec![
            (Some(A), 3, true),
            (None, 2, false),
            (Some("old.example.org"), 1, false)
        ]
    );
}
