//! Model tests for the second-factor policy: a seeded operation-sequence generator (add, remove, disable) checks
//! that the last primary factor is never removed under `Required`, and a full transition matrix pins `decide` and
//! `decide_login`. Dependency-free (a property library is a maintainer decision,
//! `docs/backlog/B-261110-proptest-for-property-tests.md`); time is a plain value, never a sleep.

#![expect(
    clippy::expect_used,
    reason = "a failing test should panic with its cause"
)]

use auth::federation::Assurance;
use auth::second_factor::{
    Account, Decision, Enrolled, Factor, Login, Policy, decide, decide_login, may_remove,
};
use std::collections::BTreeSet;
use std::fs;
use time::{Duration, OffsetDateTime};

fn at(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).expect("valid timestamp")
}

/// Deterministic xorshift64* generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One user action on the enrolled factors.
#[derive(Clone, Copy, Debug)]
enum Op {
    AddTotp,
    AddKey,
    AddPasskey,
    AddRecovery,
    Remove(Factor),
    DisablePasswordless,
    EnablePasswordless,
}

fn random_op(rng: &mut Rng) -> Op {
    match rng.below(11) {
        0 => Op::AddTotp,
        1 => Op::AddKey,
        2 => Op::AddPasskey,
        3 => Op::AddRecovery,
        4 => Op::Remove(Factor::Totp),
        5 | 6 => Op::Remove(Factor::WebAuthn),
        7 => Op::Remove(Factor::Passkey),
        8 => Op::Remove(Factor::RecoveryCode),
        9 => Op::DisablePasswordless,
        _ => Op::EnablePasswordless,
    }
}

/// Applies an op the way an app does: through the library's guards.
fn apply(policy: Policy, e: &mut Enrolled, op: Op) {
    match op {
        Op::AddTotp => e.totp = true,
        Op::AddKey => e.webauthn += 1,
        Op::AddPasskey => {
            e.webauthn += 1;
            e.passkeys += 1;
        }
        Op::AddRecovery => e.recovery_codes = 10,
        Op::DisablePasswordless => e.passwordless = false,
        Op::EnablePasswordless => e.passwordless = e.may_enable_passwordless(),
        Op::Remove(factor) => {
            if !may_remove(policy, e, factor, None) {
                return;
            }
            match factor {
                Factor::Totp if e.totp => e.totp = false,
                Factor::WebAuthn if e.webauthn > e.passkeys => e.webauthn -= 1,
                Factor::Passkey if e.passkeys > 0 => {
                    e.passkeys -= 1;
                    e.webauthn -= 1;
                }
                Factor::RecoveryCode => e.recovery_codes = 0,
                _ => {}
            }
        }
    }
}

fn policies() -> [Policy; 3] {
    [
        Policy::Off,
        Policy::Optional,
        Policy::Required {
            since: at(1_000),
            grace: Duration::days(7),
        },
    ]
}

#[test]
fn no_sequence_removes_the_last_primary_factor_under_required() {
    for seed in 1..=3_000_u64 {
        let mut rng = Rng(seed);
        let policy = policies()[2];
        let mut e = Enrolled::default();
        let mut had_primary = false;
        for step in 0..40 {
            let op = random_op(&mut rng);
            apply(policy, &mut e, op);
            assert!(
                e.webauthn >= e.passkeys,
                "seed {seed} step {step}: {op:?} {e:?}"
            );
            if had_primary {
                assert!(
                    e.has_primary(),
                    "seed {seed} step {step}: {op:?} left {e:?}"
                );
            }
            had_primary |= e.has_primary();
            if e.passwordless {
                assert!(e.passkeys > 0, "seed {seed} step {step}: {op:?} left {e:?}");
            }
        }
    }
}

#[test]
fn optional_and_off_allow_every_removal_except_the_last_passkey_of_passwordless() {
    for seed in 1..=1_000_u64 {
        let mut rng = Rng(seed);
        let policy = policies()[(seed % 2) as usize];
        let mut e = Enrolled::default();
        for _ in 0..30 {
            let op = random_op(&mut rng);
            if let Op::Remove(f) = op {
                let blocked = f == Factor::Passkey && e.passwordless && e.passkeys <= 1;
                assert_eq!(
                    may_remove(policy, &e, f, None),
                    !blocked,
                    "seed {seed}: {f:?} {e:?}"
                );
            }
            apply(policy, &mut e, op);
        }
    }
}

/// Every `may_remove` answer for small enrolments under `Required`, as a table.
#[test]
fn may_remove_matrix_under_required() {
    let p = policies()[2];
    for totp in [false, true] {
        for webauthn in 0..=2_usize {
            for passkeys in 0..=webauthn {
                for (passwordless, webauthn_elsewhere) in
                    [(false, 0), (true, 0), (false, 1), (true, 1)]
                {
                    let e = Enrolled {
                        totp,
                        webauthn,
                        passkeys,
                        passwordless,
                        recovery_codes: 3,
                        webauthn_elsewhere,
                        webauthn_without_rp_id: 0,
                    };
                    let last_passkey_guard = passwordless && passkeys <= 1;
                    let after_a_key =
                        usize::from(totp) + webauthn.saturating_sub(1) + webauthn_elsewhere;
                    assert!(may_remove(p, &e, Factor::RecoveryCode, None), "{e:?}");
                    assert_eq!(
                        may_remove(p, &e, Factor::Totp, None),
                        webauthn + webauthn_elsewhere > 0,
                        "{e:?}"
                    );
                    assert_eq!(
                        may_remove(p, &e, Factor::WebAuthn, None),
                        after_a_key > 0,
                        "{e:?}"
                    );
                    assert_eq!(
                        may_remove(p, &e, Factor::Passkey, None),
                        !last_passkey_guard && after_a_key > 0,
                        "{e:?}"
                    );
                }
            }
        }
    }
}

/// The full `decide` matrix: policy x enrolment x time around the deadline.
#[test]
fn decide_matrix() {
    let since = at(10_000);
    let grace = Duration::seconds(100);
    let required = Policy::Required { since, grace };
    let enrolments = [
        ("none", Enrolled::default(), false),
        (
            "recovery only",
            Enrolled {
                recovery_codes: 5,
                ..Enrolled::default()
            },
            false,
        ),
        (
            "totp",
            Enrolled {
                totp: true,
                ..Enrolled::default()
            },
            true,
        ),
        (
            "key",
            Enrolled {
                webauthn: 1,
                ..Enrolled::default()
            },
            true,
        ),
    ];
    // (account created, now, expected deadline)
    let timings = [
        (5_000, 10_000, 10_100),  // old account: grace from `since`
        (5_000, 10_099, 10_100),  // last second inside the grace
        (5_000, 10_100, 10_100),  // deadline reached: closed
        (5_000, 20_000, 10_100),  // long after
        (10_050, 10_100, 10_150), // new account: grace from creation
        (10_050, 10_150, 10_150),
    ];
    for policy in [Policy::Off, Policy::Optional, required] {
        for (name, enrolled, primary) in enrolments {
            for (created, now, deadline) in timings {
                let account = Account {
                    created_at: at(created),
                    enrolled,
                };
                let got = decide(policy, &account, at(now));
                let want = if primary {
                    Decision::Challenge(enrolled.factors())
                } else {
                    match policy {
                        Policy::Required { .. } if now < deadline => Decision::EnrolSoon {
                            deadline: at(deadline),
                        },
                        Policy::Required { .. } => Decision::EnrolNow,
                        _ => Decision::Proceed,
                    }
                };
                assert_eq!(got, want, "{policy:?} {name} created {created} now {now}");
            }
        }
    }
}

#[test]
fn decide_login_matrix() {
    for policy in policies() {
        for passwordless in [false, true] {
            for totp in [false, true] {
                let account = Account {
                    created_at: at(0),
                    enrolled: Enrolled {
                        totp,
                        passwordless,
                        ..Enrolled::default()
                    },
                };
                let now = at(5_000_000);
                assert_eq!(
                    decide_login(Login::Password, policy, &account, now),
                    decide(policy, &account, now)
                );
                let passkey = decide_login(Login::Passkey, policy, &account, now);
                // A passkey sign-in never asks for more, whatever the policy and the other factors.
                assert_eq!(
                    passkey,
                    if passwordless {
                        Decision::Proceed
                    } else {
                        Decision::PasswordlessOff
                    },
                    "{policy:?} totp {totp}"
                );
                // A provider sign-in: single factor is a password; trusted fresh MFA proceeds.
                assert_eq!(
                    decide_login(
                        Login::Provider(Assurance::SingleFactor),
                        policy,
                        &account,
                        now
                    ),
                    decide(policy, &account, now)
                );
                assert_eq!(
                    decide_login(
                        Login::Provider(Assurance::MultiFactor),
                        policy,
                        &account,
                        now
                    ),
                    Decision::Proceed
                );
            }
        }
    }
}

/// Step-up grant freshness: the full boundary table (granted at 100, expires at 200).
#[test]
fn step_up_grant_freshness_matrix() {
    use auth::step_up::{Grant, Method};
    let grant = Grant {
        method: Method::Password,
        granted_at: at(100),
        expires_at: at(200),
        totp_step: None,
    };
    for (now, fresh) in [
        (99, false),
        (100, true),
        (150, true),
        (199, true),
        (200, false),
        (1_000, false),
    ] {
        assert_eq!(grant.is_fresh(at(now)), fresh, "now {now}");
    }
}

/// The variant names of `pub enum <name>` in the source (4-space-indented capitalised lines).
fn enum_variants(source: &str, name: &str) -> BTreeSet<String> {
    let header = format!("pub enum {name} {{");
    let body = source.split(&header).nth(1).expect("enum in source");
    body.lines()
        .skip(1)
        .take_while(|l| *l != "}")
        .filter_map(|l| l.strip_prefix("    "))
        .filter(|l| l.starts_with(|c: char| c.is_ascii_uppercase()))
        .map(|l| {
            l.split(['(', ' ', '{', ','])
                .next()
                .expect("name")
                .to_owned()
        })
        .collect()
}

/// `docs/architecture/second-factor.md` draws exactly the variants of `Login` and `Decision`.
#[test]
fn diagram_states_match_the_enums() {
    let source = fs::read_to_string("src/second_factor.rs").expect("source");
    let page = fs::read_to_string("docs/architecture/second-factor.md").expect("state page");
    let block = page
        .split("```mermaid\n")
        .nth(1)
        .and_then(|b| b.split("```").next())
        .expect("mermaid block");
    let mut states = BTreeSet::new();
    for line in block.lines().filter(|l| l.contains(" --> ")) {
        let (from, rest) = line.split_once(" --> ").expect("arrow");
        let to = rest.split(':').next().expect("target");
        states.extend([from.trim(), to.trim()].map(str::to_owned));
    }
    states.remove("[*]");
    let mut expected = enum_variants(&source, "Login");
    expected.extend(enum_variants(&source, "Decision"));
    assert_eq!(states, expected);
    for variant in enum_variants(&source, "Policy") {
        assert!(
            block.contains(&variant),
            "policy {variant} is not named in the diagram"
        );
    }
}
