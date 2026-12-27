//! Exhaustive and table-driven tests for the second-factor policy, step-up, TOTP and pending logins.
//! No property library (a dependency decision for the maintainer): the state machine is enumerated in full up to a
//! small depth, adversarial inputs are written out, and every clock is a passed-in value, never a sleep.

use auth::password::{Hasher, Params};
use auth::second_factor::{Enrolled, Factor, Policy, may_remove};
use auth::step_up::{Credentials, Method, Outcome, Proof, Refusal, StepUp};
use auth::throttle::PendingStore;
use auth::{token, totp};
use time::{Duration, OffsetDateTime};

fn at(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).expect("valid timestamp")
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

const OPS: [Op; 10] = [
    Op::AddTotp,
    Op::AddKey,
    Op::AddPasskey,
    Op::AddRecovery,
    Op::Remove(Factor::Totp),
    Op::Remove(Factor::WebAuthn),
    Op::Remove(Factor::Passkey),
    Op::Remove(Factor::RecoveryCode),
    Op::DisablePasswordless,
    Op::EnablePasswordless,
];

/// Applies an op the way an app does: every removal goes through `may_remove`.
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

/// Visits every op sequence of length 0..=`depth` (depth-first), calling `visit` with the state after each prefix.
fn enumerate(
    policy: Policy,
    depth: usize,
    state: Enrolled,
    had_primary: bool,
    trail: &mut Vec<Op>,
    visit: &mut impl FnMut(&[Op], &Enrolled, bool),
) {
    visit(trail, &state, had_primary);
    if depth == 0 {
        return;
    }
    for op in OPS {
        let mut next = state;
        apply(policy, &mut next, op);
        trail.push(op);
        enumerate(
            policy,
            depth - 1,
            next,
            had_primary || next.has_primary(),
            trail,
            visit,
        );
        trail.pop();
    }
}

/// All 10^1 + ... + 10^5 sequences: under `Required` the last primary factor is never removed, passwordless never
/// outlives its last passkey, and passkeys never exceed the credentials.
#[test]
fn every_short_sequence_keeps_the_last_primary_factor_under_required() {
    let policy = Policy::Required {
        since: at(1_000),
        grace: Duration::days(7),
    };
    let mut visited = 0_u64;
    enumerate(
        policy,
        5,
        Enrolled::default(),
        false,
        &mut Vec::new(),
        &mut |trail, e, had_primary| {
            visited += 1;
            assert!(e.webauthn >= e.passkeys, "{trail:?} -> {e:?}");
            assert!(
                !had_primary || e.has_primary(),
                "{trail:?} dropped the last primary factor: {e:?}"
            );
            assert!(!e.passwordless || e.passkeys > 0, "{trail:?} -> {e:?}");
        },
    );
    assert_eq!(visited, 1 + 10 + 100 + 1_000 + 10_000 + 100_000);
}

/// Without `Required`, every removal is allowed except the last passkey while passwordless is on.
#[test]
fn every_short_sequence_under_optional_and_off_blocks_only_the_last_passkey() {
    for policy in [Policy::Off, Policy::Optional] {
        enumerate(
            policy,
            4,
            Enrolled::default(),
            false,
            &mut Vec::new(),
            &mut |trail, e, _| {
                for factor in [
                    Factor::Totp,
                    Factor::WebAuthn,
                    Factor::Passkey,
                    Factor::RecoveryCode,
                ] {
                    let blocked = factor == Factor::Passkey && e.passwordless && e.passkeys <= 1;
                    assert_eq!(
                        may_remove(policy, e, factor, None),
                        !blocked,
                        "{policy:?} {trail:?} {factor:?} {e:?}"
                    );
                }
            },
        );
    }
}

fn hasher() -> Hasher {
    Hasher::new(Params::cheap()).expect("cheap params")
}

const PASSWORD: &str = "correct horse battery";
const NOW: i64 = 1_800_000_000;

/// What a step-up row expects.
#[derive(Clone, Copy, Debug)]
enum Want {
    Granted,
    Refused(Refusal),
}

const ALL: &[Method] = &[Method::Password, Method::Totp, Method::Passkey];

/// One step-up case: which methods the action accepts, the proof sent, what the user has set up, the expectation.
struct Row<'a> {
    name: &'static str,
    allowed: &'static [Method],
    proof: Proof<'a>,
    password: bool,
    totp: bool,
    last_step: Option<u64>,
    want: Want,
}

fn row<'a>(
    name: &'static str,
    allowed: &'static [Method],
    proof: Proof<'a>,
    enrolled: (bool, bool, Option<u64>),
    want: Want,
) -> Row<'a> {
    Row {
        name,
        allowed,
        proof,
        password: enrolled.0,
        totp: enrolled.1,
        last_step: enrolled.2,
        want,
    }
}

/// Runs each row against a fresh `StepUp` (5 minute grants) at `NOW`.
fn run_rows(rows: &[Row<'_>], secret: &totp::Secret) {
    let h = hasher();
    let phc = h.hash(PASSWORD).expect("hash");
    for row in rows {
        let step_up = StepUp::new(Duration::minutes(5)).with_methods(row.allowed);
        let who = Credentials {
            hasher: &h,
            password_hash: row.password.then_some(phc.as_str()),
            totp: row.totp.then_some(secret),
            totp_last_step: row.last_step,
        };
        let got = step_up.check(&row.proof, &who, at(NOW));
        match (row.want, got) {
            (Want::Granted, Outcome::Granted(grant)) => {
                assert_eq!(grant.method, row.proof.method(), "{}", row.name);
                assert_eq!(grant.granted_at, at(NOW), "{}", row.name);
                assert_eq!(grant.expires_at, at(NOW + 300), "{}", row.name);
                let is_totp = row.proof.method() == Method::Totp;
                assert_eq!(grant.totp_step.is_some(), is_totp, "{}", row.name);
            }
            (Want::Refused(want), Outcome::Refused(got)) => {
                assert_eq!(got, want, "{}", row.name);
            }
            (want, got) => panic!("{}: wanted {want:?}, got {got:?}", row.name),
        }
    }
}

const WRONG: Want = Want::Refused(Refusal::Wrong);
const NOT_ENROLLED: Want = Want::Refused(Refusal::NotEnrolled);
const NOT_ALLOWED: Want = Want::Refused(Refusal::MethodNotAllowed);
const STALE: Want = Want::Refused(Refusal::Stale);
/// Only a password is set up / only a TOTP seed / nothing.
const PW: (bool, bool, Option<u64>) = (true, false, None);
const TOTP_ONLY: (bool, bool, Option<u64>) = (false, true, None);
const BOTH: (bool, bool, Option<u64>) = (true, true, None);
const NOTHING: (bool, bool, Option<u64>) = (false, false, None);

/// Step-up with a password: right, wrong, empty, not set up, method not allowed, nothing allowed.
#[test]
fn proof_debug_names_the_method_and_hides_what_was_typed() {
    assert_eq!(format!("{:?}", Proof::Password(PASSWORD)), "Password(..)");
    assert_eq!(format!("{:?}", Proof::Totp("123456")), "Totp(..)");
    let passkey = Proof::Passkey {
        asserted_at: at(NOW),
    };
    assert!(format!("{passkey:?}").starts_with("Passkey { asserted_at: "));
}

#[test]
fn step_up_password_table() {
    let rows = [
        row("ok", ALL, Proof::Password(PASSWORD), PW, Want::Granted),
        row("wrong", ALL, Proof::Password("nope"), PW, WRONG),
        row("empty", ALL, Proof::Password(""), PW, WRONG),
        row(
            "not set up",
            ALL,
            Proof::Password(PASSWORD),
            NOTHING,
            NOT_ENROLLED,
        ),
        row(
            "not allowed",
            &[Method::Totp],
            Proof::Password(PASSWORD),
            BOTH,
            NOT_ALLOWED,
        ),
        row(
            "nothing allowed",
            &[],
            Proof::Password(PASSWORD),
            BOTH,
            NOT_ALLOWED,
        ),
    ];
    run_rows(&rows, &totp::Secret::generate());
}

/// Step-up with a TOTP code: skew window edges, replay, wrong length, not set up, not allowed.
#[test]
fn step_up_totp_table() {
    let secret = totp::Secret::generate();
    let now_unix = u64::try_from(NOW).expect("positive");
    let step = now_unix / totp::STEP_SECONDS;
    let good = secret.code_at(now_unix);
    let previous = secret.code_at(now_unix - totp::STEP_SECONDS);
    let too_old = secret.code_at(now_unix - 3 * totp::STEP_SECONDS);
    let after = |last: u64| (false, true, Some(last));
    let rows = [
        row("ok", ALL, Proof::Totp(&good), TOTP_ONLY, Want::Granted),
        row(
            "previous step (skew)",
            ALL,
            Proof::Totp(&previous),
            TOTP_ONLY,
            Want::Granted,
        ),
        row(
            "outside the skew window",
            ALL,
            Proof::Totp(&too_old),
            TOTP_ONLY,
            WRONG,
        ),
        row(
            "replay of the same step",
            ALL,
            Proof::Totp(&good),
            after(step),
            WRONG,
        ),
        row(
            "after an older step",
            ALL,
            Proof::Totp(&good),
            after(step - 1),
            Want::Granted,
        ),
        row("wrong length", ALL, Proof::Totp("12345"), TOTP_ONLY, WRONG),
        row("empty", ALL, Proof::Totp(""), TOTP_ONLY, WRONG),
        row("not set up", ALL, Proof::Totp(&good), PW, NOT_ENROLLED),
        row(
            "not allowed",
            &[Method::Password],
            Proof::Totp(&good),
            BOTH,
            NOT_ALLOWED,
        ),
    ];
    run_rows(&rows, &secret);
}

/// Step-up with a passkey assertion: the 60 second age edge, the future, not allowed.
#[test]
fn step_up_passkey_table() {
    let passkey = |age: i64| Proof::Passkey {
        asserted_at: at(NOW - age),
    };
    let rows = [
        row("just now", ALL, passkey(0), NOTHING, Want::Granted),
        row("at the max age", ALL, passkey(60), NOTHING, Want::Granted),
        row("one second too old", ALL, passkey(61), NOTHING, STALE),
        row("from the future", ALL, passkey(-1), NOTHING, STALE),
        row(
            "not allowed",
            &[Method::Password],
            passkey(0),
            BOTH,
            NOT_ALLOWED,
        ),
    ];
    run_rows(&rows, &totp::Secret::generate());
}

/// Grant freshness at every edge for several `valid_for` values; the clock is injected.
#[test]
fn grant_freshness_table_for_several_lifetimes() {
    let h = hasher();
    let who = Credentials {
        hasher: &h,
        password_hash: None,
        totp: None,
        totp_last_step: None,
    };
    for secs in [1_i64, 60, 300, 3_600] {
        let step_up = StepUp::new(Duration::seconds(secs));
        let proof = Proof::Passkey {
            asserted_at: at(NOW),
        };
        let Outcome::Granted(grant) = step_up.check(&proof, &who, at(NOW)) else {
            panic!("valid_for {secs}: refused");
        };
        for (offset, fresh) in [
            (-1, false),
            (0, true),
            (secs - 1, true),
            (secs, false),
            (secs + 1, false),
        ] {
            assert_eq!(
                grant.is_fresh(at(NOW + offset)),
                fresh,
                "valid_for {secs} offset {offset}"
            );
        }
    }
}

/// Hand-written hostile input for the token parser (shape: exactly 64 lower-case hex bytes).
#[test]
fn token_parser_adversarial_cases() {
    let good = token::Token::generate();
    let text = good.expose().to_owned();
    let upper = text.to_uppercase();
    let padded_newline = format!("{text}\n");
    let padded_space = format!(" {text}");
    let nul_inside = format!("{}\0{}", &text[..31], &text[32..]);
    // 64 bytes long but made of multi-byte characters
    let multibyte = "é".repeat(32);
    let cases: Vec<(&str, String, bool)> = vec![
        ("own token", text.clone(), true),
        ("empty", String::new(), false),
        ("upper case", upper, false),
        ("trailing newline", padded_newline, false),
        ("leading space", padded_space, false),
        ("63 chars", text[..63].to_owned(), false),
        ("65 chars", format!("{text}0"), false),
        ("embedded NUL", nul_inside, false),
        ("multi-byte, 64 bytes", multibyte, false),
        ("all zero", "0".repeat(64), true),
        ("all f", "f".repeat(64), true),
        ("all g", "g".repeat(64), false),
        ("huge", "a".repeat(1 << 20), false),
        ("right-to-left override", "\u{202e}".repeat(21), false),
    ];
    for (name, input, accepted) in cases {
        let parsed = token::Token::parse(&input);
        assert_eq!(parsed.is_some(), accepted, "{name}");
        assert_eq!(
            token::digest_of_received(&input).is_some(),
            accepted,
            "{name}"
        );
        if let Some(t) = parsed {
            assert_eq!(t.expose(), input, "{name}: parse then render");
            assert_eq!(t.digest(), token::digest(&input), "{name}");
        }
    }
}

/// Hand-written hostile input for the TOTP code check and the code normalizer; time edges included.
#[test]
fn totp_adversarial_codes_and_clock_edges() {
    let secret = totp::Secret::from_bytes(b"12345678901234567890".to_vec());
    // RFC 6238 SHA-1 vector: T = 59 s -> 94287082, last six digits 287082.
    assert_eq!(secret.code_at(59), "287082");
    assert_eq!(secret.check("287082", 59), Some(1));
    assert_eq!(secret.check("287 082", 59), Some(1));
    assert_eq!(secret.check("287-082", 59), Some(1));

    let hostile = [
        "",
        " ",
        "0",
        "00000",
        "0000000",
        "28708\u{0662}", // Arabic-Indic digit: not an ASCII digit
        "２８７０８２",  // full-width digits
        "287082\0",
        "287082\n287082",
        "\u{202e}287082",
        &"9".repeat(1 << 16),
    ];
    for code in hostile {
        for at_unix in [0, 29, 30, 59, u64::from(u32::MAX), u64::MAX - 30, u64::MAX] {
            let got = secret.check(code, at_unix);
            // an accepted code is always exactly the digits of one step in the window
            if let Some(step) = got {
                let normalized = totp::normalize_code(code);
                assert_eq!(normalized.len(), totp::DIGITS, "{code:?} at {at_unix}");
                assert!(step.abs_diff(at_unix / totp::STEP_SECONDS) <= totp::SKEW);
            }
        }
    }
    // The window edges: SKEW steps before and after are accepted, one more is not.
    let now = 90_000_u64;
    let step = now / totp::STEP_SECONDS;
    for (delta, accepted) in [
        (-2_i64, false),
        (-1, true),
        (0, true),
        (1, true),
        (2, false),
    ] {
        let at_step = step.checked_add_signed(delta).expect("in range");
        let code = secret.code_at(at_step * totp::STEP_SECONDS);
        assert_eq!(
            secret.check(&code, now).is_some(),
            accepted,
            "delta {delta}"
        );
    }
    // Rendering: the base32 form and the otpauth URL carry the secret; bad labels are refused.
    // The RFC 6238 test secret ("12345678901234567890") in base32; built from the constant so a secret scanner does
    // not read a `secret=` literal in the test source as a leaked key.
    let rfc_base32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(secret.to_base32(), rfc_base32);
    let url = secret.otpauth_url("Evocas Lab", "a@b.c").expect("url");
    assert!(url.contains(&format!("secret={rfc_base32}")), "{url}");
    assert!(!url.contains(' '), "{url}");
    for (issuer, account) in [("", "a"), ("i", ""), ("i:x", "a"), ("i", "a:b")] {
        assert!(
            secret.otpauth_url(issuer, account).is_err(),
            "{issuer:?} {account:?}"
        );
    }
}

/// Pending (session-like) logins: TTL edge, single use, failure budget, replacement and hostile tokens, on an
/// injected clock.
#[test]
fn pending_store_transition_table() {
    let ttl = Duration::seconds(300);
    let store: PendingStore<u32> = PendingStore::new(ttl, 3);

    // TTL edge: valid one second before, gone at the TTL.
    let t = store.insert("alice", 1, at(NOW));
    assert!(store.peek(&t, at(NOW)).is_some());
    assert!(store.peek(&t, at(NOW + 299)).is_some());
    assert!(store.peek(&t, at(NOW + 300)).is_none());
    assert!(store.take(&t, at(NOW + 300)).is_none());

    // Single use.
    let t = store.insert("alice", 2, at(NOW));
    assert_eq!(store.take(&t, at(NOW + 1)).map(|p| p.payload), Some(2));
    assert!(store.take(&t, at(NOW + 1)).is_none());

    // Failure budget: the entry survives max-1 failures and is dropped on the max-th.
    let t = store.insert("alice", 3, at(NOW));
    store.fail(&t);
    store.fail(&t);
    assert_eq!(store.peek(&t, at(NOW)).map(|p| p.failures), Some(2));
    store.fail(&t);
    assert!(store.peek(&t, at(NOW)).is_none());

    // One entry per owner: a new password step replaces the old token; other owners are untouched.
    let first = store.insert("alice", 4, at(NOW));
    let other = store.insert("bob", 5, at(NOW));
    let second = store.insert("alice", 6, at(NOW + 1));
    assert!(store.peek(&first, at(NOW + 1)).is_none());
    assert_eq!(store.peek(&second, at(NOW + 1)).map(|p| p.payload), Some(6));
    assert_eq!(store.peek(&other, at(NOW + 1)).map(|p| p.payload), Some(5));

    // Hostile tokens never panic and never match.
    for hostile in [
        "",
        "x",
        &"0".repeat(64),
        &"é".repeat(32),
        "\0",
        &"f".repeat(1 << 16),
    ] {
        assert!(store.peek(hostile, at(NOW)).is_none(), "{hostile:.8?}");
        assert!(store.take(hostile, at(NOW)).is_none(), "{hostile:.8?}");
        store.fail(hostile);
    }
}

// --- e-mail links: purpose x state -------------------------------------------------------------

/// The link's state before the check.
#[derive(Clone, Copy, Debug)]
enum LinkState {
    Fresh,
    Expired,
    Spent,
    /// Received on a route of another purpose.
    WrongPurpose,
    /// The link opened in a browser without the binding cookie.
    OtherDevice,
    /// The right code typed in the asking browser (the link itself was opened elsewhere).
    RightCode,
    /// Five wrong codes typed, then the right one.
    FiveWrongCodes,
}

use auth::email_link::{
    MAX_WRONG_CODES, Next, Outcome as LinkOutcome, Purpose, Received, Refusal as Why, Stored,
    check, issue,
};

const LINK_ISSUED: i64 = 1_800_000_000;

/// What the design note says for a link of `p` in state `s`. For a non-sign-in link the binding does
/// not matter and there is no code.
fn expected_link_outcome(p: Purpose, s: LinkState) -> LinkOutcome {
    use LinkOutcome::{Accepted, Refused};
    let signs_in = p == Purpose::SignIn;
    let next = match p {
        Purpose::VerifyEmail => Next::AddressConfirmed,
        Purpose::Invite => Next::InviteAccepted,
        Purpose::Reset => Next::RecoveryStarted,
        Purpose::RevokeAll => Next::AllSessionsRevoked,
        _ => Next::FirstFactorPassed,
    };
    match s {
        LinkState::Expired => Refused(Why::Expired),
        LinkState::Spent => Refused(Why::Spent),
        LinkState::WrongPurpose => Refused(Why::WrongPurpose),
        LinkState::OtherDevice if signs_in => Refused(Why::WrongBinding),
        LinkState::FiveWrongCodes if signs_in => Refused(Why::TooManyCodes),
        LinkState::RightCode | LinkState::FiveWrongCodes if !signs_in => Refused(Why::NoCode),
        LinkState::Fresh
        | LinkState::OtherDevice
        | LinkState::RightCode
        | LinkState::FiveWrongCodes => Accepted(next),
    }
}

/// Type five wrong codes (the right one with its last digit changed), counting each as the app does.
fn type_five_wrong_codes(
    stored: &mut Stored,
    purpose: Purpose,
    binding: Option<&str>,
    code: &str,
    now: OffsetDateTime,
) {
    let last = if code.ends_with('0') { '1' } else { '0' };
    let wrong: String = code.chars().take(7).chain(std::iter::once(last)).collect();
    for n in 1..=MAX_WRONG_CODES {
        let typed = Received::Code {
            purpose,
            binding,
            code: &wrong,
        };
        let outcome = check(stored, &typed, now);
        if purpose == Purpose::SignIn {
            let remaining = MAX_WRONG_CODES - n;
            assert_eq!(
                outcome,
                LinkOutcome::Refused(Why::WrongCode { remaining }),
                "wrong code {n}"
            );
            stored.wrong_codes += 1;
        }
    }
}

#[test]
fn email_link_purpose_by_state_table() {
    let states = [
        LinkState::Fresh,
        LinkState::Expired,
        LinkState::Spent,
        LinkState::WrongPurpose,
        LinkState::OtherDevice,
        LinkState::RightCode,
        LinkState::FiveWrongCodes,
    ];
    for purpose in Purpose::ALL {
        let other = Purpose::ALL
            .into_iter()
            .find(|q| *q != purpose)
            .expect("several purposes");
        for state in states {
            let issued = issue(purpose, at(LINK_ISSUED));
            let mut stored = issued.stored.clone();
            let token = issued.token.expose();
            let binding = issued.binding.as_ref().map(token::Token::expose);
            let code = issued.code.as_ref().map_or("12345678", |c| c.expose());
            let now = at(LINK_ISSUED + 60);
            let link = |purpose, binding| Received::Link {
                purpose,
                token,
                binding,
            };
            let by_code = Received::Code {
                purpose,
                binding,
                code,
            };
            let got = match state {
                LinkState::Fresh => check(&stored, &link(purpose, binding), now),
                LinkState::Expired => check(&stored, &link(purpose, binding), stored.expires_at),
                LinkState::Spent => {
                    stored.spent = true;
                    check(&stored, &link(purpose, binding), now)
                }
                LinkState::WrongPurpose => check(&stored, &link(other, binding), now),
                LinkState::OtherDevice => check(&stored, &link(purpose, None), now),
                LinkState::RightCode => check(&stored, &by_code, now),
                LinkState::FiveWrongCodes => {
                    type_five_wrong_codes(&mut stored, purpose, binding, code, now);
                    if purpose == Purpose::SignIn {
                        // The dead link is refused by its token too.
                        assert_eq!(
                            check(&stored, &link(purpose, binding), now),
                            LinkOutcome::Refused(Why::TooManyCodes)
                        );
                    }
                    check(&stored, &by_code, now)
                }
            };
            let want = expected_link_outcome(purpose, state);
            assert_eq!(got, want, "{purpose:?} {state:?}");
        }
    }
}

#[test]
fn email_link_lifetimes_and_expiry_edge() {
    for (purpose, minutes) in [
        (Purpose::SignIn, 15),
        (Purpose::Reset, 30),
        (Purpose::VerifyEmail, 24 * 60),
        (Purpose::Invite, 24 * 60),
        (Purpose::RevokeAll, 24 * 60),
    ] {
        let issued = issue(purpose, at(1_000));
        assert_eq!(
            issued.stored.expires_at,
            at(1_000) + Duration::minutes(minutes)
        );
        let link = Received::Link {
            purpose,
            token: issued.token.expose(),
            binding: issued.binding.as_ref().map(token::Token::expose),
        };
        let last = issued.stored.expires_at - Duration::seconds(1);
        assert!(matches!(
            check(&issued.stored, &link, last),
            LinkOutcome::Accepted(_)
        ));
        assert_eq!(
            check(&issued.stored, &link, issued.stored.expires_at),
            LinkOutcome::Refused(Why::Expired)
        );
    }
}

// --- known devices ------------------------------------------------------------------------------

use auth::device::{self, Attempt, FORGET_AFTER, KnownDevice, Seen};

/// The cookie a browser sends, for the `classify` table.
#[derive(Clone, Debug)]
enum Cookie {
    /// The cookie of a device this user signed in from yesterday.
    Own,
    /// The same cookie, last seen exactly `FORGET_AFTER` ago (forgotten).
    OwnForgotten,
    /// The same cookie, last seen one second short of `FORGET_AFTER` ago (still known).
    OwnAlmostForgotten,
    /// A well-formed cookie of another user's device.
    Stranger,
    /// No cookie.
    Absent,
    /// A malformed value (upper case, short, empty).
    Malformed(String),
}

#[test]
fn device_classify_table() {
    let now = at(1_900_000_000);
    let own = device::issue(at(1_800_000_000));
    let stranger = device::issue(at(1_800_000_000));
    let row = |last_seen| KnownDevice {
        last_seen,
        ..own.known.clone()
    };
    let other_row = device::issue(at(1_800_000_000)).known;
    for (cookie, want) in [
        (Cookie::Own, Seen::Known),
        (Cookie::OwnForgotten, Seen::New),
        (Cookie::OwnAlmostForgotten, Seen::Known),
        (Cookie::Stranger, Seen::New),
        (Cookie::Absent, Seen::Missing),
        (
            Cookie::Malformed(own.cookie.expose().to_uppercase()),
            Seen::Missing,
        ),
        (Cookie::Malformed("abc".to_owned()), Seen::Missing),
        (Cookie::Malformed(String::new()), Seen::Missing),
    ] {
        let last_seen = match cookie {
            Cookie::OwnForgotten => now - FORGET_AFTER,
            Cookie::OwnAlmostForgotten => now - FORGET_AFTER + Duration::seconds(1),
            _ => now - Duration::days(1),
        };
        // The user's row sits among others, first and last, so the position does not matter.
        let rows = [other_row.clone(), row(last_seen), other_row.clone()];
        let received = match &cookie {
            Cookie::Own | Cookie::OwnForgotten | Cookie::OwnAlmostForgotten => {
                Some(own.cookie.expose())
            }
            Cookie::Stranger => Some(stranger.cookie.expose()),
            Cookie::Absent => None,
            Cookie::Malformed(text) => Some(text.as_str()),
        };
        assert_eq!(device::classify(&rows, received, now), want, "{cookie:?}");
    }
    // A user with no known device: every cookie is new or missing.
    assert_eq!(
        device::classify(&[], Some(own.cookie.expose()), now),
        Seen::New
    );
    assert_eq!(device::classify(&[], None, now), Seen::Missing);
}

#[test]
fn device_alert_table() {
    for (attempt, seen, want) in [
        (Attempt::Succeeded, Seen::Known, false),
        (Attempt::Succeeded, Seen::New, true),
        (Attempt::Succeeded, Seen::Missing, true),
        (Attempt::Failed, Seen::Known, false),
        (Attempt::Failed, Seen::New, false),
        (Attempt::Failed, Seen::Missing, false),
        (Attempt::SecondFactorFailed, Seen::Known, false),
        (Attempt::SecondFactorFailed, Seen::New, true),
        (Attempt::SecondFactorFailed, Seen::Missing, true),
    ] {
        assert_eq!(device::alert(attempt, seen), want, "{attempt:?} {seen:?}");
    }
}

#[test]
fn device_rotation_replaces_the_cookie_and_keeps_the_first_sign_in() {
    let first = at(1_800_000_000);
    // About 115 days later: well inside `FORGET_AFTER`.
    let now = at(1_810_000_000);
    let own = device::issue(first);
    let rows = [device::issue(first).known, own.known.clone()];
    let rotation = device::rotate(&rows, Some(own.cookie.expose()), now).expect("a known device");
    assert_eq!(rotation.index, 1);
    assert_eq!(rotation.issued.known.first_seen, first);
    assert_eq!(rotation.issued.known.last_seen, now);
    let after = [rows[0].clone(), rotation.issued.known.clone()];
    assert_eq!(
        device::classify(&after, Some(own.cookie.expose()), now),
        Seen::New
    );
    assert_eq!(
        device::classify(&after, Some(rotation.issued.cookie.expose()), now),
        Seen::Known
    );
}

#[test]
fn device_rotation_refuses_what_is_not_a_known_device() {
    // The rows are recent here, so each case is refused for its own reason.
    let now = at(1_810_000_000);
    let own = device::issue(at(1_800_000_000));
    let stranger = device::issue(at(1_800_000_000));
    let forgotten = KnownDevice {
        last_seen: now - FORGET_AFTER,
        ..own.known.clone()
    };
    for (rows, received) in [
        (vec![forgotten], Some(own.cookie.expose())),
        (vec![own.known.clone()], Some(stranger.cookie.expose())),
        (vec![own.known.clone()], Some("abc")),
        (vec![own.known.clone()], Some("")),
        (vec![own.known.clone()], None),
        (vec![], Some(own.cookie.expose())),
    ] {
        assert!(
            device::rotate(&rows, received, now).is_none(),
            "{received:?}"
        );
    }
}

// --- mail content ----------------------------------------------------------------------------------

mod mail_content {
    use super::at;
    use auth::email_link::{Purpose, issue};
    use auth::mail::{Context, LinkUrl, Locale, MAX_SUBJECT_CHARS, MailKind, render};

    const BASE: &str = "https://app.example.com";

    #[test]
    fn every_kind_renders_both_parts_with_one_link_and_the_token_only_in_the_fragment() {
        for kind in MailKind::ALL {
            let issued = issue(kind.purpose(), at(1_800_000_000));
            let token = issued.token.expose();
            let link = LinkUrl::new(BASE, "/auth/link", &issued.token).expect("valid link");
            let context = Context {
                locale: Locale::En,
                app_name: "Example",
                to: "ada@example.com",
                link: &link,
                code: issued.code.as_ref(),
                detail: Some("Firefox on Linux, 2026-11-29 14:02 UTC"),
            };
            let mail = render(kind, &context).expect("renders");

            assert!(!mail.subject.is_empty(), "{kind:?}");
            assert!(
                mail.subject.chars().count() <= MAX_SUBJECT_CHARS,
                "{kind:?}"
            );
            assert!(!mail.subject.contains(token), "{kind:?}");
            assert!(!mail.text.is_empty() && !mail.html.is_empty(), "{kind:?}");

            let fragment = format!("#token={token}");
            assert_eq!(
                mail.text.matches("https://").count(),
                1,
                "{kind:?}: one link in text"
            );
            assert_eq!(mail.text.matches(token).count(), 1, "{kind:?}");
            assert!(mail.text.contains(&fragment), "{kind:?}");
            assert_eq!(mail.html.matches("<a ").count(), 1, "{kind:?}: one button");
            assert_eq!(
                mail.html.matches("https://").count(),
                1,
                "{kind:?}: one link in HTML"
            );
            assert_eq!(mail.html.matches(token).count(), 1, "{kind:?}");
            assert!(mail.html.contains(&fragment), "{kind:?}");

            assert!(
                mail.text.contains("sent to ada@example.com"),
                "{kind:?}: footer"
            );
            assert!(
                mail.html.contains("sent to ada@example.com"),
                "{kind:?}: footer"
            );
        }
    }

    #[test]
    fn the_sign_in_mail_carries_the_code_and_where_to_type_it() {
        let issued = issue(Purpose::SignIn, at(1_800_000_000));
        let link = LinkUrl::new(BASE, "auth/link", &issued.token).expect("valid link");
        let code = issued.code.as_ref().expect("a sign-in link has a code");
        let context = Context {
            locale: Locale::En,
            app_name: "Example",
            to: "ada@example.com",
            link: &link,
            code: Some(code),
            detail: None,
        };
        let mail = render(MailKind::SignIn, &context).expect("renders");
        for part in [&mail.text, &mail.html] {
            assert!(part.contains(code.expose()));
            assert!(part.contains("type it on the device where you asked"));
        }
        assert!(
            !mail.subject.contains(code.expose()),
            "no code in the subject"
        );
        assert!(
            render(
                MailKind::SignIn,
                &Context {
                    code: None,
                    ..context
                }
            )
            .is_err(),
            "a sign-in mail without its code is refused"
        );
    }

    #[test]
    fn names_are_escaped_and_kept_on_one_line() {
        let issued = issue(Purpose::Invite, at(1_800_000_000));
        let link = LinkUrl::new(BASE, "/invite", &issued.token).expect("valid link");
        let context = Context {
            locale: Locale::En,
            app_name: "Evil\r\nBcc: x@example.com <b>",
            to: "ada@example.com",
            link: &link,
            code: None,
            detail: Some("<script>alert(1)</script> & co"),
        };
        let mail = render(MailKind::Invite, &context).expect("renders");
        assert!(!mail.subject.contains(['\r', '\n']));
        assert!(!mail.html.contains("<script>") && !mail.html.contains("<b>"));
        assert!(
            mail.html
                .contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; co")
        );
    }

    #[test]
    fn a_long_app_name_is_clipped_to_the_subject_limit() {
        let issued = issue(Purpose::VerifyEmail, at(1_800_000_000));
        let link = LinkUrl::new(BASE, "/verify", &issued.token).expect("valid link");
        let name = "N".repeat(200);
        let context = Context {
            locale: Locale::En,
            app_name: &name,
            to: "ada@example.com",
            link: &link,
            code: None,
            detail: None,
        };
        let mail = render(MailKind::VerifyEmail, &context).expect("renders");
        assert_eq!(mail.subject.chars().count(), MAX_SUBJECT_CHARS);
    }

    #[test]
    fn link_urls_need_https_and_a_plain_base() {
        let token = auth::token::Token::generate();
        for (base, route, ok) in [
            ("https://app.example.com", "/a", true),
            ("https://app.example.com/", "a", true),
            ("https://app.example.com/base/", "/a/b", true),
            ("http://localhost:8080", "/a", true),
            ("http://127.0.0.1", "/a", true),
            ("http://app.example.com", "/a", false),
            ("http://localhost.evil.com", "/a", false),
            ("ftp://app.example.com", "/a", false),
            ("https://", "/a", false),
            ("https:///a", "/a", false),
            ("app.example.com", "/a", false),
            ("https://app.example.com?x=1", "/a", false),
            ("https://app.example.com#f", "/a", false),
            ("https://app.example.com", "/a?x=1", false),
            ("https://app.example.com", "/a b", false),
            ("https://app.example.com", "/a\"onclick=", false),
            ("https://app.example.com", "/<a>", false),
            // The part before `@` is not the host, and a port is not a host.
            ("http://localhost:80@evil.example", "/x", false),
            ("https://app.example.com@evil.example", "/x", false),
            ("https://:443", "/x", false),
        ] {
            let link = LinkUrl::new(base, route, &token);
            assert_eq!(link.is_ok(), ok, "{base} {route}");
            if let Ok(link) = link {
                let text = link.expose();
                let (_, after_scheme) = text.split_once("://").expect("a scheme");
                assert!(
                    !after_scheme.contains("//"),
                    "{text}: one slash between base and route"
                );
                assert!(
                    text.ends_with(&format!("#token={}", token.expose())),
                    "{text}"
                );
            }
        }
    }
}
