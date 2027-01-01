//! The rules of the sign-in engine, each one as an attack that must fail.

use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use auth::password::{Hasher, Params};
use auth::second_factor::{Account, Enrolled, Factor, Policy};
use auth::sign_in::{
    Client, Config, Engine, Found, Next, Refused, SessionState, Typed, may_change_factors,
};
use time::{Duration, OffsetDateTime};

static HOME: LazyLock<Client> = LazyLock::new(|| client("203.0.113.7"));
static ELSEWHERE: LazyLock<Client> = LazyLock::new(|| client("198.51.100.9"));

fn client(text: &str) -> Client {
    Client::from_trusted_header(text).expect("an address")
}

/// Random per test run, so no password is written in the source.
fn right_password() -> String {
    static PASSWORD: LazyLock<String> =
        LazyLock::new(|| format!("{:016x}", RandomState::new().hash_one(0_u8)));
    PASSWORD.clone()
}

fn wrong_password() -> String {
    let mut password = right_password();
    password.push('!');
    password
}

struct App {
    engine: Engine<u64>,
    phc: String,
    enrolled: Enrolled,
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("ts")
}

fn totp() -> Enrolled {
    Enrolled {
        totp: true,
        ..Enrolled::default()
    }
}

fn app(policy: Policy, enrolled: Enrolled) -> App {
    let hasher = Hasher::new(Params::cheap()).expect("params");
    let phc = hasher.hash(&right_password()).expect("hash");
    App {
        engine: Engine::new(hasher, policy, Config::default()),
        phc,
        enrolled,
    }
}

impl App {
    fn found(&self) -> Found<'_, u64> {
        Found {
            id: 7,
            password_hash: Some(&self.phc),
            account: Account {
                created_at: now(),
                enrolled: self.enrolled,
            },
        }
    }

    fn password(&self, password: &str, client: &Client) -> Result<Next<u64>, Refused> {
        self.password_from(password, client, false)
    }

    fn password_from(
        &self,
        password: &str,
        client: &Client,
        known_device: bool,
    ) -> Result<Next<u64>, Refused> {
        let typed = Typed {
            login: "ann@example.com",
            password,
            client,
            known_device,
        };
        self.engine
            .password_step(typed, Some(self.found()), now())
            .map(|p| p.next)
    }

    /// A pending token after the right password.
    fn pending(&self) -> String {
        match self
            .password(&right_password(), &HOME)
            .expect("right password")
        {
            Next::SecondFactor { pending, .. } | Next::Enrol { pending } => pending.to_string(),
            Next::SignedIn { .. } | Next::UseOtherAddress => panic!("expected a pending sign-in"),
        }
    }
}

fn required() -> Policy {
    Policy::Required {
        since: now(),
        grace: Duration::ZERO,
    }
}

#[test]
fn unknown_wrong_long_and_passwordless_accounts_answer_alike() {
    let app = app(Policy::Optional, Enrolled::default());
    let long = String::from('x').repeat(10_000);
    let right = right_password();
    let typed = |login, password| Typed {
        login,
        password,
        client: &HOME,
        known_device: false,
    };
    let unknown = app
        .engine
        .password_step(typed("nobody", &right), None, now());
    let no_password = app.engine.password_step(
        typed("sso", &right),
        Some(Found {
            password_hash: None,
            ..app.found()
        }),
        now(),
    );
    let long_login = "a".repeat(10_000);
    let huge = app
        .engine
        .password_step(typed(&long_login, &right), None, now());
    for got in [unknown, no_password, huge] {
        assert_eq!(got.map(|_| ()), Err(Refused::Wrong));
    }
    assert!(matches!(
        app.password(&wrong_password(), &HOME),
        Err(Refused::Wrong)
    ));
    assert!(matches!(app.password(&long, &HOME), Err(Refused::Wrong)));
}

/// Security keys registered only at another address: no session, no pending sign-in and no empty challenge,
/// and the right password costs nothing.
#[test]
fn keys_only_at_another_address_open_no_session() {
    let elsewhere = Enrolled {
        webauthn_elsewhere: 2,
        ..Enrolled::default()
    };
    for policy in [Policy::Off, Policy::Optional, required()] {
        let app = app(policy, elsewhere);
        for _ in 0..30 {
            assert!(matches!(
                app.password(&right_password(), &HOME),
                Ok(Next::UseOtherAddress)
            ));
        }
    }
    assert!(!may_change_factors(SessionState::Pending, &elsewhere));
}

#[test]
fn a_third_party_cannot_lock_the_user_out() {
    let app = app(Policy::Optional, Enrolled::default());
    for _ in 0..20 {
        assert!(matches!(
            app.password(&wrong_password(), &ELSEWHERE),
            Err(Refused::Wrong)
        ));
    }
    // the attacker's own pair stays locked, even with the right password, with the same answer
    assert!(matches!(
        app.password(&right_password(), &ELSEWHERE),
        Err(Refused::Wrong)
    ));
    // the user signs in as usual
    assert!(matches!(
        app.password(&right_password(), &HOME),
        Ok(Next::SignedIn { account: 7, .. })
    ));
}

#[test]
fn the_lock_ignores_case_and_spaces_in_the_login() {
    let app = app(Policy::Optional, Enrolled::default());
    for _ in 0..5 {
        assert!(app.password(&wrong_password(), &HOME).is_err());
    }
    let typed = Typed {
        login: "  ANN@example.com ",
        password: &right_password(),
        client: &HOME,
        known_device: false,
    };
    let got = app.engine.password_step(typed, Some(app.found()), now());
    assert_eq!(got.map(|_| ()), Err(Refused::Wrong));
}

#[test]
fn one_client_spraying_logins_is_throttled() {
    let app = app(Policy::Optional, Enrolled::default());
    let mut last = Ok(());
    for i in 0..51 {
        let login = format!("user{i}");
        let typed = Typed {
            login: &login,
            password: &wrong_password(),
            client: &ELSEWHERE,
            known_device: false,
        };
        last = app.engine.password_step(typed, None, now()).map(|_| ());
    }
    assert!(matches!(last, Err(Refused::Throttled { .. })));
}

#[test]
fn another_password_attempt_leaves_a_pending_sign_in_alone() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    assert!(app.password(&wrong_password(), &ELSEWHERE).is_err());
    assert!(app.password(&right_password(), &ELSEWHERE).is_ok());
    let attempt = app.engine.begin(&token, &HOME, now()).expect("still there");
    assert_eq!(app.engine.finish(attempt, Factor::Totp, now()), Ok(7));
}

#[test]
fn a_pending_sign_in_is_single_use_even_in_parallel() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let first = app.engine.begin(&token, &HOME, now()).expect("first");
    let second = app.engine.begin(&token, &HOME, now()).expect("second");
    assert_eq!(app.engine.finish(first, Factor::Totp, now()), Ok(7));
    assert_eq!(
        app.engine.finish(second, Factor::Totp, now()),
        Err(Refused::Expired)
    );
    assert_eq!(app.engine.pending_account(&token, now()), None);
}

#[test]
fn a_factor_that_was_not_offered_is_refused() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let attempt = app.engine.begin(&token, &HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish(attempt, Factor::RecoveryCode, now()),
        Err(Refused::Expired)
    );
}

#[test]
fn second_steps_are_counted_per_pending_and_per_account() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    for _ in 0..5 {
        let _failed = app.engine.begin(&token, &HOME, now()).expect("in budget");
    }
    assert_eq!(
        app.engine.begin(&token, &HOME, now()).map(|_| ()),
        Err(Refused::Expired)
    );
    // fresh pending sign-ins do not reset the account's budget of 10
    let token = app.pending();
    for _ in 0..5 {
        let _failed = app
            .engine
            .begin(&token, &ELSEWHERE, now())
            .expect("in budget");
    }
    let token = app.pending();
    assert!(matches!(
        app.engine.begin(&token, &ELSEWHERE, now()),
        Err(Refused::Throttled { .. })
    ));
}

#[test]
fn a_pending_sign_in_expires() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let later = now() + Duration::minutes(5);
    assert_eq!(
        app.engine.begin(&token, &HOME, later).map(|_| ()),
        Err(Refused::Expired)
    );
}

#[test]
fn revoke_drops_the_pending_sign_ins() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    app.engine.revoke(&7, now());
    assert_eq!(app.engine.pending_account(&token, now()), None);
}

#[test]
fn later_password_steps_never_push_a_pending_sign_in_out() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    for i in 0..30 {
        let client = Client::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)));
        for _ in 0..5 {
            assert!(app.password(&right_password(), &client).is_ok());
        }
    }
    assert_eq!(app.engine.pending_account(&token, now()), Some(7));
}

#[test]
fn revoke_also_cancels_a_password_step_already_under_way() {
    let app = app(Policy::Optional, totp());
    app.engine.revoke(&7, now() + Duration::seconds(1));
    // the step took its `now` before the revoke
    let token = app.pending();
    assert_eq!(app.engine.pending_account(&token, now()), None);
}

#[test]
fn revoke_also_cancels_a_password_step_that_would_sign_in() {
    let app = app(Policy::Optional, Enrolled::default());
    app.engine.revoke(&7, now() + Duration::seconds(1));
    // the step took its `now` before the revoke: no session, the answer of a wrong password
    assert!(matches!(
        app.password(&right_password(), &HOME),
        Err(Refused::Wrong)
    ));
    // a step that began after it is fine
    let typed = Typed {
        login: "ann@example.com",
        password: &right_password(),
        client: &ELSEWHERE,
        known_device: false,
    };
    let later = now() + Duration::seconds(2);
    assert!(matches!(
        app.engine.password_step(typed, Some(app.found()), later),
        Ok(passed) if matches!(passed.next, Next::SignedIn { .. })
    ));
}

#[test]
fn a_full_engine_refuses_a_new_pending_sign_in_and_keeps_the_live_ones() {
    let hasher = Hasher::new(Params::cheap()).expect("params");
    let phc = hasher.hash(&right_password()).expect("hash");
    let config = Config {
        max_pending: 2,
        ..Config::default()
    };
    let app = App {
        engine: Engine::new(hasher, Policy::Optional, config),
        phc,
        enrolled: totp(),
    };
    let first = app.pending();
    let second = app.pending();
    assert!(matches!(
        app.password(&right_password(), &HOME),
        Err(Refused::Wrong)
    ));
    assert_eq!(app.engine.pending_account(&first, now()), Some(7));
    assert_eq!(app.engine.pending_account(&second, now()), Some(7));
    // room comes back when one is used
    let attempt = app.engine.begin(&first, &HOME, now()).expect("begin");
    assert_eq!(app.engine.finish(attempt, Factor::Totp, now()), Ok(7));
    assert!(app.password(&right_password(), &HOME).is_ok());
}

#[test]
fn finish_refuses_an_attempt_that_outlived_the_pending_sign_in() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let attempt = app.engine.begin(&token, &HOME, now()).expect("begin");
    assert_eq!(
        app.engine
            .finish(attempt, Factor::Totp, now() + Duration::hours(1)),
        Err(Refused::Expired)
    );
}

#[test]
fn two_forced_enrolments_cannot_both_win() {
    let app = app(required(), Enrolled::default());
    let first = app.pending();
    let second = app.pending();
    let first = app.engine.begin(&first, &HOME, now()).expect("first");
    let second = app
        .engine
        .begin(&second, &ELSEWHERE, now())
        .expect("second");
    // both loaded "no factor yet" before either saved one
    let none = Enrolled::default();
    assert_eq!(app.engine.finish_enrolment(first, &none, now()), Ok(7));
    assert_eq!(
        app.engine.finish_enrolment(second, &none, now()),
        Err(Refused::Expired)
    );
}

#[test]
fn the_users_success_does_not_refill_a_guessers_budget() {
    let app = app(Policy::Optional, totp());
    let guessed = app.pending();
    let other = app.pending();
    for token in [&guessed, &other] {
        for _ in 0..4 {
            let _failed = app.engine.begin(token, &ELSEWHERE, now()).expect("budget");
        }
    }
    let token = app.pending();
    let right = app.engine.begin(&token, &HOME, now()).expect("user");
    assert_eq!(app.engine.finish(right, Factor::Totp, now()), Ok(7));
    // 8 wrong guesses stay counted: two are left of 10
    let token = app.pending();
    for _ in 0..2 {
        let _failed = app.engine.begin(&token, &ELSEWHERE, now()).expect("budget");
    }
    assert!(matches!(
        app.engine.begin(&token, &ELSEWHERE, now()),
        Err(Refused::Throttled { .. })
    ));
}

#[test]
fn parallel_second_steps_cannot_pass_the_budget() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let allowed = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..20)
            .map(|_| scope.spawn(|| app.engine.begin(&token, &HOME, now()).is_ok()))
            .collect();
        threads
            .into_iter()
            .filter_map(|t| t.join().ok())
            .filter(|ok| *ok)
            .count()
    });
    assert_eq!(allowed, 5);
}

#[test]
fn an_unknown_login_locks_exactly_like_a_known_one() {
    let app = app(Policy::Optional, Enrolled::default());
    let typed = Typed {
        login: "nobody",
        password: &wrong_password(),
        client: &HOME,
        known_device: false,
    };
    for _ in 0..8 {
        let got = app.engine.password_step(typed, None, now());
        assert_eq!(got.map(|_| ()), Err(Refused::Wrong));
    }
}

#[test]
fn a_stored_marker_that_is_no_hash_is_just_wrong() {
    let app = app(Policy::Optional, Enrolled::default());
    let typed = Typed {
        login: "disabled",
        password: &right_password(),
        client: &HOME,
        known_device: false,
    };
    for marker in ["", "!", "$argon2id$v=19$m=8,t=1,p=1"] {
        let found = Found {
            password_hash: Some(marker),
            ..app.found()
        };
        let got = app.engine.password_step(typed, Some(found), now());
        assert_eq!(got.map(|_| ()), Err(Refused::Wrong));
    }
}

#[test]
fn an_old_hash_asks_for_a_rehash() {
    let app = app(Policy::Optional, Enrolled::default());
    let old = Hasher::new(Params {
        iterations: Params::cheap().iterations + 1,
        ..Params::cheap()
    })
    .expect("params")
    .hash(&right_password())
    .expect("hash");
    let typed = Typed {
        login: "ann",
        password: &right_password(),
        client: &HOME,
        known_device: false,
    };
    let found = Found {
        password_hash: Some(&old),
        ..app.found()
    };
    let passed = app.engine.password_step(typed, Some(found), now());
    assert!(passed.is_ok_and(|p| p.rehash));
}

#[test]
fn a_pending_session_never_changes_factors_when_one_exists() {
    for enrolled in [
        totp(),
        Enrolled {
            webauthn: 1,
            ..Enrolled::default()
        },
    ] {
        assert!(!may_change_factors(SessionState::Pending, &enrolled));
        assert!(may_change_factors(SessionState::Full, &enrolled));
    }
    assert!(may_change_factors(
        SessionState::Pending,
        &Enrolled::default()
    ));
    // a challenge pending sign-in cannot be promoted by enrolling something new
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let attempt = app.engine.begin(&token, &HOME, now()).expect("begin");
    assert_eq!(
        app.engine
            .finish_enrolment(attempt, &Enrolled::default(), now()),
        Err(Refused::Expired)
    );
}

#[test]
fn a_forced_enrolment_enrols_the_first_factor_only() {
    let app = app(required(), Enrolled::default());
    let token = app.pending();
    // a factor appeared meanwhile (another device finished first): refused
    let attempt = app.engine.begin(&token, &HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish_enrolment(attempt, &totp(), now()),
        Err(Refused::Expired)
    );
    // it cannot pass as a challenge
    let attempt = app.engine.begin(&token, &HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish(attempt, Factor::Totp, now()),
        Err(Refused::Expired)
    );
    let attempt = app.engine.begin(&token, &HOME, now()).expect("begin");
    assert_eq!(
        app.engine
            .finish_enrolment(attempt, &Enrolled::default(), now()),
        Ok(7)
    );
}

#[test]
fn a_client_over_its_budget_cannot_begin_a_second_step() {
    let mut app = app_with(Config {
        client_attempts: 2,
        ..Config::default()
    });
    app.enrolled = totp();
    let token = app.pending();
    for _ in 0..2 {
        assert!(app.password(&wrong_password(), &ELSEWHERE).is_err());
    }
    assert!(matches!(
        app.engine.begin(&token, &ELSEWHERE, now()),
        Err(Refused::Throttled { .. })
    ));
    // the refused call used nothing of the pending sign-in: another client still finishes it
    let attempt = app.engine.begin(&token, &HOME, now()).expect("intact");
    assert_eq!(app.engine.finish(attempt, Factor::Totp, now()), Ok(7));
}

fn app_with(config: Config) -> App {
    let hasher = Hasher::new(Params::cheap()).expect("params");
    let phc = hasher.hash(&right_password()).expect("hash");
    App {
        engine: Engine::new(hasher, Policy::Optional, config),
        phc,
        enrolled: Enrolled::default(),
    }
}

fn many(i: u8) -> Client {
    Client::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
}

const CEILING: u8 = 10;

fn with_ceiling() -> App {
    app_with(Config {
        login_failures: usize::from(CEILING),
        ..Config::default()
    })
}

#[test]
fn a_stranger_with_many_clients_cannot_exceed_the_ceiling() {
    let app = with_ceiling();
    // up to the ceiling, every client has its own budget, and each guess is checked
    for i in 0..CEILING {
        assert!(matches!(
            app.password(&wrong_password(), &many(i)),
            Err(Refused::Wrong)
        ));
    }
    // past it the right password, from a client never seen, is refused like a wrong one
    for i in CEILING..CEILING + 5 {
        assert!(matches!(
            app.password(&right_password(), &many(i)),
            Err(Refused::Wrong)
        ));
    }
}

#[test]
fn a_client_locked_out_of_a_login_uses_no_more_of_its_ceiling() {
    let app = with_ceiling();
    // Its own budget is far below the ceiling; hammering past it must not lock the login for others.
    for _ in 0..CEILING * 3 {
        assert!(app.password(&wrong_password(), &HOME).is_err());
    }
    assert!(app.password(&right_password(), &ELSEWHERE).is_ok());
}

#[test]
fn successful_sign_ins_do_not_count_toward_the_ceiling() {
    let app = with_ceiling();
    for i in 0..CEILING - 1 {
        assert!(app.password(&wrong_password(), &many(i)).is_err());
    }
    // many right passwords from other clients, past the ceiling's size, all get in
    for i in 100..100 + CEILING * 3 {
        assert!(app.password(&right_password(), &many(i)).is_ok());
    }
}

#[test]
fn the_owner_with_a_known_device_signs_in_past_the_ceiling() {
    let app = with_ceiling();
    for i in 0..CEILING * 3 {
        assert!(app.password(&wrong_password(), &many(i)).is_err());
    }
    assert!(app.password(&right_password(), &many(200)).is_err());
    assert!(matches!(
        app.password_from(&right_password(), &HOME, true),
        Ok(Next::SignedIn { account: 7, .. })
    ));
    // a known device does not make a wrong password right
    assert!(matches!(
        app.password_from(&wrong_password(), &HOME, true),
        Err(Refused::Wrong)
    ));
    // and the device sign-in cleared the login's count: the cookie-less owner gets in again
    assert!(app.password(&right_password(), &many(201)).is_ok());
}

#[test]
fn a_stranger_cannot_lock_the_owners_device() {
    let app = with_ceiling();
    // the stranger only ever has no device: whatever they send, the owner's device is not counted
    for round in 0..4 {
        for i in 0..CEILING {
            assert!(app.password(&wrong_password(), &many(i + round)).is_err());
        }
    }
    assert!(app.password_from(&right_password(), &HOME, true).is_ok());
    // the owner's own device failures are not counted against the login either
    let app = with_ceiling();
    for _ in 0..CEILING * 3 {
        let _typo = app.password_from(&wrong_password(), &HOME, true);
    }
    assert!(app.password(&right_password(), &ELSEWHERE).is_ok());
}

#[test]
fn an_unknown_login_answers_like_a_known_one_past_the_ceiling() {
    let app = with_ceiling();
    let right = right_password();
    let ghost = |login: &str, i: u8, found: Option<Found<'_, u64>>| {
        let client = many(i);
        let typed = Typed {
            login,
            password: &right,
            client: &client,
            known_device: false,
        };
        app.engine.password_step(typed, found, now()).map(|_| ())
    };
    for i in 0..CEILING {
        assert_eq!(ghost("  Ghost@Example.com ", i, None), Err(Refused::Wrong));
    }
    // the counter is the normalized login: an account that exists under it is just as closed
    let found = ghost("ghost@example.com", 100, Some(app.found()));
    assert_eq!(found, Err(Refused::Wrong));
    assert_eq!(ghost("ghost@example.com", 101, None), Err(Refused::Wrong));
}

#[test]
fn only_failures_count_for_a_client() {
    let app = app(Policy::Optional, Enrolled::default());
    // a busy shared address: many users sign in, none is throttled by the others' successes
    for _ in 0..200 {
        assert!(app.password(&right_password(), &HOME).is_ok());
    }
    // but failures from it still reach the client limit (50) over several logins
    let mut last = Ok(());
    for i in 0..51 {
        let login = format!("user{i}");
        let typed = Typed {
            login: &login,
            password: &wrong_password(),
            client: &HOME,
            known_device: false,
        };
        last = app.engine.password_step(typed, None, now()).map(|_| ());
    }
    assert!(matches!(last, Err(Refused::Throttled { .. })));
}

#[test]
fn a_client_is_an_address_and_never_a_blank() {
    for blank in ["", " ", "\t \n"] {
        assert!(Client::from_trusted_header(blank).is_err(), "{blank:?}");
    }
    for bad in ["unknown", "-", "203.0.113.7:80", &"1".repeat(100)] {
        assert!(Client::from_trusted_header(bad).is_err(), "{bad}");
    }
    assert_eq!(client(" 203.0.113.7 "), *HOME);
    // one user of an IPv6 network is one client, in any spelling; another network is another client
    let a = client("2001:db8:1:2:aaaa::1");
    assert_eq!(a, client("2001:db8:1:2:bbbb::ffff"));
    assert_eq!(a, Client::from_ip("2001:db8:1:2::9".parse().expect("ip")));
    assert_ne!(a, client("2001:db8:1:3::1"));
    // IPv4-mapped IPv6 is the IPv4 client
    assert_eq!(client("::ffff:203.0.113.7"), *HOME);
}
