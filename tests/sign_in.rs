//! The rules of the sign-in engine, each one as an attack that must fail.

use auth::password::{Hasher, Params};
use auth::second_factor::{Account, Enrolled, Factor, Policy};
use auth::sign_in::{
    Config, Engine, Found, Next, Refused, SessionState, Typed, may_change_factors,
};
use time::{Duration, OffsetDateTime};

const RIGHT: &str = "correct horse battery";
const HOME: &str = "203.0.113.7";
const ELSEWHERE: &str = "198.51.100.9";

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
    let phc = hasher.hash(RIGHT).expect("hash");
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

    fn password(&self, password: &str, client: &str) -> Result<Next<u64>, Refused> {
        let typed = Typed {
            login: "ann@example.com",
            password,
            client,
        };
        self.engine
            .password_step(typed, Some(self.found()), now())
            .map(|p| p.next)
    }

    /// A pending token after the right password.
    fn pending(&self) -> String {
        match self.password(RIGHT, HOME).expect("right password") {
            Next::SecondFactor { pending, .. } | Next::Enrol { pending } => pending.to_string(),
            Next::SignedIn { .. } => panic!("expected a pending sign-in"),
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
    let long = "x".repeat(10_000);
    let typed = |login, password| Typed {
        login,
        password,
        client: HOME,
    };
    let unknown = app
        .engine
        .password_step(typed("nobody", RIGHT), None, now());
    let no_password = app.engine.password_step(
        typed("sso", RIGHT),
        Some(Found {
            password_hash: None,
            ..app.found()
        }),
        now(),
    );
    let long_login = "a".repeat(10_000);
    let huge = app
        .engine
        .password_step(typed(&long_login, RIGHT), None, now());
    for got in [unknown, no_password, huge] {
        assert_eq!(got.map(|_| ()), Err(Refused::Wrong));
    }
    assert!(matches!(app.password("wrong", HOME), Err(Refused::Wrong)));
    assert!(matches!(app.password(&long, HOME), Err(Refused::Wrong)));
}

#[test]
fn a_third_party_cannot_lock_the_user_out() {
    let app = app(Policy::Optional, Enrolled::default());
    for _ in 0..20 {
        assert!(matches!(
            app.password("guess", ELSEWHERE),
            Err(Refused::Wrong)
        ));
    }
    // the attacker's own pair stays locked, even with the right password, with the same answer
    assert!(matches!(
        app.password(RIGHT, ELSEWHERE),
        Err(Refused::Wrong)
    ));
    // the user signs in as usual
    assert!(matches!(
        app.password(RIGHT, HOME),
        Ok(Next::SignedIn { account: 7, .. })
    ));
}

#[test]
fn the_lock_ignores_case_and_spaces_in_the_login() {
    let app = app(Policy::Optional, Enrolled::default());
    for _ in 0..5 {
        assert!(app.password("guess", HOME).is_err());
    }
    let typed = Typed {
        login: "  ANN@example.com ",
        password: RIGHT,
        client: HOME,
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
            password: "guess",
            client: ELSEWHERE,
        };
        last = app.engine.password_step(typed, None, now()).map(|_| ());
    }
    assert!(matches!(last, Err(Refused::Throttled { .. })));
}

#[test]
fn another_password_attempt_leaves_a_pending_sign_in_alone() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    assert!(app.password("wrong", ELSEWHERE).is_err());
    assert!(app.password(RIGHT, ELSEWHERE).is_ok());
    let attempt = app.engine.begin(&token, HOME, now()).expect("still there");
    assert_eq!(app.engine.finish(attempt, Factor::Totp), Ok(7));
}

#[test]
fn a_pending_sign_in_is_single_use_even_in_parallel() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let first = app.engine.begin(&token, HOME, now()).expect("first");
    let second = app.engine.begin(&token, HOME, now()).expect("second");
    assert_eq!(app.engine.finish(first, Factor::Totp), Ok(7));
    assert_eq!(
        app.engine.finish(second, Factor::Totp),
        Err(Refused::Expired)
    );
    assert_eq!(app.engine.pending_account(&token, now()), None);
}

#[test]
fn a_factor_that_was_not_offered_is_refused() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let attempt = app.engine.begin(&token, HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish(attempt, Factor::RecoveryCode),
        Err(Refused::Expired)
    );
}

#[test]
fn second_steps_are_counted_per_pending_and_per_account() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    for _ in 0..5 {
        let _failed = app.engine.begin(&token, HOME, now()).expect("in budget");
    }
    assert_eq!(
        app.engine.begin(&token, HOME, now()).map(|_| ()),
        Err(Refused::Expired)
    );
    // fresh pending sign-ins do not reset the account's budget of 10
    let token = app.pending();
    for _ in 0..5 {
        let _failed = app
            .engine
            .begin(&token, ELSEWHERE, now())
            .expect("in budget");
    }
    let token = app.pending();
    assert!(matches!(
        app.engine.begin(&token, ELSEWHERE, now()),
        Err(Refused::Throttled { .. })
    ));
}

#[test]
fn a_pending_sign_in_expires() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    let later = now() + Duration::minutes(5);
    assert_eq!(
        app.engine.begin(&token, HOME, later).map(|_| ()),
        Err(Refused::Expired)
    );
}

#[test]
fn revoke_drops_the_pending_sign_ins() {
    let app = app(Policy::Optional, totp());
    let token = app.pending();
    app.engine.revoke(&7);
    assert_eq!(app.engine.pending_account(&token, now()), None);
}

#[test]
fn only_the_oldest_pending_sign_ins_are_dropped() {
    let app = app(Policy::Optional, totp());
    let tokens: Vec<String> = (0..6)
        .map(|i| {
            let at = now() + Duration::seconds(i);
            // the pair counts password attempts until a full sign-in, so spread the clients
            let client = format!("client{i}");
            let typed = Typed {
                login: "ann@example.com",
                password: RIGHT,
                client: &client,
            };
            match app.engine.password_step(typed, Some(app.found()), at) {
                Ok(passed) => match passed.next {
                    Next::SecondFactor { pending, .. } => pending.to_string(),
                    other => panic!("{other:?}"),
                },
                Err(refused) => panic!("{refused:?}"),
            }
        })
        .collect();
    let at = now() + Duration::seconds(6);
    assert_eq!(app.engine.pending_account(&tokens[0], at), None);
    assert!(
        tokens[1..]
            .iter()
            .all(|t| app.engine.pending_account(t, at) == Some(7))
    );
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
    let attempt = app.engine.begin(&token, HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish_enrolment(attempt, &Enrolled::default()),
        Err(Refused::Expired)
    );
}

#[test]
fn a_forced_enrolment_enrols_the_first_factor_only() {
    let app = app(required(), Enrolled::default());
    let token = app.pending();
    // a factor appeared meanwhile (another device finished first): refused
    let attempt = app.engine.begin(&token, HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish_enrolment(attempt, &totp()),
        Err(Refused::Expired)
    );
    // it cannot pass as a challenge
    let attempt = app.engine.begin(&token, HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish(attempt, Factor::Totp),
        Err(Refused::Expired)
    );
    let attempt = app.engine.begin(&token, HOME, now()).expect("begin");
    assert_eq!(
        app.engine.finish_enrolment(attempt, &Enrolled::default()),
        Ok(7)
    );
}
