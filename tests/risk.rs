//! The rule table of `auth::risk` and its properties: every value of every observed field, with and
//! without grants and hints, so the properties are checked on all cases, not on a sample.

use auth::risk::{
    Assessment, Demand, Hint, HintKind, Limits, Observed, Reason, SessionDevice, assess, methods,
};
use auth::session::Times;
use auth::session_cap::Class;
use auth::step_up::{Grant, Method};
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid")
}

fn times(age: Duration) -> Times {
    Times {
        created_at: now() - age,
        last_seen: now(),
    }
}

fn grant(method: Method, age: Duration) -> Grant {
    Grant {
        method,
        granted_at: now() - age,
        expires_at: now() - age + Duration::minutes(5),
        totp_step: None,
    }
}

fn hint(age: Duration) -> Hint {
    Hint {
        kind: HintKind::NewCountry,
        at: now() - age,
    }
}

fn calm(class: Class) -> Observed<'static> {
    Observed {
        class,
        times: Some(times(Duration::hours(1))),
        grant: None,
        device: SessionDevice::Same,
        failed_second_steps: Some(0),
    }
}

fn run(seen: &Observed<'_>, hints: &[Hint]) -> Assessment {
    assess(seen, hints, &Limits::default(), now())
}

/// One row of the table: what changes on a calm request, and the demand for `Read`,
/// `SensitiveRead`, `Write` and `Manage`.
fn row(change: impl Fn(&mut Observed<'static>), hints: &[Hint], want: [Demand; 4]) {
    for (class, want) in Class::ALL.into_iter().zip(want) {
        let mut seen = calm(class);
        change(&mut seen);
        assert_eq!(run(&seen, hints).demand, want, "{seen:?} {hints:?}");
    }
}

#[test]
fn the_rule_table() {
    use Demand::{None as Pass, SignInAgain as Again, StepUp as Up, StrongStepUp as Strong};

    let raised = [Pass, Up, Up, Strong];
    row(|_| {}, &[], [Pass, Pass, Pass, Up]);
    row(
        |s| s.times = Some(times(Duration::hours(12) + Duration::seconds(1))),
        &[],
        [Pass, Up, Up, Up],
    );
    row(
        |s| s.times = Some(times(Duration::hours(12))),
        &[],
        [Pass, Pass, Pass, Up],
    );
    row(|_| {}, &[hint(Duration::ZERO)], raised);
    row(|s| s.device = SessionDevice::Missing, &[], raised);
    row(|s| s.device = SessionDevice::Unknown, &[], raised);
    row(|s| s.failed_second_steps = Some(3), &[], raised);
    row(|s| s.failed_second_steps = None, &[], raised);
    row(
        |s| s.failed_second_steps = Some(2),
        &[],
        [Pass, Pass, Pass, Up],
    );
    row(
        |s| s.device = SessionDevice::Other,
        &[],
        [Up, Strong, Strong, Again],
    );
    row(|s| s.times = None, &[], [Again; 4]);
    row(
        |s| s.times = Some(times(-Duration::seconds(1))),
        &[],
        [Again; 4],
    );
}

#[test]
fn a_grant_satisfies_by_strength_and_only_while_fresh() {
    let password = grant(Method::Password, Duration::minutes(1));
    let totp = grant(Method::Totp, Duration::minutes(1));
    let stale = grant(Method::Passkey, Duration::minutes(5));
    let future = grant(Method::Passkey, -Duration::seconds(1));
    for (grant, device, class, want) in [
        (&password, SessionDevice::Same, Class::Manage, Demand::None),
        (
            &password,
            SessionDevice::Missing,
            Class::Manage,
            Demand::StrongStepUp,
        ),
        (&totp, SessionDevice::Missing, Class::Manage, Demand::None),
        (
            &totp,
            SessionDevice::Other,
            Class::Manage,
            Demand::SignInAgain,
        ),
        (&stale, SessionDevice::Same, Class::Manage, Demand::StepUp),
        (&future, SessionDevice::Same, Class::Manage, Demand::StepUp),
    ] {
        let seen = Observed {
            grant: Some(grant),
            device,
            ..calm(class)
        };
        assert_eq!(run(&seen, &[]).demand, want, "{seen:?}");
    }
}

#[test]
fn a_grant_answers_only_a_hint_older_than_itself() {
    let grant = grant(Method::Passkey, Duration::minutes(2));
    let seen = Observed {
        grant: Some(&grant),
        ..calm(Class::Write)
    };
    assert_eq!(
        run(&seen, &[hint(Duration::minutes(3))]).demand,
        Demand::None
    );
    for newer in [Duration::minutes(2), Duration::minutes(1)] {
        let got = run(&seen, &[hint(newer)]);
        assert_eq!(got.demand, Demand::StepUp);
        assert_eq!(got.reasons, [Reason::Hint(HintKind::NewCountry)]);
    }
}

/// Every combination of the observed fields, ordered from the best value to the worst in each.
fn all_cases(grants: &[Grant]) -> Vec<Observed<'_>> {
    let mut cases = Vec::new();
    let grants: Vec<Option<&Grant>> = std::iter::once(None)
        .chain(grants.iter().map(Some))
        .collect();
    for class in Class::ALL {
        for times in [
            Some(times(Duration::ZERO)),
            Some(times(Duration::days(2))),
            None,
        ] {
            for &grant in &grants {
                for device in [
                    SessionDevice::Same,
                    SessionDevice::Missing,
                    SessionDevice::Unknown,
                    SessionDevice::Other,
                ] {
                    for failed_second_steps in [Some(0), Some(9), None] {
                        cases.push(Observed {
                            class,
                            times,
                            grant,
                            device,
                            failed_second_steps,
                        });
                    }
                }
            }
        }
    }
    cases
}

#[test]
fn a_hint_or_a_worse_value_never_lowers_the_demand() {
    let grants = [
        grant(Method::Password, Duration::minutes(1)),
        grant(Method::Passkey, Duration::minutes(1)),
    ];
    let hints = [hint(Duration::ZERO), hint(Duration::hours(1))];
    for seen in all_cases(&grants) {
        let base = run(&seen, &[]).demand;
        for h in hints {
            assert!(run(&seen, &[h]).demand >= base, "{seen:?} {h:?}");
        }
        for worse in [
            Observed {
                times: None,
                ..seen
            },
            Observed {
                grant: None,
                ..seen
            },
            Observed {
                device: SessionDevice::Other,
                ..seen
            },
            Observed {
                failed_second_steps: None,
                ..seen
            },
        ] {
            assert!(run(&worse, &[]).demand >= base, "{seen:?} -> {worse:?}");
        }
    }
}

#[test]
fn read_asks_no_more_than_write_and_write_no_more_than_manage() {
    let grants = [grant(Method::Password, Duration::minutes(1))];
    for seen in all_cases(&grants) {
        let of = |class| run(&Observed { class, ..seen }, &[hint(Duration::ZERO)]).demand;
        assert!(of(Class::Read) <= of(Class::Write), "{seen:?}");
        assert!(of(Class::Write) <= of(Class::Manage), "{seen:?}");
    }
}

#[test]
fn without_a_fresh_grant_manage_is_never_free() {
    let stale = [grant(Method::Passkey, Duration::hours(1))];
    for seen in all_cases(&stale) {
        let manage = Observed {
            class: Class::Manage,
            ..seen
        };
        assert_ne!(run(&manage, &[]).demand, Demand::None, "{manage:?}");
    }
}

#[test]
fn order_and_repetition_of_hints_do_not_matter() {
    let a = hint(Duration::ZERO);
    let b = Hint {
        kind: HintKind::NewNetwork,
        at: now() - Duration::hours(1),
    };
    for seen in all_cases(&[]) {
        let want = run(&seen, &[a, b]);
        assert_eq!(run(&seen, &[b, a]), want, "{seen:?}");
        assert_eq!(run(&seen, &[b, a, b, a]), want, "{seen:?}");
    }
}

#[test]
fn extreme_times_and_limits_never_panic() {
    let ends = [
        OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT),
        OffsetDateTime::new_utc(time::Date::MAX, time::Time::MIDNIGHT),
    ];
    for created_at in ends {
        for at in ends {
            for write_age in [Duration::MIN, Duration::MAX] {
                let seen = Observed {
                    times: Some(Times {
                        created_at,
                        last_seen: created_at,
                    }),
                    ..calm(Class::Manage)
                };
                let limits = Limits {
                    write_age,
                    failed_second_steps: 0,
                };
                let hints = [Hint {
                    kind: HintKind::NewUserAgent,
                    at,
                }];
                for now in ends {
                    assert_ne!(assess(&seen, &hints, &limits, now).demand, Demand::None);
                }
            }
        }
    }
}

#[test]
fn methods_never_offer_the_password_for_a_strong_step_up() {
    use Method::{Passkey, Password, Totp};

    let all = [Password, Totp, Passkey];
    assert_eq!(methods(Demand::StepUp, &all), all);
    assert_eq!(methods(Demand::StrongStepUp, &all), [Passkey]);
    assert_eq!(methods(Demand::StrongStepUp, &[Password, Totp]), [Totp]);
    assert_eq!(
        methods(Demand::StrongStepUp, &[Password]),
        Vec::<Method>::new()
    );
    for demand in [Demand::None, Demand::SignInAgain] {
        assert_eq!(methods(demand, &all), Vec::<Method>::new());
    }
    assert_eq!(methods(Demand::StepUp, &[]), Vec::<Method>::new());
}
