//! The laws of `session_cap`, one test each. Caps and classes are few, so every combination is
//! checked rather than sampled.

use auth::device::Seen;
use auth::session_cap::{
    Attachment, Cap, Class, Facts, Method, RaiseOutcome, Rule, Rules, SecondFactor, policy_cap,
    raise,
};

/// All sixteen caps.
fn caps() -> Vec<Cap> {
    (0..16_u8)
        .map(|bits| {
            Cap::of(
                Class::ALL
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| bits & (1 << i) != 0)
                    .map(|(_, class)| class),
            )
        })
        .collect()
}

#[test]
fn there_are_sixteen_distinct_caps() {
    let all = caps();
    for (i, cap) in all.iter().enumerate() {
        assert!(!all[..i].contains(cap), "{cap:?} twice");
    }
    assert!(all.contains(&Cap::full()));
    assert!(all.contains(&Cap::read_only()));
}

#[test]
fn narrow_is_commutative() {
    for c in caps() {
        for d in caps() {
            assert_eq!(c.narrow(d), d.narrow(c));
        }
    }
}

#[test]
fn narrow_is_associative() {
    for c in caps() {
        for d in caps() {
            for e in caps() {
                assert_eq!(c.narrow(d).narrow(e), c.narrow(d.narrow(e)));
            }
        }
    }
}

#[test]
fn narrow_is_idempotent() {
    for c in caps() {
        assert_eq!(c.narrow(c), c);
        for d in caps() {
            assert_eq!(c.narrow(d).narrow(d), c.narrow(d));
        }
    }
}

#[test]
fn full_is_the_identity_of_narrow() {
    for c in caps() {
        assert_eq!(c.narrow(Cap::full()), c);
    }
}

#[test]
fn a_narrowed_cap_allows_nothing_either_side_refuses() {
    for c in caps() {
        for d in caps() {
            for k in Class::ALL {
                assert_eq!(c.narrow(d).allows(k), c.allows(k) && d.allows(k));
            }
        }
    }
}

#[test]
fn no_sequence_of_operations_brings_a_refused_class_back() {
    // `narrow` and a trip through the column are all that leads from a cap to a cap.
    for start in caps() {
        for d in caps() {
            for e in caps() {
                let narrowed = start.narrow(d);
                let stored = Cap::from_column(narrowed.to_column().as_deref()).expect("own text");
                let end = stored.narrow(e);
                for k in Class::ALL {
                    assert!(!end.allows(k) || start.allows(k), "{start:?} {d:?} {e:?}");
                }
            }
        }
    }
}

#[test]
fn access_is_the_rights_intersected_with_the_cap() {
    for held in caps() {
        // A user's rights, here one per class held; an administrator holds all four.
        let rights: Vec<Class> = Class::ALL.into_iter().filter(|k| held.allows(*k)).collect();
        for cap in caps() {
            let access: Vec<Class> = cap.limit(rights.clone(), |k| *k).collect();
            for k in Class::ALL {
                assert_eq!(access.contains(&k), rights.contains(&k) && cap.allows(k));
                assert_eq!(access.contains(&k), cap.permits(rights.contains(&k), k));
            }
        }
    }
}

#[test]
fn read_only_allows_read_only() {
    let table = [
        (Class::Read, true),
        (Class::SensitiveRead, false),
        (Class::Write, false),
        (Class::Manage, false),
    ];
    assert_eq!(table.map(|(k, _)| k), Class::ALL);
    for (class, allowed) in table {
        assert_eq!(Cap::read_only().allows(class), allowed, "{class:?}");
        assert!(Cap::full().allows(class), "{class:?}");
    }
}

#[test]
fn the_column_text_round_trips_and_is_stable() {
    for c in caps() {
        assert_eq!(
            Cap::from_column(c.to_column().as_deref()).expect("own text"),
            c
        );
    }
    assert_eq!(Cap::full().to_column(), None);
    assert_eq!(
        Cap::read_only().to_column().as_deref(),
        Some("v1:class:read")
    );
    assert_eq!(Cap::of([]).to_column().as_deref(), Some("v1:class:"));
    assert_eq!(
        Cap::of([Class::Write, Class::Read, Class::Write])
            .to_column()
            .as_deref(),
        Some("v1:class:read,write")
    );
}

#[test]
fn unknown_or_newer_text_is_an_error() {
    for text in [
        "",
        "read",
        "v1:",
        "v1:class",
        "v2:class:read",
        "v1:allow:doc.read",
        "v1:class:admin",
        "v1:class:read,admin",
        "v1:class:read,",
        "v1:class:read,read",
        "v1:class:write,read",
        "v1:class:read,sensitive-read,write,manage",
        "v1:class:Read",
        "v1:class:read ",
    ] {
        assert!(Cap::from_column(Some(text)).is_err(), "{text:?}");
    }
}

fn sample_facts() -> [Facts; 6] {
    [
        Facts {
            method: Method::Password,
            second_factor: SecondFactor::None,
            user_verified: false,
            attachment: None,
            device: Seen::New,
            federated_mfa: false,
        },
        Facts {
            method: Method::Password,
            second_factor: SecondFactor::Totp,
            user_verified: false,
            attachment: None,
            device: Seen::New,
            federated_mfa: false,
        },
        Facts {
            method: Method::Password,
            second_factor: SecondFactor::RecoveryCode,
            user_verified: false,
            attachment: None,
            device: Seen::Missing,
            federated_mfa: false,
        },
        Facts {
            method: Method::Passkey,
            second_factor: SecondFactor::None,
            user_verified: false,
            attachment: Some(Attachment::Platform),
            device: Seen::New,
            federated_mfa: false,
        },
        Facts {
            method: Method::Passkey,
            second_factor: SecondFactor::None,
            user_verified: true,
            attachment: Some(Attachment::CrossPlatform),
            device: Seen::New,
            federated_mfa: false,
        },
        Facts {
            method: Method::Federated,
            second_factor: SecondFactor::None,
            user_verified: false,
            attachment: None,
            device: Seen::Known,
            federated_mfa: false,
        },
    ]
}

fn new_device_rule() -> Rule {
    Rule::new("new-device-needs-verified-passkey", Cap::read_only(), |f| {
        f.device != Seen::Known && !(f.method == Method::Passkey && f.user_verified)
    })
}

fn federated_no_mfa_rule() -> Rule {
    Rule::new(
        "federated-without-mfa-no-manage",
        Cap::of([Class::Read, Class::SensitiveRead, Class::Write]),
        |f| f.method == Method::Federated && !f.federated_mfa,
    )
}

#[test]
fn default_rules_give_a_full_cap() {
    for rules in [Rules::default(), Rules::none()] {
        assert!(rules.is_empty());
        assert!(rules.rules().is_empty());
        for facts in sample_facts() {
            assert_eq!(policy_cap(facts, &rules), Cap::full(), "{facts:?}");
        }
    }
}

#[test]
fn policy_cap_does_not_depend_on_rule_order() {
    let ab = Rules::new([new_device_rule(), federated_no_mfa_rule()]);
    let ba = Rules::new([federated_no_mfa_rule(), new_device_rule()]);
    for facts in sample_facts() {
        assert_eq!(policy_cap(facts, &ab), policy_cap(facts, &ba), "{facts:?}");
    }
}

#[test]
fn adding_a_rule_never_widens_policy_cap() {
    let base = Rules::new([new_device_rule()]);
    let more = base.clone().with_rule(federated_no_mfa_rule());
    assert_eq!(more.rules().len(), 2);
    for facts in sample_facts() {
        let before = policy_cap(facts, &base);
        let after = policy_cap(facts, &more);
        for k in Class::ALL {
            assert!(!after.allows(k) || before.allows(k), "{facts:?} {k:?}");
        }
    }
}

#[test]
fn raise_never_allows_a_class_that_user_cap_refuses() {
    let rule_sets = [
        Rules::default(),
        Rules::new([new_device_rule(), federated_no_mfa_rule()]),
    ];
    for rules in &rule_sets {
        for facts in sample_facts() {
            for current in caps() {
                for user_cap in caps() {
                    let out = raise(current, user_cap, facts, rules);
                    for k in Class::ALL {
                        assert!(
                            !out.cap().allows(k) || user_cap.allows(k),
                            "current={current:?} user_cap={user_cap:?} facts={facts:?} class={k:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn a_weaker_proof_than_the_rule_asks_for_does_not_raise() {
    let rules = Rules::new([new_device_rule()]);
    let weak_totp = Facts {
        method: Method::Password,
        second_factor: SecondFactor::Totp,
        user_verified: false,
        attachment: None,
        device: Seen::New,
        federated_mfa: false,
    };
    let unverified_passkey = Facts {
        method: Method::Passkey,
        second_factor: SecondFactor::None,
        user_verified: false,
        attachment: Some(Attachment::Platform),
        device: Seen::New,
        federated_mfa: false,
    };
    let initial = policy_cap(weak_totp, &rules);
    assert_eq!(initial, Cap::read_only());

    for proof in [weak_totp, unverified_passkey] {
        let out = raise(initial, Cap::full(), proof, &rules);
        assert_eq!(out, RaiseOutcome::Unchanged(Cap::read_only()));
        assert_eq!(out.cap(), Cap::read_only());
        assert!(!out.rotate_session_id());
    }
}

#[test]
fn a_stronger_proof_raises_only_the_policy_part_and_asks_to_rotate() {
    let rules = Rules::new([new_device_rule()]);
    let verified_passkey = Facts {
        method: Method::Passkey,
        second_factor: SecondFactor::None,
        user_verified: true,
        attachment: Some(Attachment::CrossPlatform),
        device: Seen::New,
        federated_mfa: false,
    };

    let full = raise(Cap::read_only(), Cap::full(), verified_passkey, &rules);
    assert_eq!(full, RaiseOutcome::Raised(Cap::full()));
    assert_eq!(full.cap(), Cap::full());
    assert!(full.rotate_session_id());

    let user_cap = Cap::of([Class::Read, Class::Write]);
    let partial = raise(Cap::read_only(), user_cap, verified_passkey, &rules);
    assert_eq!(partial, RaiseOutcome::Raised(user_cap));
    assert_eq!(partial.cap(), user_cap);
    assert!(partial.rotate_session_id());
    assert!(!partial.cap().allows(Class::Manage));
    assert!(!partial.cap().allows(Class::SensitiveRead));
}

#[test]
fn a_user_chosen_read_only_cap_is_never_raised() {
    let rules = Rules::new([new_device_rule()]);
    let verified_passkey = Facts {
        method: Method::Passkey,
        second_factor: SecondFactor::None,
        user_verified: true,
        attachment: Some(Attachment::Platform),
        device: Seen::New,
        federated_mfa: false,
    };
    let out = raise(Cap::read_only(), Cap::read_only(), verified_passkey, &rules);
    assert_eq!(out, RaiseOutcome::Unchanged(Cap::read_only()));
    assert!(!out.rotate_session_id());
}

#[test]
fn a_proof_weaker_than_current_does_not_raise_or_rotate() {
    let rules = Rules::new([new_device_rule()]);
    let current = Cap::of([Class::Read, Class::Write]);
    let weak = Facts {
        method: Method::EmailLink,
        second_factor: SecondFactor::None,
        user_verified: false,
        attachment: None,
        device: Seen::New,
        federated_mfa: false,
    };
    let out = raise(current, Cap::full(), weak, &rules);
    assert_eq!(out, RaiseOutcome::Unchanged(current));
    assert!(!out.rotate_session_id());
}

#[test]
fn rule_accessors_and_debug_work() {
    let rule = new_device_rule();
    assert_eq!(rule.name(), "new-device-needs-verified-passkey");
    assert_eq!(rule.cap(), Cap::read_only());
    let shown = format!("{rule:?}");
    assert!(shown.contains("new-device-needs-verified-passkey"));
}
