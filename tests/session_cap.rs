//! The laws of `session_cap`, one test each. Caps and classes are few, so every combination is
//! checked rather than sampled.

use auth::session_cap::{
    Cap, Class, Condition, Device, Facts, Method, PasskeyAttachment, RaiseOutcome, Rule, Rules,
    SecondFactor, policy_cap, raise,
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

fn all_facts() -> Vec<Facts> {
    let methods = [
        Method::Password,
        Method::EmailLink,
        Method::Federated,
        Method::Passkey {
            user_verified: false,
            attachment: PasskeyAttachment::Platform,
        },
        Method::Passkey {
            user_verified: true,
            attachment: PasskeyAttachment::Platform,
        },
        Method::Passkey {
            user_verified: true,
            attachment: PasskeyAttachment::CrossPlatform,
        },
        Method::Passkey {
            user_verified: false,
            attachment: PasskeyAttachment::Unknown,
        },
    ];
    let second_factors = [
        SecondFactor::None,
        SecondFactor::Totp,
        SecondFactor::SecurityKey,
        SecondFactor::RecoveryCode,
        SecondFactor::ProviderMfa,
    ];
    let devices = [Device::Known, Device::New];
    let mut out = Vec::new();
    for method in methods {
        for second_factor in second_factors {
            for device in devices {
                out.push(Facts {
                    method,
                    second_factor,
                    device,
                });
            }
        }
    }
    out
}

#[test]
fn default_rules_give_a_full_cap() {
    let rules = Rules::default();
    assert!(rules.is_empty());
    assert!(rules.rules().is_empty());
    for facts in all_facts() {
        assert_eq!(policy_cap(&facts, &rules), Cap::full(), "{facts:?}");
    }
}

#[test]
fn raise_never_allows_a_class_that_user_cap_refuses() {
    let facts = Facts {
        method: Method::Passkey {
            user_verified: true,
            attachment: PasskeyAttachment::Platform,
        },
        second_factor: SecondFactor::None,
        device: Device::Known,
    };
    for policy in caps() {
        let rules = Rules::new([Rule::new(Condition::Device(Device::Known), policy)]);
        for current in caps() {
            for user_cap in caps() {
                let outcome = raise(current, user_cap, &facts, &rules);
                let result = outcome.cap();
                for k in Class::ALL {
                    assert!(
                        !result.allows(k) || user_cap.allows(k),
                        "current={current:?}, user_cap={user_cap:?}, policy={policy:?}, k={k:?}"
                    );
                }
                assert_eq!(outcome.rotate_session_id(), outcome.is_raised());
            }
        }
    }
}

#[test]
fn weaker_proof_than_the_rule_asks_for_does_not_raise() {
    // New device: read-only unless a user-verified passkey is used.
    let rules = Rules::default().with_rule(Rule::new(
        Condition::and([
            Condition::Device(Device::New),
            Condition::negated(Condition::MethodVerifiedPasskey),
        ]),
        Cap::read_only(),
    ));

    let initial_facts = Facts {
        method: Method::Password,
        second_factor: SecondFactor::Totp,
        device: Device::New,
    };
    let initial = policy_cap(&initial_facts, &rules);
    assert_eq!(initial, Cap::read_only());

    // Re-proving with TOTP or an unverified passkey or an e-mail link does not raise.
    for weaker in [
        initial_facts,
        Facts {
            method: Method::EmailLink,
            second_factor: SecondFactor::None,
            device: Device::New,
        },
        Facts {
            method: Method::Passkey {
                user_verified: false,
                attachment: PasskeyAttachment::CrossPlatform,
            },
            second_factor: SecondFactor::None,
            device: Device::New,
        },
    ] {
        let outcome = raise(initial, Cap::full(), &weaker, &rules);
        assert_eq!(outcome, RaiseOutcome::Unchanged(Cap::read_only()));
        assert!(!outcome.is_raised());
        assert!(!outcome.rotate_session_id());
    }

    // A verified passkey raises to full and requires rotating the session id.
    let verified_passkey = Facts {
        method: Method::Passkey {
            user_verified: true,
            attachment: PasskeyAttachment::CrossPlatform,
        },
        second_factor: SecondFactor::None,
        device: Device::New,
    };
    let raised = raise(initial, Cap::full(), &verified_passkey, &rules);
    assert_eq!(
        raised,
        RaiseOutcome::Raised {
            cap: Cap::full(),
            rotate_session_id: true,
        }
    );
    assert!(raised.is_raised());
    assert!(raised.rotate_session_id());
    assert_eq!(raised.cap(), Cap::full());
}

#[test]
fn raise_recomputes_only_the_policy_part_and_keeps_user_cap() {
    let rules = Rules::new([Rule::new(
        Condition::and([
            Condition::MethodFederated,
            Condition::negated(Condition::HasSecondFactor),
        ]),
        Cap::of([Class::Read, Class::SensitiveRead, Class::Write]),
    )]);
    let user_cap = Cap::of([Class::Read, Class::Write]);
    let federated_single = Facts {
        method: Method::Federated,
        second_factor: SecondFactor::None,
        device: Device::Known,
    };
    let current = user_cap.narrow(policy_cap(&federated_single, &rules));
    assert_eq!(current, user_cap);

    // Even with a stronger proof, user_cap still blocks SensitiveRead and Manage.
    let with_mfa = Facts {
        method: Method::Federated,
        second_factor: SecondFactor::ProviderMfa,
        device: Device::Known,
    };
    let outcome = raise(current, user_cap, &with_mfa, &rules);
    assert_eq!(outcome, RaiseOutcome::Unchanged(user_cap));
    assert!(!outcome.rotate_session_id());

    // When user_cap allows Write + Manage and policy blocked Manage, raising unlocks Manage.
    let user_write_manage = Cap::of([Class::Read, Class::Write, Class::Manage]);
    let capped = user_write_manage.narrow(policy_cap(&federated_single, &rules));
    assert_eq!(capped, Cap::of([Class::Read, Class::Write]));
    let outcome = raise(capped, user_write_manage, &with_mfa, &rules);
    assert_eq!(
        outcome,
        RaiseOutcome::Raised {
            cap: user_write_manage,
            rotate_session_id: true,
        }
    );
}

#[test]
fn rule_order_does_not_matter_and_all_conditions_match_as_documented() {
    let r1 = Rule::new(
        Condition::or([
            Condition::MethodPassword,
            Condition::MethodEmailLink,
            Condition::SecondFactor(SecondFactor::RecoveryCode),
        ]),
        Cap::of([Class::Read, Class::SensitiveRead, Class::Write]),
    );
    let r2 = Rule::new(
        Condition::and([
            Condition::MethodPasskey,
            Condition::PasskeyAttachment(PasskeyAttachment::CrossPlatform),
        ]),
        Cap::of([Class::Read, Class::Write, Class::Manage]),
    );
    let forward = Rules::new([r1.clone(), r2.clone()]);
    let reverse = Rules::new([r2, r1]);
    for facts in all_facts() {
        assert_eq!(policy_cap(&facts, &forward), policy_cap(&facts, &reverse));
    }
}
