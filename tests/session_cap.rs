//! The laws of `session_cap`, one test each. Caps and classes are few, so every combination is
//! checked rather than sampled.

use auth::session_cap::{Cap, Class};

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
