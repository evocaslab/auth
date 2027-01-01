//! Built-in practice tests: what every consumer gets by upgrading (HQ practices/shared-libraries.md,
//! rule 8; the rules are in practices/auth-and-security.md). Changing one is a behavior change for
//! every consumer: CHANGELOG entry.

use auth::email;
use auth::key_ring::KeyRing;
use auth::password::{Hasher, MAX_PASSWORD_LEN, Params, Policy, pwned};
use auth::recovery::{self, CODE_COUNT};
use auth::sealed::{self, Context, Sealed};
use auth::secret::{Key, OVERHEAD};
use auth::throttle::{LockoutPolicy, PendingStore, Throttle};
use auth::token::{self, Token};
use auth::totp::{STEP_SECONDS, Secret};
use auth::{Error, constant_time_eq};
use time::{Duration, OffsetDateTime};

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn is_policy_error(result: &auth::Result<()>) -> bool {
    matches!(result, Err(Error::PasswordPolicy(_)))
}

// --- constant-time compare ---------------------------------------------------------------------

#[test]
fn equal_strings_compare_equal() {
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn a_difference_at_any_position_is_found() {
    let base = b"0123456789abcdef";
    for i in 0..base.len() {
        let mut other = *base;
        other[i] ^= 1;
        assert!(!constant_time_eq(base, &other), "difference at {i} missed");
    }
}

#[test]
fn different_lengths_are_never_equal() {
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(!constant_time_eq(b"", b"a"));
}

// --- passwords ---------------------------------------------------------------------------------

#[test]
fn default_hash_is_argon2id_at_the_owasp_floor() {
    let params = Params::default();
    assert_eq!(
        (params.memory_kib, params.iterations, params.parallelism),
        (19 * 1024, 2, 1),
        "OWASP floor: 19 MiB, 2 iterations, 1 lane"
    );
    let hasher = Hasher::new(params).unwrap();
    let phc = hasher.hash("correct horse battery").unwrap();
    assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
    assert!(hasher.verify("correct horse battery", &phc));
    assert!(!hasher.verify("correct horse batterx", &phc));
    assert!(!hasher.needs_rehash(&phc));
}

#[test]
fn each_hash_has_a_fresh_salt() {
    let hasher = Hasher::new(Params::cheap()).unwrap();
    assert_ne!(
        hasher.hash("same password!").unwrap(),
        hasher.hash("same password!").unwrap()
    );
}

#[test]
fn malformed_hashes_are_a_mismatch_and_a_rehash() {
    let hasher = Hasher::new(Params::cheap()).unwrap();
    for bad in [
        "",
        "not a phc string",
        "$argon2id$",
        "$2b$12$abcdefghijklmnopqrstuv",
    ] {
        assert!(!hasher.verify("whatever password", bad), "{bad:?}");
        assert!(hasher.needs_rehash(bad), "{bad:?}");
    }
}

#[test]
fn a_hash_with_other_parameters_still_verifies_and_is_flagged_for_rehash() {
    let old = Hasher::new(Params::cheap()).unwrap();
    let new = Hasher::new(Params {
        iterations: 2,
        ..Params::cheap()
    })
    .unwrap();
    let phc = old.hash("correct horse battery").unwrap();
    assert!(
        new.verify("correct horse battery", &phc),
        "login still works"
    );
    assert!(new.needs_rehash(&phc), "and the hash is upgraded after it");
    assert!(!old.needs_rehash(&phc));
}

#[test]
fn a_long_password_is_never_truncated() {
    let hasher = Hasher::new(Params::cheap()).unwrap();
    let long = "a".repeat(200);
    let phc = hasher.hash(&long).unwrap();
    assert!(hasher.verify(&long, &phc));
    assert!(
        !hasher.verify(&format!("{}b", &long[..199]), &phc),
        "last character counts"
    );
    assert!(
        !hasher.verify(&long[..72], &phc),
        "no bcrypt-style cut at 72 bytes"
    );
}

#[test]
fn unknown_users_burn_a_verification() {
    // `burn` runs the same Argon2 work as a failed `verify` of a real hash: both take far longer
    // than a fast hash would (a parameter-less sanity check, not a timing assertion).
    let hasher = Hasher::new(Params::default()).unwrap();
    let phc = hasher.hash("correct horse battery").unwrap();
    let start = std::time::Instant::now();
    assert!(!hasher.verify("wrong horse battery", &phc));
    let real = start.elapsed();
    let start = std::time::Instant::now();
    hasher.burn();
    let burned = start.elapsed();
    assert!(burned > real / 10, "burn {burned:?} vs verify {real:?}");
}

#[test]
fn policy_follows_nist() {
    let policy = Policy::default();
    assert!(policy.check("correct horse battery", "ali").is_ok());
    assert!(is_policy_error(&policy.check("short", "ali")));
    assert!(policy.check("11 chars ok", "ali").is_err(), "11 characters");
    assert!(policy.check("12 chars ok!!", "ali").is_ok());
    assert!(
        policy.check(&"a1 ".repeat(21), "ali").is_ok(),
        "63 characters with spaces, no composition rules"
    );
    assert!(
        policy.check(&"я".repeat(64), "ali").is_ok(),
        "64+ allowed, Unicode counts as characters"
    );
    assert!(policy.check(&"x".repeat(MAX_PASSWORD_LEN), "ali").is_ok());
    assert!(
        is_policy_error(&policy.check(&"x".repeat(MAX_PASSWORD_LEN + 1), "ali")),
        "refused, never truncated"
    );
    assert!(
        is_policy_error(&policy.check("Password123", "ali")),
        "common"
    );
    assert!(
        is_policy_error(&policy.check("my name is Alirex here", "alirex")),
        "contains the username"
    );
    assert!(
        Policy::password_only()
            .check("twelve chars!!", "ali")
            .is_err(),
        "a password-only app needs 15"
    );
    assert!(
        Policy::password_only()
            .check("fifteen chars!!!", "ali")
            .is_ok()
    );
}

#[test]
fn only_the_five_character_prefix_leaves_a_breach_query() {
    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8; the API sees "5BAA6" only.
    let query = pwned::Query::new("password");
    assert_eq!(query.prefix(), "5BAA6");
    assert_eq!(query.prefix().len(), pwned::PREFIX_LEN);
    let shown = format!("{query:?}");
    assert!(
        !shown.contains("1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
        "Debug hides the suffix"
    );
    assert!(!shown.contains("password"), "and the password");
}

// --- TOTP --------------------------------------------------------------------------------------

/// RFC 6238 appendix B, SHA-1 secret "12345678901234567890": the 8-digit codes end in these 6.
#[test]
fn totp_matches_the_rfc_6238_vectors() {
    let secret = Secret::from_bytes(b"12345678901234567890".to_vec());
    for (at, code) in [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ] {
        assert_eq!(secret.code_at(at), code, "at {at}");
        assert_eq!(secret.check(code, at), Some(at / STEP_SECONDS), "at {at}");
    }
}

#[test]
fn totp_accepts_one_step_of_skew_each_way_and_no_more() {
    let secret = Secret::generate();
    let at = 1_800_000_000; // a step boundary
    let step = at / STEP_SECONDS;
    let code = secret.code_at(at);
    assert_eq!(code.len(), 6);
    assert_eq!(secret.check(&code, at + 29), Some(step), "same step");
    assert_eq!(secret.check(&code, at + 30), Some(step), "one step late");
    assert_eq!(secret.check(&code, at - 1), Some(step), "one step early");
    assert_eq!(secret.check(&code, at + 60), None, "two steps late");
    assert_eq!(secret.check(&code, at - 31), None, "two steps early");
}

#[test]
fn totp_code_is_accepted_once() {
    let secret = Secret::generate();
    let at = 1_800_000_000;
    let code = secret.code_at(at);
    let step = secret.check_after(&code, at, None).expect("first use");
    assert_eq!(secret.check_after(&code, at, Some(step)), None, "replay");
    assert_eq!(
        secret.check_after(&code, at + 30, Some(step)),
        None,
        "replay in the next step's skew"
    );
    let later = secret.code_at(at + 30);
    assert_eq!(
        secret.check_after(&later, at + 30, Some(step)),
        Some(step + 1)
    );
}

#[test]
fn totp_input_is_lenient_about_spaces_and_strict_about_shape() {
    let secret = Secret::generate();
    let at = 1_800_000_000;
    let code = secret.code_at(at);
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    assert!(secret.check(&spaced, at).is_some());
    for bad in ["", "12345", "1234567", "abcdef", &format!("{code}0")] {
        assert_eq!(secret.check(bad, at), None, "{bad:?}");
    }
}

#[test]
fn totp_secret_is_160_bits_and_redacted() {
    let secret = Secret::generate();
    assert_eq!(secret.as_bytes().len(), 20);
    assert_ne!(secret.as_bytes(), Secret::generate().as_bytes());
    let shown = format!("{secret:?}");
    assert!(!shown.contains(&secret.to_base32()), "{shown}");
    assert_eq!(shown, "Secret(..)");
}

#[test]
fn otpauth_url_carries_the_parameters() {
    let secret = Secret::from_bytes(b"12345678901234567890".to_vec());
    let url = secret.otpauth_url("Acme App", "ali@example.com").unwrap();
    assert_eq!(
        url,
        "otpauth://totp/Acme%20App:ali%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%20App&algorithm=SHA1&digits=6&period=30"
    );
    assert!(secret.otpauth_url("a:b", "x").is_err());
    assert!(secret.otpauth_url("", "x").is_err());
}

#[cfg(feature = "qr")]
#[test]
fn enrollment_qr_renders() {
    let url = Secret::generate().otpauth_url("Acme", "ali").unwrap();
    assert!(auth::totp::qr_svg(&url).unwrap().starts_with("<svg"));
    assert!(auth::totp::qr_text(&url).unwrap().contains('█'));
    assert!(auth::totp::qr_svg(&"x".repeat(10_000)).is_err());
    assert_eq!(
        auth::totp::qr_text(&"x".repeat(10_000)),
        Err(auth::Error::Qr)
    );
}

// --- tokens ------------------------------------------------------------------------------------

#[test]
fn tokens_are_256_bit_hex_unique_and_redacted() {
    let (a, b) = (Token::generate(), Token::generate());
    assert_eq!(a.expose().len(), 64, "32 bytes = 256 bits");
    assert!(
        a.expose()
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_ne!(a.expose(), b.expose());
    assert_eq!(format!("{a:?}"), "Token(..)");
}

#[test]
fn only_the_digest_is_stored_and_it_is_not_the_token() {
    let t = Token::generate();
    assert_eq!(t.digest().len(), 32, "SHA-256");
    assert_ne!(t.digest(), t.expose().as_bytes());
    assert_eq!(t.digest(), token::digest(t.expose()));
}

#[test]
fn received_tokens_are_shape_checked_before_any_lookup() {
    let t = Token::generate();
    assert_eq!(token::digest_of_received(t.expose()), Some(t.digest()));
    for bad in [
        "",
        &t.expose().to_uppercase(),
        &t.expose()[1..],
        &format!("{}z", &t.expose()[1..]),
        &format!("{}0", t.expose()),
        "'; drop table sessions; --",
    ] {
        assert_eq!(token::digest_of_received(bad), None, "{bad:?}");
        assert!(Token::parse(bad).is_none(), "{bad:?}");
    }
}

// --- recovery codes ----------------------------------------------------------------------------

#[test]
fn ten_distinct_codes_of_the_expected_shape() {
    let set = recovery::Codes::generate();
    assert_eq!(set.codes().len(), CODE_COUNT);
    assert_eq!(CODE_COUNT, 10);
    for code in set.codes() {
        assert_eq!(code.len(), 11, "{code}");
        assert_eq!(code.get(5..6), Some("-"));
        assert!(
            code.bytes()
                .filter(|b| *b != b'-')
                .all(|b| b"abcdefghjkmnpqrstuvwxyz23456789".contains(&b)),
            "{code}"
        );
    }
    let unique: std::collections::HashSet<_> = set.codes().iter().collect();
    assert_eq!(unique.len(), CODE_COUNT);
    assert_eq!(format!("{set:?}"), "Codes(10 codes)");
}

#[test]
fn symbols_are_unbiased() {
    // 20_000 codes = 200_000 symbols over 31 values: ~6450 each. A `byte % 31` mapping would give the
    // first eight symbols 9/8 of that (~7260); the bound sits between the two.
    let mut counts = std::collections::HashMap::<char, u32>::new();
    for _ in 0..2_000 {
        for code in recovery::Codes::generate().codes() {
            for c in code.chars().filter(|c| *c != '-') {
                *counts.entry(c).or_default() += 1;
            }
        }
    }
    assert_eq!(counts.len(), 31);
    let (min, max) = counts
        .values()
        .fold((u32::MAX, 0), |(lo, hi), n| (lo.min(*n), hi.max(*n)));
    assert!(max < min + min / 10, "spread {min}..{max}");
}

#[test]
fn recovery_digest_is_keyed_and_lenient_about_typing() {
    let (key_a, key_b) = ([1_u8; 32], [2_u8; 32]);
    let stored = recovery::digest(&key_a, "abcde-fghjk");
    assert_eq!(stored.len(), 32);
    assert!(
        recovery::matches(&key_a, "ABCDE fghjk", &stored),
        "case, dash and spaces ignored"
    );
    assert!(!recovery::matches(&key_a, "abcde-fghjm", &stored));
    assert!(
        !recovery::matches(&key_b, "abcde-fghjk", &stored),
        "another key, another digest"
    );
    assert_ne!(
        stored,
        token::digest("abcdefghjk"),
        "not a plain SHA-256: a stolen database is not enough"
    );
}

// --- throttle ----------------------------------------------------------------------------------

#[test]
fn throttle_refuses_with_a_retry_after_and_keys_are_independent() {
    let t = Throttle::new(3, Duration::minutes(1));
    for s in [0, 10, 20] {
        t.check("a", t0() + Duration::seconds(s)).unwrap();
    }
    let wait = t.check("a", t0() + Duration::seconds(30)).unwrap_err();
    assert_eq!(
        wait,
        Duration::seconds(30),
        "until the oldest attempt falls out"
    );
    assert!(
        t.check("b", t0() + Duration::seconds(30)).is_ok(),
        "other key"
    );
    t.clear("a");
    assert!(
        t.check("a", t0() + Duration::seconds(31)).is_ok(),
        "cleared after a success"
    );
}

#[test]
fn refused_attempts_do_not_extend_the_wait() {
    let t = Throttle::new(1, Duration::minutes(1));
    t.check("a", t0()).unwrap();
    assert!(t.check("a", t0() + Duration::seconds(30)).is_err());
    assert!(
        t.check("a", t0() + Duration::seconds(61)).is_ok(),
        "the refused attempt at 30 s is not recorded: the stated wait was right"
    );
}

#[test]
fn login_throttle_defaults() {
    let t = Throttle::for_login();
    for _ in 0..10 {
        t.check("ip", t0()).unwrap();
    }
    assert!(t.check("ip", t0()).is_err(), "10 per 15 minutes");
    assert!(t.check("ip", t0() + Duration::minutes(16)).is_ok());
}

#[test]
fn lockout_defaults_to_five_failures_for_fifteen_minutes() {
    let p = LockoutPolicy::default();
    assert_eq!(p.lock_until(4, t0()), None);
    assert_eq!(p.lock_until(5, t0()), Some(t0() + Duration::minutes(15)));
    assert_eq!(p.lock_until(6, t0()), Some(t0() + Duration::minutes(15)));
    assert!(
        p.max_failures < 100,
        "under NIST's ceiling of 100 consecutive failures"
    );
}

#[test]
fn pending_login_is_single_use_expires_and_drops_after_five_wrong_codes() {
    let store = PendingStore::<&str>::default();
    let token = store.insert("u1", "phone", t0());
    assert_eq!(token.len(), 64);
    assert_eq!(store.peek(&token, t0()).unwrap().payload, "phone");
    assert!(store.peek("garbage", t0()).is_none());
    assert!(
        store.peek(&token, t0() + Duration::minutes(5)).is_none(),
        "expired at 5 min"
    );
    assert!(store.take(&token, t0() + Duration::minutes(5)).is_none());
    assert!(store.take(&token, t0()).is_none(), "gone");

    let token = store.insert("u1", "phone", t0());
    for _ in 0..4 {
        store.fail(&token);
    }
    assert_eq!(store.peek(&token, t0()).unwrap().failures, 4);
    store.fail(&token);
    assert!(
        store.peek(&token, t0()).is_none(),
        "dropped after 5 wrong codes"
    );

    let first = store.insert("u1", "a", t0());
    let second = store.insert("u1", "b", t0());
    assert!(
        store.peek(&first, t0()).is_none(),
        "one pending login per owner"
    );
    assert_eq!(store.insert("u2", "c", t0()).len(), 64);
    assert!(
        store.peek(&second, t0()).is_some(),
        "other owners do not evict"
    );
    assert!(store.take(&second, t0()).is_some());
    assert!(store.take(&second, t0()).is_none(), "single use");
}

#[test]
fn concurrent_guesses_cannot_pass_the_pending_budget() {
    let store = PendingStore::<&str>::default();
    let token = store.insert("u1", "phone", t0());
    let admitted = std::thread::scope(|scope| {
        let guesses: Vec<_> = (0..20)
            .map(|_| scope.spawn(|| store.reserve(&token, t0()).is_some()))
            .collect();
        guesses
            .into_iter()
            .filter_map(|guess| guess.join().ok())
            .filter(|admitted| *admitted)
            .count()
    });
    assert_eq!(admitted, 5);
    assert!(store.reserve(&token, t0()).is_none());
    assert!(store.peek(&token, t0()).is_none(), "the budget is spent");
    // The last reserved guess may be the right one: it still completes, once.
    assert!(store.take(&token, t0()).is_some());
    assert!(store.take(&token, t0()).is_none());

    let token = store.insert("u1", "phone", t0());
    assert_eq!(store.reserve(&token, t0()).unwrap().failures, 1);
    assert!(store.reserve("garbage", t0()).is_none());
    assert!(
        store.reserve(&token, t0() + Duration::minutes(5)).is_none(),
        "expired"
    );
}

// --- secrets at rest ---------------------------------------------------------------------------

const TOTP_LABEL: &str = "app:totp-secret:v1";

#[test]
fn a_sealed_secret_round_trips() {
    let key = Key::generate();
    let sealed = key.encrypt(TOTP_LABEL, b"JBSWY3DPEHPK3PXP", b"user:1");
    assert_eq!(sealed.len(), b"JBSWY3DPEHPK3PXP".len() + OVERHEAD);
    assert_eq!(
        key.decrypt(TOTP_LABEL, &sealed, b"user:1").unwrap(),
        b"JBSWY3DPEHPK3PXP"
    );
}

#[test]
fn the_wrong_key_fails() {
    let sealed = Key::generate().encrypt(TOTP_LABEL, b"seed", b"user:1");
    assert_eq!(
        Key::generate().decrypt(TOTP_LABEL, &sealed, b"user:1"),
        Err(Error::Decrypt)
    );
}

#[test]
fn the_wrong_label_fails() {
    let key = Key::generate();
    let sealed = key.encrypt(TOTP_LABEL, b"seed", b"user:1");
    assert_eq!(
        key.decrypt("app:recovery:v1", &sealed, b"user:1"),
        Err(Error::Decrypt)
    );
}

#[test]
fn the_wrong_aad_fails() {
    let key = Key::generate();
    let sealed = key.encrypt(TOTP_LABEL, b"seed", b"user:1");
    assert_eq!(
        key.decrypt(TOTP_LABEL, &sealed, b"user:2"),
        Err(Error::Decrypt)
    );
}

#[test]
fn a_tampered_or_short_secret_fails() {
    let key = Key::generate();
    let sealed = key.encrypt(TOTP_LABEL, b"seed", b"");
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert_eq!(
            key.decrypt(TOTP_LABEL, &bad, b""),
            Err(Error::Decrypt),
            "flip at byte {i}"
        );
    }
    assert!(
        key.decrypt(TOTP_LABEL, &sealed[..OVERHEAD - 1], b"")
            .is_err()
    );
    assert!(key.decrypt(TOTP_LABEL, &[], b"").is_err());
}

#[test]
fn every_encryption_has_a_fresh_nonce() {
    let key = Key::generate();
    let mut nonces = std::collections::HashSet::new();
    for _ in 0..200 {
        let sealed = key.encrypt(TOTP_LABEL, b"seed", b"");
        assert!(nonces.insert(sealed[..24].to_vec()), "nonce repeated");
    }
}

#[test]
fn subkeys_differ_per_label_and_per_key_and_stay_hidden() {
    let key = Key::from_bytes([7; 32]);
    assert_eq!(key.subkey("a").as_bytes(), key.subkey("a").as_bytes());
    assert_ne!(key.subkey("a").as_bytes(), key.subkey("b").as_bytes());
    assert_ne!(
        key.subkey("a").as_bytes(),
        Key::from_bytes([8; 32]).subkey("a").as_bytes()
    );
    assert_ne!(key.subkey("a").as_bytes(), &[7; 32], "never the master key");
    let shown = format!("{key:?} {:?}", key.subkey("a"));
    assert!(!shown.contains("07") && shown.contains(key.id()), "{shown}");
}

#[test]
fn a_key_round_trips_through_hex_and_bad_hex_is_refused() {
    let key = Key::generate();
    let again = Key::from_hex(&format!(" {}\n", key.to_hex())).unwrap();
    assert_eq!(again.id(), key.id());
    assert_eq!(
        again
            .decrypt("l", &key.encrypt("l", b"x", b""), b"")
            .unwrap(),
        b"x"
    );
    for bad in [
        "",
        "abcd",
        &"zz".repeat(32),
        &"é".repeat(32),
        &"a".repeat(66),
    ] {
        assert!(matches!(Key::from_hex(bad), Err(Error::Key(_))), "{bad:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_key_file_is_created_0600_and_loaded_back() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.key");
    let created = Key::create_file(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(Key::from_file(&path).unwrap().id(), created.id());
    assert!(
        matches!(Key::create_file(&path), Err(Error::Key(_))),
        "never overwrites"
    );
}

#[cfg(unix)]
#[test]
fn a_key_file_open_to_group_or_others_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.key");
    Key::create_file(&path).unwrap();
    for mode in [0o640, 0o604, 0o644, 0o660, 0o666] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let err = Key::from_file(&path).unwrap_err();
        assert!(
            matches!(&err, Error::Key(why) if why.contains("chmod 600")),
            "{mode:o}: {err}"
        );
    }
}

#[test]
fn a_missing_or_malformed_key_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        Key::from_file(&dir.path().join("none")),
        Err(Error::Key(_))
    ));
    let path = dir.path().join("bad.key");
    std::fs::write(&path, "not hex\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(Key::from_file(&path), Err(Error::Key(_))));
}

// --- files at rest -----------------------------------------------------------------------------

#[test]
fn a_sealed_file_has_its_own_key_and_opens_only_where_it_was_sealed() {
    let master = Key::generate();
    let label = "app:file-key:v1";
    let here = Context::new(&["app:file:v1", "account:1", "file:2"]).unwrap();
    let elsewhere = Context::new(&["app:file:v1", "account:3", "file:2"]).unwrap();
    let first = sealed::seal(&master, label, &here, b"file bytes");
    let second = sealed::seal(&master, label, &here, b"file bytes");
    assert_ne!(first.wrapped_key, second.wrapped_key, "one key per item");
    assert_eq!(
        sealed::open(&master, label, &here, &first)
            .unwrap()
            .as_slice(),
        b"file bytes"
    );
    assert_eq!(
        sealed::open(&master, label, &elsewhere, &first),
        Err(Error::Decrypt)
    );
    let swapped = Sealed {
        wrapped_key: second.wrapped_key,
        ..first
    };
    assert_eq!(
        sealed::open(&master, label, &here, &swapped),
        Err(Error::Decrypt)
    );
}

#[test]
fn a_rotated_ring_opens_old_records_and_wraps_new_ones_with_the_newest_key() {
    let old = KeyRing::from_keys(vec![[1_u8; 32]]).unwrap();
    let data_key = [5_u8; 32];
    let wrapped = old.newest().wrap(&data_key, b"record 1");
    let rotated = KeyRing::from_keys(vec![[2_u8; 32], [1_u8; 32]]).unwrap();
    let opened = rotated
        .get(old.newest().id())
        .and_then(|key| key.unwrap_data_key(&wrapped, b"record 1"));
    assert_eq!(opened.as_deref(), Some(&data_key));
    assert_ne!(rotated.newest().id(), old.newest().id());
    assert!(
        rotated
            .newest()
            .unwrap_data_key(&wrapped, b"record 1")
            .is_none()
    );
}

// --- e-mail ------------------------------------------------------------------------------------

#[test]
fn an_address_is_trimmed_and_lower_cased_and_the_local_part_is_kept() {
    assert_eq!(
        email::normalize("  Ali.B+Tag@Example.COM \n").unwrap(),
        "ali.b+tag@example.com"
    );
    assert_ne!(
        email::normalize("a.b@example.com").unwrap(),
        email::normalize("ab@example.com").unwrap()
    );
}

#[test]
fn a_non_ascii_domain_becomes_punycode() {
    assert_eq!(
        email::normalize("anna@Пример.рф").unwrap(),
        "anna@xn--e1afmkfd.xn--p1ai"
    );
    assert_eq!(
        email::normalize("anna@xn--e1afmkfd.xn--p1ai").unwrap(),
        email::normalize("ANNA@пример.рф").unwrap()
    );
}

#[test]
fn bad_shapes_are_refused() {
    for bad in [
        "",
        "   ",
        "plain",
        "a@b",
        "a@@example.com",
        "a@b@example.com",
        "@example.com",
        "a@",
        "a@.com",
        "a@example..com",
        "a@example.com.",
        "a@-example.com",
        "a@bad-.example.com",
        "a b@example.com",
        "a@example .com",
        "a\tb@example.com",
        "a\0b@example.com",
        "a<b@example.com",
        "a>b@example.com",
        "a,b@example.com",
        "a;b@example.com",
        "\"a\"@example.com",
        "<a@example.com>",
        "ä@example.com",
        "a@example.com\u{a0}b",
        // Fullwidth characters that the IDNA mapping turns into `@`, `<` and `,`.
        "a@evil\u{ff20}example.com",
        "a@evil\u{ff1c}example.com",
        "a@evil\u{ff0c}example.com",
    ] {
        assert!(
            matches!(email::normalize(bad), Err(Error::Email(_))),
            "{bad:?} accepted"
        );
    }
}

#[test]
fn length_limits_are_exact() {
    let local = "a".repeat(64);
    email::normalize(&format!("{local}@example.com")).unwrap();
    assert!(email::normalize(&format!("{local}a@example.com")).is_err());
    // 64 + '@' + 189 = 254 octets is the longest allowed; one more is refused.
    let domain = |tld: usize| format!("{0}.{0}.{0}.{1}", "d".repeat(60), "t".repeat(tld));
    let exact = format!("{local}@{}", domain(6));
    assert_eq!(exact.len(), 254);
    email::normalize(&exact).unwrap();
    let over = format!("{local}@{}", domain(7));
    assert_eq!(over.len(), 255);
    assert!(email::normalize(&over).is_err());
    assert!(
        email::normalize(&format!("a@{}.com", "d".repeat(64))).is_err(),
        "label over 63"
    );
}

// --- e-mail links ------------------------------------------------------------------------------
// The full purpose x state table is in `tests/policy_tables.rs`.

mod email_links {
    //! Practice: an e-mail link proves "someone reads this mailbox now", nothing more. A sign-in link
    //! replaces the password step only and is bound to the asking browser; a link serves one purpose.
    use super::t0;
    use auth::email_link::{Next, Outcome, Purpose, Received, Refusal, check, issue};
    use auth::password::{Hasher, Params};
    use auth::second_factor::{
        Account, Decision, Enrolled, Login, Policy, decide, decide_login, may_offer_email_sign_in,
    };
    use auth::step_up::{self, Credentials, Proof, StepUp};
    use time::Duration;

    fn accepted_sign_in() -> Next {
        let issued = issue(Purpose::SignIn, t0());
        let received = Received::Link {
            purpose: Purpose::SignIn,
            token: issued.token.expose(),
            binding: issued.binding.as_ref().map(auth::token::Token::expose),
        };
        let Outcome::Accepted(next) = check(&issued.stored, &received, t0()) else {
            panic!("own sign-in link refused");
        };
        next
    }

    #[test]
    fn a_sign_in_link_is_a_first_factor_and_the_second_factor_is_still_decided() {
        assert_eq!(accepted_sign_in(), Next::FirstFactorPassed);
        let required = Policy::Required {
            since: t0(),
            grace: Duration::ZERO,
        };
        let enrolled = [
            Enrolled::default(),
            Enrolled {
                totp: true,
                ..Enrolled::default()
            },
            // Passwordless on: a passkey login skips the second step, a link never does.
            Enrolled {
                webauthn: 2,
                passkeys: 2,
                passwordless: true,
                ..Enrolled::default()
            },
        ];
        for policy in [Policy::Off, Policy::Optional, required] {
            for e in enrolled {
                let account = Account {
                    created_at: t0(),
                    enrolled: e,
                };
                let after_link = decide_login(Login::EmailLink, policy, &account, t0());
                assert_eq!(
                    after_link,
                    decide(policy, &account, t0()),
                    "{policy:?} {e:?}"
                );
                if e.has_primary() {
                    assert!(matches!(after_link, Decision::Challenge(_)), "{e:?}");
                }
            }
        }
    }

    #[test]
    fn a_link_never_satisfies_a_step_up() {
        // An account that has only its mailbox has no step-up method at all...
        let hasher = Hasher::new(Params::cheap()).unwrap();
        let mailbox_only = Credentials {
            hasher: &hasher,
            password_hash: None,
            totp: None,
            totp_last_step: None,
        };
        let step_up = StepUp::new(Duration::minutes(5));
        assert_eq!(step_up.available(&mailbox_only, false), Vec::new());
        // ...and the link's token offered as a proof is refused. There is no `Proof` for a link and no
        // conversion from `Next` (a `compile_fail` doctest in `email_link` pins that).
        let issued = issue(Purpose::SignIn, t0());
        let outcome = step_up.check(&Proof::Password(issued.token.expose()), &mailbox_only, t0());
        assert!(
            matches!(outcome, step_up::Outcome::Refused(_)),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_link_for_one_purpose_is_refused_for_every_other() {
        for issued_for in Purpose::ALL {
            let issued = issue(issued_for, t0());
            for route in Purpose::ALL.into_iter().filter(|p| *p != issued_for) {
                let received = Received::Link {
                    purpose: route,
                    token: issued.token.expose(),
                    binding: issued.binding.as_ref().map(auth::token::Token::expose),
                };
                assert_eq!(
                    check(&issued.stored, &received, t0()),
                    Outcome::Refused(Refusal::WrongPurpose),
                    "{issued_for:?} on {route:?}"
                );
            }
        }
    }

    #[test]
    fn sign_in_links_are_offered_only_under_a_required_second_factor() {
        assert!(!may_offer_email_sign_in(Policy::Off));
        assert!(!may_offer_email_sign_in(Policy::Optional));
        assert!(may_offer_email_sign_in(Policy::Required {
            since: t0(),
            grace: Duration::days(7),
        }));
    }

    #[test]
    fn the_right_code_without_the_binding_is_refused() {
        let issued = issue(Purpose::SignIn, t0());
        let stranger = issue(Purpose::SignIn, t0());
        let code = issued.code.as_ref().unwrap().expose();
        for binding in [
            None,
            stranger.binding.as_ref().map(auth::token::Token::expose),
        ] {
            let typed = Received::Code {
                purpose: Purpose::SignIn,
                binding,
                code,
            };
            assert_eq!(
                check(&issued.stored, &typed, t0()),
                Outcome::Refused(Refusal::WrongBinding),
                "{binding:?}"
            );
        }
    }

    #[test]
    fn a_sign_in_link_requires_the_asking_browsers_binding() {
        let issued = issue(Purpose::SignIn, t0());
        let stranger = issue(Purpose::SignIn, t0());
        assert!(issued.binding.is_some() && issued.stored.binding_digest.is_some());
        for binding in [
            None,
            stranger.binding.as_ref().map(auth::token::Token::expose),
            Some("not-a-token"),
        ] {
            let received = Received::Link {
                purpose: Purpose::SignIn,
                token: issued.token.expose(),
                binding,
            };
            assert_eq!(
                check(&issued.stored, &received, t0()),
                Outcome::Refused(Refusal::WrongBinding),
                "{binding:?}"
            );
        }
        // A row that lost its binding digest is refused too, never accepted unbound.
        let mut unbound = issued.stored.clone();
        unbound.binding_digest = None;
        let received = Received::Link {
            purpose: Purpose::SignIn,
            token: issued.token.expose(),
            binding: None,
        };
        assert_eq!(
            check(&unbound, &received, t0()),
            Outcome::Refused(Refusal::WrongBinding)
        );
    }

    #[test]
    fn the_stored_row_holds_no_secret_and_debug_hides_them() {
        let issued = issue(Purpose::SignIn, t0());
        let code = issued.code.as_ref().unwrap().expose().to_owned();
        let row = format!("{:?}", issued.stored);
        let shown = format!("{issued:?}");
        for secret in [
            issued.token.expose(),
            issued.binding.as_ref().unwrap().expose(),
            code.as_str(),
        ] {
            assert!(!row.contains(secret) && !shown.contains(secret));
        }
    }
}

// --- new-device alert ----------------------------------------------------------------------------
// The full `classify` and `alert` tables are in `tests/policy_tables.rs`.

mod new_device_alert {
    //! Practice: the user is told about a successful sign-in from a browser they never used, never
    //! about a failed one (no alert flood from guessing); the "this was not me" link is a one-time
    //! e-mail link like the others and ends every session.
    use super::t0;
    use auth::device::{self, Attempt, Seen};
    use auth::email_link::{Next, Outcome, Purpose, Received, Refusal, check, issue};
    use time::Duration;

    #[test]
    fn a_failed_sign_in_never_alerts() {
        let known = device::issue(t0());
        let rows = [known.known.clone()];
        let stranger = device::issue(t0());
        for received in [
            Some(known.cookie.expose()),
            Some(stranger.cookie.expose()),
            Some("not-a-cookie"),
            None,
        ] {
            let seen = device::classify(&rows, received, t0());
            assert!(!device::alert(Attempt::Failed, seen), "{received:?}");
        }
    }

    #[test]
    fn a_successful_sign_in_from_a_new_or_cookie_less_browser_alerts() {
        let known = device::issue(t0());
        let rows = [known.known.clone()];
        let stranger = device::issue(t0());
        let seen = |cookie| device::classify(&rows, cookie, t0());
        assert!(!device::alert(
            Attempt::Succeeded,
            seen(Some(known.cookie.expose()))
        ));
        assert_eq!(seen(Some(stranger.cookie.expose())), Seen::New);
        assert!(device::alert(
            Attempt::Succeeded,
            seen(Some(stranger.cookie.expose()))
        ));
        assert!(device::alert(Attempt::Succeeded, seen(None)));
    }

    #[test]
    fn the_device_row_holds_no_cookie_and_debug_hides_it() {
        let issued = device::issue(t0());
        let cookie = issued.cookie.expose();
        assert!(!format!("{:?}", issued.known).contains(cookie));
        assert!(!format!("{issued:?}").contains(cookie));
    }

    #[test]
    fn this_was_not_me_is_a_single_use_link_that_ends_every_session() {
        let issued = issue(Purpose::RevokeAll, t0());
        let received = Received::Link {
            purpose: Purpose::RevokeAll,
            token: issued.token.expose(),
            binding: None,
        };
        // Not bound to a browser: the alert is read wherever the mail is opened.
        assert!(issued.binding.is_none() && issued.code.is_none());
        assert_eq!(
            check(&issued.stored, &received, t0()),
            Outcome::Accepted(Next::AllSessionsRevoked)
        );
        let mut spent = issued.stored.clone();
        spent.spent = true;
        assert_eq!(
            check(&spent, &received, t0()),
            Outcome::Refused(Refusal::Spent)
        );
        assert_eq!(
            check(&issued.stored, &received, t0() + Duration::hours(24)),
            Outcome::Refused(Refusal::Expired)
        );
    }
}

// --- session expiry ------------------------------------------------------------------------------

mod session_expiry {
    //! Practice: a session ends after a pause and, however active, after an absolute lifetime; the
    //! cleanup bounds agree with the check (OWASP Session Management, "Session Expiration").
    use super::t0;
    use auth::session::{Expiry, Policy, Status, Times};
    use time::Duration;

    fn policy() -> Policy {
        Policy::new(Duration::hours(1), Duration::hours(24))
    }

    #[test]
    fn an_idle_session_ends() {
        let session = Times {
            created_at: t0(),
            last_seen: t0(),
        };
        assert_eq!(
            policy().check(&session, t0() + Duration::hours(1)),
            Status::Expired(Expiry::Idle)
        );
    }

    #[test]
    fn activity_does_not_extend_a_session_past_its_lifetime() {
        let mut session = Times {
            created_at: t0(),
            last_seen: t0(),
        };
        let mut now = t0();
        while let Status::Live { .. } = policy().check(&session, now) {
            session.last_seen = now;
            now += Duration::minutes(30);
        }
        assert_eq!(now, t0() + Duration::hours(24));
        assert_eq!(
            policy().check(&session, now),
            Status::Expired(Expiry::Lifetime)
        );
        assert!(
            policy()
                .cutoffs(now)
                .created_at
                .is_some_and(|bound| session.created_at <= bound)
        );
    }
}

// --- session cap ---------------------------------------------------------------------------------

mod session_cap {
    //! Practice: a session may hold less than its user and never more, administrators included
    //! (least privilege; NIST SP 800-53 AC-6).
    use auth::Error;
    use auth::session_cap::{Cap, Class};

    #[test]
    fn an_administrator_in_a_read_only_session_only_reads() {
        for class in Class::ALL {
            // An administrator is granted every class.
            assert_eq!(
                Cap::read_only().permits(true, class),
                class == Class::Read,
                "{class:?}"
            );
        }
    }

    #[test]
    fn an_unknown_cap_is_refused_rather_than_read_as_full() {
        assert!(matches!(
            Cap::from_column(Some("v2:class:read")),
            Err(Error::Cap)
        ));
    }
}

// --- second factor policy ----------------------------------------------------------------------
// The ceremony practices of the `webauthn` module (single use, counter must grow, origin, user binding) are
// asserted against a software authenticator in `tests/webauthn.rs`.

mod second_factor_policy {
    use super::t0;
    use auth::second_factor::{Account, Decision, Enrolled, Factor, Policy, decide, may_remove};
    use time::Duration;

    fn user(created_days_ago: i64, enrolled: Enrolled) -> Account {
        Account {
            created_at: t0() - Duration::days(created_days_ago),
            enrolled,
        }
    }

    fn totp() -> Enrolled {
        Enrolled {
            totp: true,
            ..Enrolled::default()
        }
    }

    fn key() -> Enrolled {
        Enrolled {
            webauthn: 1,
            ..Enrolled::default()
        }
    }

    fn only_codes() -> Enrolled {
        Enrolled {
            recovery_codes: 10,
            ..Enrolled::default()
        }
    }

    fn required(since_days_ago: i64, grace_days: i64) -> Policy {
        Policy::Required {
            since: t0() - Duration::days(since_days_ago),
            grace: Duration::days(grace_days),
        }
    }

    /// (policy, user, expected): the whole table in one place.
    #[test]
    fn decision_table() {
        let challenge_key = Decision::Challenge(vec![Factor::WebAuthn]);
        let challenge_totp = Decision::Challenge(vec![Factor::Totp]);
        let soon = |days: i64| Decision::EnrolSoon {
            deadline: t0() + Duration::days(days),
        };
        let cases = [
            (
                "off, nothing enrolled",
                Policy::Off,
                user(1, Enrolled::default()),
                Decision::Proceed,
            ),
            (
                "optional, nothing enrolled",
                Policy::Optional,
                user(1, Enrolled::default()),
                Decision::Proceed,
            ),
            (
                "off keeps a TOTP the user set up",
                Policy::Off,
                user(1, totp()),
                challenge_totp.clone(),
            ),
            (
                "optional asks a key owner",
                Policy::Optional,
                user(1, key()),
                challenge_key.clone(),
            ),
            (
                "required, has a key",
                required(30, 14),
                user(100, key()),
                challenge_key,
            ),
            (
                "required, has TOTP",
                required(30, 14),
                user(100, totp()),
                challenge_totp,
            ),
            (
                "required, in grace, existing account",
                required(1, 14),
                user(100, Enrolled::default()),
                soon(13),
            ),
            (
                "required, in grace, new account",
                required(30, 14),
                user(2, Enrolled::default()),
                soon(12),
            ),
            (
                "required, grace over",
                required(30, 14),
                user(100, Enrolled::default()),
                Decision::EnrolNow,
            ),
            (
                "required, recovery codes alone",
                required(30, 14),
                user(100, only_codes()),
                Decision::EnrolNow,
            ),
            (
                "required, zero grace",
                required(0, 0),
                user(100, Enrolled::default()),
                Decision::EnrolNow,
            ),
        ];
        for (name, policy, account, expected) in cases {
            assert_eq!(decide(policy, &account, t0()), expected, "{name}");
        }
    }

    #[test]
    fn recovery_codes_are_offered_only_after_a_primary_factor() {
        let both = Enrolled {
            totp: true,
            webauthn: 2,
            recovery_codes: 10,
            ..Enrolled::default()
        };
        assert_eq!(
            both.factors(),
            [Factor::WebAuthn, Factor::Totp, Factor::RecoveryCode]
        );
        assert!(!only_codes().has_primary());
        assert_eq!(only_codes().factors(), []);
    }

    #[test]
    fn the_last_primary_factor_cannot_be_removed_under_required() {
        let policy = required(30, 14);
        assert!(!may_remove(policy, &key(), Factor::WebAuthn, None));
        assert!(!may_remove(policy, &totp(), Factor::Totp, None));
        assert!(may_remove(
            policy,
            &Enrolled {
                totp: true,
                webauthn: 1,
                recovery_codes: 0,
                ..Enrolled::default()
            },
            Factor::WebAuthn,
            None
        ));
        assert!(may_remove(Policy::Optional, &key(), Factor::WebAuthn, None));
    }
}

#[cfg(feature = "webauthn")]
mod passwordless_passkeys {
    //! Practice: a passwordless sign-in is opt-in behind two passkeys, never leaves the account with
    //! none, and is both factors (the type-level rules; the ceremonies are tested in `tests/webauthn.rs`).
    use auth::second_factor::{
        Account, Decision, Enrolled, Factor, Login, Policy, decide_login, may_remove,
    };
    use time::OffsetDateTime;

    fn account(passkeys: usize, passwordless: bool) -> Account {
        Account {
            created_at: OffsetDateTime::UNIX_EPOCH,
            enrolled: Enrolled {
                totp: true,
                webauthn: passkeys,
                passkeys,
                passwordless,
                ..Enrolled::default()
            },
        }
    }

    #[test]
    fn opting_in_needs_two_passkeys() {
        assert!(!account(1, false).enrolled.may_enable_passwordless());
        assert!(account(2, false).enrolled.may_enable_passwordless());
    }

    #[test]
    fn the_last_passkey_cannot_be_removed_while_passwordless_is_on() {
        assert!(!may_remove(
            Policy::Optional,
            &account(1, true).enrolled,
            Factor::Passkey,
            None
        ));
        assert!(may_remove(
            Policy::Optional,
            &account(2, true).enrolled,
            Factor::Passkey,
            None
        ));
    }

    #[test]
    fn a_passkey_login_asks_for_no_second_factor() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let on = account(2, true);
        assert!(matches!(
            decide_login(Login::Password, Policy::Optional, &on, now),
            Decision::Challenge(_)
        ));
        assert_eq!(
            decide_login(Login::Passkey, Policy::Optional, &on, now),
            Decision::Proceed
        );
        assert_eq!(
            decide_login(Login::Passkey, Policy::Optional, &account(2, false), now),
            Decision::PasswordlessOff
        );
    }
}

// --- federation --------------------------------------------------------------------------------
// The full tables are the unit tests of `src/federation.rs`.

mod federation {
    //! Practice: a provider user is (`iss`, `sub`); the e-mail never selects or links an account; a
    //! provider's MFA counts only from an issuer the app trusts, with fresh claims.
    use super::t0;
    use auth::federation::{
        Assurance, Claims, Decision, Identity, NewAccounts, TrustedIssuer, WaysIn, assurance,
        decide_sign_in, may_unlink,
    };
    use auth::second_factor::{Account, Enrolled, Login, Policy, decide, decide_login};
    use time::Duration;

    const GOOGLE: &str = "https://accounts.google.com";

    /// Every `pub fn` signature of `src/federation.rs`, from `pub fn` to the body's `{`.
    fn signatures() -> Vec<String> {
        let text = std::fs::read_to_string("src/federation.rs").expect("src/federation.rs");
        text.split("pub fn ")
            .skip(1)
            .map(|rest| rest.split('{').next().expect("signature").to_owned())
            .collect()
    }

    #[test]
    fn no_function_takes_an_email_as_the_identity_key() {
        let sigs = signatures();
        assert!(sigs.len() >= 4, "{sigs:?}");
        for sig in sigs {
            for param in sig.split([',', '(']) {
                let Some((name, ty)) = param.split_once(':') else {
                    continue;
                };
                if name.contains("email") || name.contains("mail") {
                    assert_eq!(ty.trim(), "bool", "an e-mail is at most a flag: {sig}");
                }
            }
        }
    }

    #[test]
    fn an_unknown_identity_never_links_to_the_account_with_its_address() {
        let id = Identity::new(GOOGLE, "victim-or-attacker").unwrap();
        for policy in [NewAccounts::Allowed, NewAccounts::Refused] {
            assert_eq!(
                decide_sign_in::<u64>(&id, None, true, policy),
                Decision::RefuseEmailTaken
            );
        }
    }

    #[test]
    fn the_last_way_in_is_never_unlinked() {
        assert!(!may_unlink(&WaysIn {
            links: 1,
            ..WaysIn::default()
        }));
    }

    #[test]
    fn provider_mfa_counts_only_when_trusted_and_fresh() {
        let mfa = Claims {
            iss: GOOGLE.into(),
            amr: vec!["mfa".into()],
            acr: None,
            auth_time: Some(t0()),
        };
        assert_eq!(
            assurance(&mfa, &[], t0()),
            Assurance::SingleFactor,
            "untrusted"
        );
        let trusted = [TrustedIssuer {
            iss: GOOGLE.into(),
            mfa_acr: Vec::new(),
            max_age: Duration::minutes(5),
        }];
        assert_eq!(assurance(&mfa, &trusted, t0()), Assurance::MultiFactor);
        assert_eq!(
            assurance(&mfa, &trusted, t0() + Duration::minutes(6)),
            Assurance::SingleFactor,
            "stale auth_time"
        );
        let pwd = Claims {
            amr: vec!["pwd".into()],
            ..mfa.clone()
        };
        assert_eq!(assurance(&pwd, &trusted, t0()), Assurance::SingleFactor);
        let silent = Claims {
            amr: Vec::new(),
            auth_time: None,
            ..mfa
        };
        assert_eq!(
            assurance(&silent, &trusted, t0()),
            Assurance::SingleFactor,
            "no data"
        );
    }

    #[test]
    fn a_single_factor_provider_sign_in_is_decided_as_a_password() {
        let required = Policy::Required {
            since: t0(),
            grace: Duration::ZERO,
        };
        for enrolled in [
            Enrolled::default(),
            Enrolled {
                totp: true,
                ..Enrolled::default()
            },
        ] {
            let account = Account {
                created_at: t0(),
                enrolled,
            };
            for policy in [Policy::Off, Policy::Optional, required] {
                assert_eq!(
                    decide_login(
                        Login::Provider(Assurance::SingleFactor),
                        policy,
                        &account,
                        t0()
                    ),
                    decide(policy, &account, t0())
                );
            }
        }
    }
}

// --- mail content --------------------------------------------------------------------------------
// The per-kind content table is in `tests/policy_tables.rs`.

mod mail_content {
    //! Practice: a link token never reaches a log. A mail's link and rendered content print the
    //! subject and the redacted link only; the token is in the fragment, never the path.
    use super::t0;
    use auth::email_link::issue;
    use auth::mail::{Context, LinkUrl, Locale, MailKind, render};

    /// Random tokens per kind.
    const CASES: usize = 200;

    #[test]
    fn debug_and_display_of_a_link_and_a_mail_never_show_the_token() {
        for kind in MailKind::ALL {
            for _ in 0..CASES {
                let issued = issue(kind.purpose(), t0());
                let token = issued.token.expose();
                let link = LinkUrl::new("https://app.example.com", "/auth/link", &issued.token)
                    .expect("link");
                let context = Context {
                    locale: Locale::En,
                    app_name: "Example",
                    to: "ada@example.com",
                    link: &link,
                    code: issued.code.as_ref(),
                    detail: None,
                };
                let mail = render(kind, &context).expect("renders");
                assert!(mail.text.contains(token), "{kind:?}: the body has the link");
                for shown in [
                    format!("{link:?}"),
                    format!("{link}"),
                    format!("{mail:?}"),
                    format!("{mail}"),
                    format!("{context:?}"),
                ] {
                    assert!(!shown.contains(token), "{kind:?}: {shown}");
                    if let Some(code) = &issued.code {
                        assert!(!shown.contains(code.expose()), "{kind:?}: {shown}");
                    }
                }
                assert!(format!("{link}").ends_with("#token=<redacted>"));
            }
        }
    }
}

/// What a client sent, and what the app loaded to check it, never shows up in a `{:?}` log line.
mod debug_redaction {
    use auth::email_link::{Purpose, Received};
    use auth::password::{Hasher, Params};
    use auth::step_up::{Credentials, Proof};

    const SECRET: &str = "s3cr3t-value-a";
    const OTHER: &str = "s3cr3t-value-b";

    fn assert_hidden(shown: &str) {
        assert!(!shown.contains(SECRET), "{shown}");
        assert!(!shown.contains(OTHER), "{shown}");
    }

    #[test]
    fn a_step_up_proof_hides_what_was_typed() {
        for proof in [Proof::Password(SECRET), Proof::Totp(SECRET)] {
            assert_hidden(&format!("{proof:?}"));
        }
    }

    #[test]
    fn step_up_credentials_hide_the_stored_hash() {
        let hasher = Hasher::new(Params::cheap()).expect("hasher");
        let who = Credentials {
            hasher: &hasher,
            password_hash: Some(SECRET),
            totp: None,
            totp_last_step: Some(7),
        };
        let shown = format!("{who:?}");
        assert_hidden(&shown);
        assert!(shown.contains("totp_last_step: Some(7)"), "{shown}");
    }

    #[test]
    fn an_email_link_reply_hides_token_code_and_binding() {
        let link = Received::Link {
            purpose: Purpose::SignIn,
            token: SECRET,
            binding: Some(OTHER),
        };
        let code = Received::Code {
            purpose: Purpose::SignIn,
            binding: Some(OTHER),
            code: SECRET,
        };
        for received in [link, code] {
            let shown = format!("{received:?}");
            assert_hidden(&shown);
            assert!(shown.contains("SignIn"), "{shown}");
        }
    }

    #[cfg(feature = "oidc")]
    #[test]
    fn an_oidc_callback_hides_the_authorization_code() {
        let callback = auth::oidc::Callback {
            code: SECRET.to_owned(),
            state: "st".to_owned(),
            iss: None,
        };
        assert_hidden(&format!("{callback:?}"));
    }
}
