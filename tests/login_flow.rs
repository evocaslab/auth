//! End to end login with both factors, as an app drives it: password, then the policy decision, then a TOTP
//! code (replay refused) or a recovery code. The clock is a passed-in value. Part of the full tier (`just q-check`).

use auth::password::{Hasher, Params};
use auth::second_factor::{Account, Decision, Enrolled, Factor, Policy, decide};
use auth::{recovery, totp};
use time::{Duration, OffsetDateTime};

#[test]
fn password_then_totp_then_recovery_code() {
    let hasher = Hasher::new(Params::default()).expect("params");
    let phc = hasher.hash("correct horse battery").expect("hash");
    let secret = totp::Secret::generate();
    let codes = recovery::Codes::generate();
    let key = [7_u8; 32];
    let stored = recovery::digest(&key, &codes.codes()[0]);

    let t0: i64 = 1_800_000_000;
    let policy = Policy::Required {
        since: OffsetDateTime::from_unix_timestamp(t0 - 86_400).expect("ts"),
        grace: Duration::days(1),
    };
    let account = Account {
        created_at: OffsetDateTime::from_unix_timestamp(t0 - 10_000).expect("ts"),
        enrolled: Enrolled {
            totp: true,
            recovery_codes: 10,
            ..Enrolled::default()
        },
    };
    let now = OffsetDateTime::from_unix_timestamp(t0).expect("ts");

    // Step 1: the password.
    assert!(!hasher.verify("wrong", &phc));
    assert!(hasher.verify("correct horse battery", &phc));

    // Step 2: the policy asks for TOTP, then recovery.
    assert_eq!(
        decide(policy, &account, now),
        Decision::Challenge(vec![Factor::Totp, Factor::RecoveryCode])
    );

    // Step 3a: a TOTP code works once; a replay in the same step is refused.
    let unix = u64::try_from(t0).expect("positive");
    let code = secret.code_at(unix);
    let step = secret.check_after(&code, unix, None).expect("accepted");
    assert_eq!(secret.check_after(&code, unix, Some(step)), None);
    assert_eq!(secret.check_after("000000x", unix, None), None);

    // Step 3b: the recovery fallback matches only the right code.
    assert!(recovery::matches(&key, &codes.codes()[0], &stored));
    assert!(!recovery::matches(&key, &codes.codes()[1], &stored));
}
