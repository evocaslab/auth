//! Second factor after the password: policy decision, then a security-key ceremony. The browser half is
//! shown as comments. Run: `cargo run --example second_factor --features webauthn`.
use auth::second_factor::{Account, Decision, Enrolled, Factor, Policy, decide, may_remove};
use auth::throttle::PendingStore;
use auth::webauthn::{MemoryStore, RelyingParty, UserHandle, UserInfo};
use time::{Duration, OffsetDateTime};

fn main() -> auth::Result<()> {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)
        .map_err(|e| auth::Error::Store(e.to_string()))?;

    // 1. The app's policy, one value in its config: required since a date, two weeks to enrol.
    let policy = Policy::Required {
        since: now - Duration::days(1),
        grace: Duration::days(14),
    };

    // 2. After the password step: describe the user from the app's tables and act on the data.
    let user = UserHandle::generate(); // stored with the user at the first registration
    let mut account = Account {
        created_at: now - Duration::days(400),
        enrolled: Enrolled::default(),
    };
    match decide(policy, &account, now) {
        Decision::EnrolSoon { deadline } => {
            println!("log in, offer enrolment, hard stop at {deadline}");
        }
        Decision::EnrolNow => {
            println!("block until a factor is enrolled");
        }
        Decision::Challenge(factors) => {
            println!("ask for one of {factors:?}");
        }
        Decision::Proceed => {
            println!("no second factor needed");
        }
        _ => {
            println!("unknown decision: refuse the login");
        }
    }

    // 3. Enrolment: the relying party is built once; the stores are the app's tables.
    let relying_party = RelyingParty::new("example.com")?;
    let (credentials, mut ceremonies) = (MemoryStore::default(), MemoryStore::default());
    let info = UserInfo {
        handle: &user,
        name: "ali@example.com",
        display_name: Some("Ali"),
    };
    let options = relying_party.start_registration(&credentials, &mut ceremonies, &info)?;
    println!("send to the page ({} bytes of JSON)", options.len());
    // Browser:
    //   const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
    //   const credential = await navigator.credentials.create({ publicKey });
    //   await fetch("/2fa/webauthn/register", { method: "POST", body: JSON.stringify(credential.toJSON()) });
    // Server, on that request:
    //   relying_party.finish_registration(&mut credentials, &mut ceremonies, &user, body, "YubiKey", now)?;
    // Then save the new factor count and show the recovery codes (`auth::recovery::Codes::generate`).
    account.enrolled.webauthn = 1; // in the app: the count of its credential rows

    // 4. A later login: challenge with the strongest factor first; wrong answers count against the lockout.
    println!("{:?}", decide(policy, &account, now));
    let pending = PendingStore::new(Duration::minutes(5), 5); // the same guard as for a TOTP code
    let token = pending.insert("ali", "ali", now);
    // Browser:  parseRequestOptionsFromJSON, navigator.credentials.get, POST credential.toJSON().
    // Server:   relying_party.start_authentication(&credentials, &mut ceremonies, &user)? and
    //           relying_party.finish_authentication(&mut credentials, &mut ceremonies, &user, body, now)?
    //           with `pending.reserve(&token, now)` before the check (it counts the attempt; `None` ends
    //           the pending login) and `pending.take(&token, now)` after an Ok.
    println!("pending login token: {} chars", token.len());

    // 5. Removing a factor: never the last primary one under `required`.
    println!(
        "may remove the only key: {}",
        may_remove(policy, &account.enrolled, Factor::WebAuthn, None)
    );
    Ok(())
}
