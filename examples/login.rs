//! Password, TOTP and recovery code round trip. Run: `cargo run --example login`.
fn main() -> auth::Result<()> {
    // A password comes from the person signing in, never from the source: this stand-in is random on every run.
    let password = auth::recovery::Codes::generate().codes().join("-");
    let hasher = auth::password::Hasher::new(auth::password::Params::default())?;
    auth::password::Policy::default().check(&password, "ali")?;
    let phc = hasher.hash(&password)?;
    println!("hash ok: {}", hasher.verify(&password, &phc));

    // The enrolment URL holds the TOTP secret, and a code or a recovery code lets its bearer in: show them to
    // their owner only, never print or log them. This example prints just facts about them.
    let secret = auth::totp::Secret::generate();
    let url = secret.otpauth_url("Acme", "ali")?; // in the app: a QR code on the enrolment page
    println!(
        "enrolment URL built: {}",
        url.starts_with("otpauth://totp/")
    );
    let now = 1_800_000_000;
    println!(
        "code accepted: {}",
        secret.check(&secret.code_at(now), now).is_some()
    );

    let codes = auth::recovery::Codes::generate(); // in the app: shown once, stored as digests
    println!("recovery codes generated: {}", codes.codes().len());
    Ok(())
}
