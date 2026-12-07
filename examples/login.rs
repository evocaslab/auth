//! Password, TOTP and recovery code round trip. Run: `cargo run --example login`.
fn main() -> auth::Result<()> {
    let hasher = auth::password::Hasher::new(auth::password::Params::default())?;
    auth::password::Policy::default().check("correct horse battery", "ali")?;
    let phc = hasher.hash("correct horse battery")?;
    println!("hash ok: {}", hasher.verify("correct horse battery", &phc));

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
