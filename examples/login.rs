//! Password, TOTP and recovery code round trip. Run: `cargo run --example login`.
fn main() -> auth::Result<()> {
    let hasher = auth::password::Hasher::new(auth::password::Params::default())?;
    auth::password::Policy::default().check("correct horse battery", "ali")?;
    let phc = hasher.hash("correct horse battery")?;
    println!("hash ok: {}", hasher.verify("correct horse battery", &phc));

    let secret = auth::totp::Secret::generate();
    println!("{}", secret.otpauth_url("Acme", "ali")?);
    let now = 1_800_000_000;
    println!(
        "code {} accepted: {}",
        secret.code_at(now),
        secret.check(&secret.code_at(now), now).is_some()
    );

    let codes = auth::recovery::Codes::generate();
    println!("first recovery code: {}", codes.codes()[0]);
    Ok(())
}
