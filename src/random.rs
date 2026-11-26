//! Random bytes straight from the OS (`getrandom`): the one source for every secret in the crate.

/// `N` random bytes.
///
/// # Panics
/// The OS entropy source is unavailable; nothing secure can be done then.
#[must_use]
pub fn bytes<const N: usize>() -> [u8; N] {
    let mut out = [0_u8; N];
    #[expect(
        clippy::expect_used,
        reason = "no OS randomness: no secret can be made, stop"
    )]
    getrandom::fill(&mut out).expect("OS random source unavailable");
    out
}

/// Lower-case hex of bytes (`2 * len` characters).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _infallible = write!(out, "{b:02x}");
            out
        })
}
