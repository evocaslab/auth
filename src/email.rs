//! Account e-mail addresses: normalised once at the edge, then compared as plain strings.
//!
//! The check is deliberately a shape check, not RFC 5322 parsing; only a mail the person can read proves an address.
//! Rules (the strictest of the diverged copies):
//!
//! - the text is trimmed and lower-cased; the domain is converted to punycode (`idna`), so `Anna@Пример.рф` and its
//!   `xn--` form are the same account;
//! - exactly one `@`; the local part is non-empty, ASCII, at most 64 octets;
//! - the whole address is at most 254 octets, the domain at most 253, each label 1 to 63 octets, no label
//!   starting or ending with `-`, and the domain has a dot;
//! - no whitespace, control character or any of `<>,;"` anywhere.
//!
//! The local part keeps its dots and `+tags`: `a.b@example.com` and `ab@example.com` are different accounts.

use crate::{Error, Result};

/// Longest address in octets (RFC 5321 path of 256 minus the angle brackets).
pub const MAX_LEN: usize = 254;
/// Longest local part in octets (RFC 5321 section 4.5.3.1.1).
pub const MAX_LOCAL_LEN: usize = 64;
/// Longest domain in octets.
const MAX_DOMAIN_LEN: usize = 253;
/// Longest domain label in octets.
const MAX_LABEL_LEN: usize = 63;

/// Trim, lower-case and punycode an address, and check its shape.
///
/// # Errors
/// [`Error::Email`] with the broken rule (fit to show the user).
///
/// # Examples
///
/// ```
/// assert_eq!(auth::email::normalize(" Ali.B+x@Example.COM ")?, "ali.b+x@example.com");
/// assert_eq!(auth::email::normalize("anna@пример.рф")?, "anna@xn--e1afmkfd.xn--p1ai");
/// assert!(auth::email::normalize("a@@example.com").is_err());
/// # Ok::<(), auth::Error>(())
/// ```
pub fn normalize(raw: &str) -> Result<String> {
    let value = raw.trim().to_lowercase();
    if value.is_empty() {
        return Err(Error::Email("an e-mail address is required"));
    }
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';' | '"'))
    {
        return Err(Error::Email(
            "it has spaces, control characters or one of < > , ; \"",
        ));
    }
    let Some((local, domain)) = value.split_once('@') else {
        return Err(Error::Email("it needs an @"));
    };
    if domain.contains('@') {
        return Err(Error::Email("it has more than one @"));
    }
    if local.is_empty() || local.len() > MAX_LOCAL_LEN {
        return Err(Error::Email(
            "the part before the @ is empty or longer than 64 characters",
        ));
    }
    if !local.is_ascii() {
        return Err(Error::Email(
            "the part before the @ may use ASCII characters only",
        ));
    }
    let domain =
        idna::domain_to_ascii(domain).map_err(|_| Error::Email("the domain is not valid"))?;
    let labels_ok = domain.split('.').all(|label| {
        (1..=MAX_LABEL_LEN).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
    });
    // The IDNA mapping turns fullwidth forms into ASCII, so the character rules are checked again on its result.
    let forbidden = |c: char| {
        c.is_whitespace() || c.is_control() || matches!(c, '@' | '<' | '>' | ',' | ';' | '"')
    };
    if !domain.contains('.')
        || !labels_ok
        || domain.len() > MAX_DOMAIN_LEN
        || domain.chars().any(forbidden)
    {
        return Err(Error::Email("the domain is not valid"));
    }
    let email = format!("{local}@{domain}");
    if email.len() > MAX_LEN {
        return Err(Error::Email("it is longer than 254 characters"));
    }
    Ok(email)
}
