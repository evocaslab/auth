//! The content of the library's own mails: what an [`crate::email_link`] or a [`crate::device`]
//! alert says to the user. The library stays network-free: [`render`] gives plain strings
//! ([`Rendered`]), and the app hands them to its mail sender (`docs/design/email-sending.md`).
//!
//! - [`MailKind`]: `VerifyEmail`, `Reset`, `SignIn`, `Invite` (the link purposes), and the alerts
//!   `FactorChanged`, `NewDevice`, `SecondFactorFailed`, `PasswordChanged`, `EmailChanged` and
//!   `ProviderLinksChanged` (with a "this was not me" link, [`crate::email_link::Purpose::RevokeAll`]).
//! - [`LinkUrl`]: the configured public base URL, the route, and the token in the fragment
//!   (`#token=`), so the token reaches no server log. `Debug` and `Display` redact the token; only
//!   [`LinkUrl::expose`] gives the full text, and only [`render`] calls it.
//! - [`render`]: plain text first; the HTML part is the same text, escaped, with the link as the one
//!   action button. The subject is at most [`MAX_SUBJECT_CHARS`] characters and carries no secret; a
//!   footer names the address the mail went to. The locale is a parameter ([`Locale`]).
//!
//! # What the app does
//!
//! - Build the [`LinkUrl`] from its configured public URL, never from the request's `Host`.
//! - For every alert, link a fresh `RevokeAll` link.
//! - Keep [`Rendered`] out of logs: its `Debug` and `Display` show the subject only; wipe the body
//!   from the outbox once it is sent.
//! - Turn off the provider's click tracking: it rewrites the link through the provider's host.
//!
//! # Example
//!
//! ```
//! use auth::email_link::{issue, Purpose};
//! use auth::mail::{render, Context, LinkUrl, Locale, MailKind};
//! use time::OffsetDateTime;
//!
//! let now = OffsetDateTime::from_unix_timestamp(1_800_000_000)?;
//! let issued = issue(Purpose::SignIn, now);
//! let link = LinkUrl::new("https://app.example.com", "/auth/link", &issued.token)?;
//! let context = Context {
//!     locale: Locale::En,
//!     app_name: "Example",
//!     to: "ada@example.com",
//!     link: &link,
//!     code: issued.code.as_ref(),
//!     detail: None,
//! };
//! let mail = render(MailKind::SignIn, &context)?;
//! assert!(mail.text.contains(issued.token.expose()));
//! assert!(!format!("{mail:?} {link} {link:?}").contains(issued.token.expose()));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::fmt::{self, Write as _};

use time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::email_link::{Code, Purpose};
use crate::token::Token;
use crate::{Error, Result};

/// The longest subject, in characters (RFC 5322's recommended line length).
pub const MAX_SUBJECT_CHARS: usize = 78;

/// Shown instead of the token by `Debug` and `Display` of a [`LinkUrl`].
const REDACTED: &str = "<redacted>";

/// Which mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MailKind {
    /// Confirm an address ([`Purpose::VerifyEmail`]).
    VerifyEmail,
    /// Start a password reset ([`Purpose::Reset`]).
    Reset,
    /// Sign in by link or code ([`Purpose::SignIn`]); needs [`Context::code`].
    SignIn,
    /// Accept an invitation ([`Purpose::Invite`]).
    Invite,
    /// A sign-in factor was added or removed; links a "this was not me" link.
    FactorChanged,
    /// A successful sign-in from a new browser; links a "this was not me" link.
    NewDevice,
    /// The password was right and the second factor failed, from a new browser
    /// ([`crate::device::Attempt::SecondFactorFailed`]); links a "this was not me" link.
    SecondFactorFailed,
    /// The password was changed; links a "this was not me" link.
    PasswordChanged,
    /// The account's address was changed (send it to the old address too); links a "this was not me"
    /// link.
    EmailChanged,
    /// A provider was linked or unlinked; links a "this was not me" link.
    ProviderLinksChanged,
}

impl MailKind {
    /// Every kind.
    pub const ALL: [Self; 10] = [
        Self::VerifyEmail,
        Self::Reset,
        Self::SignIn,
        Self::Invite,
        Self::FactorChanged,
        Self::NewDevice,
        Self::SecondFactorFailed,
        Self::PasswordChanged,
        Self::EmailChanged,
        Self::ProviderLinksChanged,
    ];

    /// The purpose of the link this mail carries: the alerts carry [`Purpose::RevokeAll`].
    #[must_use]
    pub const fn purpose(self) -> Purpose {
        match self {
            Self::VerifyEmail => Purpose::VerifyEmail,
            Self::Reset => Purpose::Reset,
            Self::SignIn => Purpose::SignIn,
            Self::Invite => Purpose::Invite,
            Self::FactorChanged
            | Self::NewDevice
            | Self::SecondFactorFailed
            | Self::PasswordChanged
            | Self::EmailChanged
            | Self::ProviderLinksChanged => Purpose::RevokeAll,
        }
    }
}

/// The language of a mail. English only for now; more locales are added as variants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Locale {
    /// English.
    #[default]
    En,
}

/// A link for a mail: public base URL and route, with the token in the fragment. Zeroized on
/// drop; `Debug` and `Display` print `https://host/route#token=<redacted>`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LinkUrl {
    /// Base URL and route, without the fragment.
    target: String,
    token: String,
}

impl LinkUrl {
    /// The link to `route` under `public_base` (the app's configured public URL) with `token` in the
    /// fragment.
    ///
    /// # Errors
    ///
    /// [`Error::Mail`] when `public_base` is not `https://` (plain `http://` only for `localhost`
    /// and `127.0.0.1`), has no host or holds credentials (`@` before the path), or either part holds a query, a fragment, white space, a
    /// control character, a quote, `<`, `>` or `\`.
    pub fn new(public_base: &str, route: &str, token: &Token) -> Result<Self> {
        let (rest, plain) = if let Some(rest) = public_base.strip_prefix("https://") {
            (rest, false)
        } else if let Some(rest) = public_base.strip_prefix("http://") {
            (rest, true)
        } else {
            return Err(Error::Mail("the public URL must be https"));
        };
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.contains('@') {
            return Err(Error::Mail("the public URL must not hold credentials"));
        }
        // A bracketed IPv6 literal holds colons, and is never one of the plain `http://` hosts.
        let host = if authority.starts_with('[') {
            authority
        } else {
            authority.split(':').next().unwrap_or_default()
        };
        if plain && host != "localhost" && host != "127.0.0.1" {
            return Err(Error::Mail("the public URL must be https"));
        }
        if host.is_empty() {
            return Err(Error::Mail("the public URL has no host"));
        }
        if !url_safe(public_base) || !url_safe(route) {
            return Err(Error::Mail(
                "the public URL or route holds a character not allowed in a link",
            ));
        }
        let target = format!(
            "{}/{}",
            public_base.trim_end_matches('/'),
            route.trim_start_matches('/')
        );
        Ok(Self {
            target,
            token: token.expose().to_owned(),
        })
    }

    /// The full link with the token, for the mail body only.
    #[must_use]
    pub fn expose(&self) -> String {
        format!("{}#token={}", self.target, self.token)
    }
}

/// No query, fragment, white space, control character, quote, angle bracket or backslash.
fn url_safe(part: &str) -> bool {
    !part.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '?' | '#' | '"' | '\'' | '<' | '>' | '\\')
    })
}

impl fmt::Display for LinkUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#token={REDACTED}", self.target)
    }
}

impl fmt::Debug for LinkUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LinkUrl({self})")
    }
}

/// What one mail needs besides its kind.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// The language.
    pub locale: Locale,
    /// The app's name, as the user knows it; control characters become spaces.
    pub app_name: &'a str,
    /// The recipient, named in the footer.
    pub to: &'a str,
    /// The one link of the mail.
    pub link: &'a LinkUrl,
    /// The sign-in code: required for [`MailKind::SignIn`], ignored otherwise.
    pub code: Option<&'a Code>,
    /// One line the app fills in: who invites ([`MailKind::Invite`]), which factor changed
    /// ([`MailKind::FactorChanged`]), or time, place and browser ([`MailKind::NewDevice`]).
    /// Escaped in the HTML part.
    pub detail: Option<&'a str>,
}

/// A mail's content, ready for the app's sender. `Debug` and `Display` show the subject only: the
/// text and HTML hold the link's token.
#[derive(Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The subject: at most [`MAX_SUBJECT_CHARS`] characters, one line, no secret.
    pub subject: String,
    /// The `text/plain` part.
    pub text: String,
    /// The `text/html` part: the same text, escaped, with the link as one button.
    pub html: String,
}

impl fmt::Debug for Rendered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rendered")
            .field("subject", &self.subject)
            .field("text", &format_args!("<{} bytes>", self.text.len()))
            .field("html", &format_args!("<{} bytes>", self.html.len()))
            .finish()
    }
}

impl fmt::Display for Rendered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.subject)
    }
}

/// One piece of a mail body, rendered to both parts.
enum Block {
    /// A paragraph of plain text.
    Para(String),
    /// The link: its text in the plain part, the button in the HTML part.
    Link(&'static str),
    /// The sign-in code, set large in the HTML part.
    Code(String),
    /// The footer: small print in the HTML part.
    Footer(String),
}

/// Render the mail of `kind`.
///
/// # Errors
///
/// [`Error::Mail`] when a [`MailKind::SignIn`] mail has no [`Context::code`].
pub fn render(kind: MailKind, context: &Context<'_>) -> Result<Rendered> {
    let Locale::En = context.locale;
    let app = one_line(context.app_name);
    let valid = valid_for(kind.purpose().lifetime());
    let detail = context.detail.map(one_line);
    let (subject, mut blocks) = match kind {
        MailKind::VerifyEmail => (
            format!("Confirm your e-mail address for {app}"),
            vec![
                Block::Para(format!(
                    "Someone asked to use this address for an account at {app}. To confirm it, open the link and press the button."
                )),
                Block::Link("Confirm my address"),
                Block::Para(format!(
                    "The link works once, for {valid}. If this was not you, ignore this mail: nothing changes."
                )),
            ],
        ),
        MailKind::Reset => (
            format!("Reset your password for {app}"),
            vec![
                Block::Para(format!(
                    "Someone asked to reset the password of your account at {app}. To choose a new one, open the link and press the button. Your second factor will still be asked."
                )),
                Block::Link("Reset my password"),
                Block::Para(format!(
                    "The link works once, for {valid}. If this was not you, ignore this mail: your password stays the same."
                )),
            ],
        ),
        MailKind::SignIn => {
            let code = context
                .code
                .ok_or(Error::Mail("a sign-in mail needs its code"))?;
            (
                format!("Sign in to {app}"),
                sign_in_blocks(&app, &valid, code),
            )
        }
        MailKind::Invite => (
            format!("You are invited to {app}"),
            invite_blocks(&app, &valid, detail.as_deref()),
        ),
        MailKind::FactorChanged => (
            format!("A sign-in factor of your {app} account changed"),
            alert_blocks(
                format!("A way to sign in to your account at {app} was added or removed."),
                detail,
                &valid,
            ),
        ),
        MailKind::NewDevice => (
            format!("New sign-in to your {app} account"),
            alert_blocks(
                format!("Your account at {app} was signed in to from a new browser."),
                detail,
                &valid,
            ),
        ),
        MailKind::SecondFactorFailed => (
            format!("A sign-in to your {app} account was stopped"),
            alert_blocks(
                format!(
                    "Someone typed the right password of your account at {app} in a new browser and did not pass the second step."
                ),
                detail,
                &valid,
            ),
        ),
        MailKind::PasswordChanged => (
            format!("The password of your {app} account changed"),
            alert_blocks(
                format!("The password of your account at {app} was changed."),
                detail,
                &valid,
            ),
        ),
        MailKind::EmailChanged => (
            format!("The e-mail address of your {app} account changed"),
            alert_blocks(
                format!("The e-mail address of your account at {app} was changed."),
                detail,
                &valid,
            ),
        ),
        MailKind::ProviderLinksChanged => (
            format!("A linked sign-in of your {app} account changed"),
            alert_blocks(
                format!("A sign-in provider was linked to or removed from your account at {app}."),
                detail,
                &valid,
            ),
        ),
    };
    blocks.push(Block::Footer(format!(
        "This mail was sent to {} by {app}.",
        one_line(context.to)
    )));
    Ok(Rendered {
        subject: clip(&subject, MAX_SUBJECT_CHARS),
        text: text_part(&blocks, context.link),
        html: html_part(&blocks, context.link),
    })
}

/// The body of a sign-in mail: the link and the code for another device.
fn sign_in_blocks(app: &str, valid: &str, code: &Code) -> Vec<Block> {
    vec![
        Block::Para(format!(
            "To sign in to {app}, open the link in the browser where you asked and press the button."
        )),
        Block::Link("Sign in"),
        Block::Para(
            "Reading this mail on another device? Your code is below: type it on the device where you asked."
                .to_owned(),
        ),
        Block::Code(code.expose().to_owned()),
        Block::Para(format!(
            "The link and the code work once, for {valid}. If you did not ask to sign in, ignore this mail: the link alone does not open your account."
        )),
    ]
}

/// The body of an invitation; `who` is the app's line naming the inviter.
fn invite_blocks(app: &str, valid: &str, who: Option<&str>) -> Vec<Block> {
    vec![
        Block::Para(match who {
            Some(who) => format!("{who} invited you to {app}."),
            None => format!("You are invited to {app}."),
        }),
        Block::Para("To accept, open the link and press the button.".to_owned()),
        Block::Link("Accept the invitation"),
        Block::Para(format!(
            "The link works once, for {valid}. If you do not know {app}, ignore this mail."
        )),
    ]
}

/// The body of an alert: what happened, the app's detail line, and the "this was not me" link.
fn alert_blocks(what: String, detail: Option<String>, valid: &str) -> Vec<Block> {
    let mut blocks = vec![Block::Para(what)];
    blocks.extend(detail.map(Block::Para));
    blocks.push(Block::Para(
        "If this was you, there is nothing to do. If this was not you, open the link and press the button: it ends every session and asks for a new password."
            .to_owned(),
    ));
    blocks.push(Block::Link("This was not me"));
    blocks.push(Block::Para(format!("The link works once, for {valid}.")));
    blocks
}

fn text_part(blocks: &[Block], link: &LinkUrl) -> String {
    let parts: Vec<String> = blocks
        .iter()
        .map(|block| match block {
            Block::Para(text) | Block::Code(text) => text.clone(),
            Block::Link(_) => link.expose(),
            Block::Footer(text) => format!("--\n{text}"),
        })
        .collect();
    parts.join("\n\n") + "\n"
}

fn html_part(blocks: &[Block], link: &LinkUrl) -> String {
    let mut html = String::from(
        "<!doctype html>\n<html lang=\"en\"><body style=\"font-family:sans-serif;line-height:1.5\">\n",
    );
    for block in blocks {
        // Writing to a String never fails.
        let _ = match block {
            Block::Para(text) => writeln!(html, "<p>{}</p>", escape(text)),
            Block::Link(label) => writeln!(
                html,
                "<p><a href=\"{}\" style=\"display:inline-block;padding:10px 18px;background:#1a56db;color:#ffffff;text-decoration:none;border-radius:4px\">{}</a></p>",
                escape(&link.expose()),
                escape(label)
            ),
            Block::Code(code) => writeln!(
                html,
                "<p style=\"font-size:24px;letter-spacing:4px\"><strong>{}</strong></p>",
                escape(code)
            ),
            Block::Footer(text) => writeln!(
                html,
                "<p style=\"color:#666666;font-size:12px\">{}</p>",
                escape(text)
            ),
        };
    }
    html.push_str("</body></html>\n");
    html
}

/// Escape text for HTML content and attribute values.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Control characters (line breaks included) become spaces: no header injection through a name.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// At most `max` characters; a cut subject ends with `...`.
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

/// "15 minutes", "24 hours".
fn valid_for(lifetime: Duration) -> String {
    let minutes = lifetime.whole_minutes();
    if minutes % 60 == 0 {
        let hours = minutes / 60;
        format!("{hours} hour{}", if hours == 1 { "" } else { "s" })
    } else {
        format!("{minutes} minutes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_covers_the_five_characters() {
        assert_eq!(
            escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn clip_keeps_short_and_cuts_long() {
        assert_eq!(clip("abc", 5), "abc");
        assert_eq!(clip("abcdefgh", 5), "ab...");
    }

    #[test]
    fn lifetimes_read_as_words() {
        assert_eq!(valid_for(Duration::minutes(15)), "15 minutes");
        assert_eq!(valid_for(Duration::hours(1)), "1 hour");
        assert_eq!(valid_for(Duration::hours(24)), "24 hours");
    }
}
