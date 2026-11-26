//! Startup self-check of the WebAuthn and secrets configuration.
//!
//! A passkey registered under the wrong relying-party (RP) id never works again, and a missing
//! secrets key only shows when a user first tries to enrol TOTP. This module turns the settings an
//! app already has into a [`Report`] that names every problem in words: log [`Report::summary`] as
//! one line at startup and expose [`Report::problems`] in `/auth/me` (or the health route).
//!
//! The crate reads no environment and does no I/O: the app passes its settings as [`Input`]. The
//! RP id is chosen per app (maintainer decision 2026-11-04), so the check never compares across
//! apps.
//!
//! Checks (each one has a test):
//!
//! - the RP id is not empty and is the public URL's host or a parent domain of it
//!   ([`ProblemKind::RpIdNotSuffix`]); an IP address has no valid RP id ([`ProblemKind::HostIsIpAddress`]);
//! - the RP id is not `localhost` while the public URL host is not ([`ProblemKind::RpIdLocalhost`]);
//! - the public URL is set and parses ([`ProblemKind::PublicUrlMissing`], [`ProblemKind::PublicUrlInvalid`]);
//!   it may stay unset only when the RP id is `localhost` (local development);
//! - there is at least one allowed origin ([`ProblemKind::NoOrigins`]), each is `https://` or a
//!   `localhost` development origin ([`ProblemKind::OriginInsecure`]) and lies under the RP id
//!   ([`ProblemKind::OriginOutsideRpId`]);
//! - the secrets key is present ([`ProblemKind::SecretsKeyMissing`]).
//!
//! # Examples
//!
//! ```
//! use auth::readiness::{check, Input};
//!
//! let report = check(&Input {
//!     rp_id: "app.example.com",
//!     origins: &["https://app.example.com"],
//!     public_url: Some("https://app.example.com/"),
//!     secrets_key_present: true,
//! });
//! assert!(report.is_ready());
//! assert_eq!(report.summary(), "auth ready");
//!
//! let bad = check(&Input { rp_id: "localhost", origins: &["http://app.example.com"], public_url: Some("https://app.example.com"), secrets_key_present: false });
//! assert!(!bad.is_ready());
//! ```

use std::net::IpAddr;

/// The settings to check; borrowed from the app's configuration.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// The WebAuthn relying-party id (a domain, no scheme or port).
    pub rp_id: &'a str,
    /// The origins a browser may report, e.g. `https://app.example.com`.
    pub origins: &'a [&'a str],
    /// The URL users reach the app on, if configured.
    pub public_url: Option<&'a str>,
    /// Whether the secrets master key is loaded (never pass the key itself).
    pub secrets_key_present: bool,
}

/// Which check failed; match on it to pick a status or a UI message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProblemKind {
    /// The public URL is not set while the RP id is not `localhost`.
    PublicUrlMissing,
    /// The public URL has no usable host.
    PublicUrlInvalid,
    /// The public URL host is an IP address: WebAuthn needs a domain name.
    HostIsIpAddress,
    /// The RP id is empty, or not the public URL host or a parent domain of it.
    RpIdNotSuffix,
    /// The RP id is `localhost` but the public URL host is not.
    RpIdLocalhost,
    /// No allowed origin.
    NoOrigins,
    /// An origin is neither `https://` nor a `localhost` development origin.
    OriginInsecure,
    /// An origin's host is not the RP id or below it.
    OriginOutsideRpId,
    /// No secrets key: TOTP seeds cannot be stored.
    SecretsKeyMissing,
}

/// One problem with a reason fit for a log or an admin screen (never contains a secret).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// What failed.
    pub kind: ProblemKind,
    /// A sentence saying what is wrong and what to set.
    pub reason: String,
}

/// The result of [`check`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    problems: Vec<Problem>,
}

impl Report {
    /// Every problem found, in check order; empty when ready.
    #[must_use]
    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    /// Whether no check failed.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.problems.is_empty()
    }

    /// Whether a problem of this kind was found.
    #[must_use]
    pub fn has(&self, kind: ProblemKind) -> bool {
        self.problems.iter().any(|p| p.kind == kind)
    }

    /// The reasons, for `/auth/me`: same order as [`Report::problems`].
    #[must_use]
    pub fn reasons(&self) -> Vec<&str> {
        self.problems.iter().map(|p| p.reason.as_str()).collect()
    }

    /// One log line: `auth ready`, or `auth not ready: reason; reason`.
    #[must_use]
    pub fn summary(&self) -> String {
        if self.is_ready() {
            "auth ready".to_owned()
        } else {
            format!("auth not ready: {}", self.reasons().join("; "))
        }
    }

    fn push(&mut self, kind: ProblemKind, reason: String) {
        self.problems.push(Problem { kind, reason });
    }
}

/// Run all checks. Never fails: a bad setting is a [`Problem`].
#[must_use]
pub fn check(input: &Input<'_>) -> Report {
    let mut report = Report::default();
    let rp_id = input.rp_id.trim().to_ascii_lowercase();
    check_public_url(&mut report, input, &rp_id);
    check_origins(&mut report, input, &rp_id);
    if !input.secrets_key_present {
        report.push(
            ProblemKind::SecretsKeyMissing,
            "no secrets key: set it, or TOTP seeds cannot be stored".to_owned(),
        );
    }
    report
}

fn check_public_url(report: &mut Report, input: &Input<'_>, rp_id: &str) {
    let rp_is_localhost = rp_id == "localhost";
    if rp_id.is_empty() {
        report.push(ProblemKind::RpIdNotSuffix, "the RP id is empty".to_owned());
    }
    let Some(url) = input.public_url.map(str::trim).filter(|u| !u.is_empty()) else {
        if !rp_is_localhost {
            report.push(
                ProblemKind::PublicUrlMissing,
                format!("the public URL is not set (RP id is \"{rp_id}\"); set it to the address users open"),
            );
        }
        return;
    };
    let Some(host) = host_of(url).filter(|h| !h.is_empty()) else {
        report.push(
            ProblemKind::PublicUrlInvalid,
            "the public URL has no host; expected https://host/".to_owned(),
        );
        return;
    };
    if host.parse::<IpAddr>().is_ok() {
        report.push(
            ProblemKind::HostIsIpAddress,
            format!(
                "the public URL host \"{host}\" is an IP address; WebAuthn needs a domain name"
            ),
        );
    } else if rp_is_localhost && !is_localhost(&host) {
        report.push(
            ProblemKind::RpIdLocalhost,
            format!("the RP id is \"localhost\" but the public URL host is \"{host}\"; set the RP id to the host or a parent domain"),
        );
    } else if !rp_id.is_empty() && !under(&host, rp_id) {
        report.push(
            ProblemKind::RpIdNotSuffix,
            format!("the RP id \"{rp_id}\" is not the public URL host \"{host}\" or a parent domain of it"),
        );
    }
}

fn check_origins(report: &mut Report, input: &Input<'_>, rp_id: &str) {
    if input.origins.is_empty() {
        report.push(
            ProblemKind::NoOrigins,
            "no allowed origin is configured".to_owned(),
        );
    }
    for origin in input.origins {
        let origin = origin.trim();
        let host = host_of(origin).unwrap_or_default();
        let https = origin
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
        if !https && !is_localhost(&host) {
            report.push(
                ProblemKind::OriginInsecure,
                format!("origin \"{origin}\" is not https:// (only localhost may use http)"),
            );
        }
        if !rp_id.is_empty() && !under(&host, rp_id) {
            report.push(
                ProblemKind::OriginOutsideRpId,
                format!("origin \"{origin}\" is not under the RP id \"{rp_id}\""),
            );
        }
    }
}

/// Lower-case host of an `http(s)://` URL, without userinfo, port, path, query or fragment.
fn host_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = if let Some(inner) = host_port.strip_prefix('[') {
        inner.split(']').next().unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

fn is_localhost(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `host` equals `domain` or is a subdomain of it.
fn under(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|head| head.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: Input<'static> = Input {
        rp_id: "app.example.com",
        origins: &["https://app.example.com"],
        public_url: Some("https://app.example.com/"),
        secrets_key_present: true,
    };

    fn kinds(input: &Input<'_>) -> Vec<ProblemKind> {
        check(input).problems().iter().map(|p| p.kind).collect()
    }

    #[test]
    fn a_good_setup_is_ready() {
        let report = check(&GOOD);
        assert!(report.is_ready());
        assert_eq!(report.summary(), "auth ready");
        assert_eq!(report.reasons(), Vec::<&str>::new());
    }

    #[test]
    fn a_parent_domain_is_a_valid_rp_id() {
        let input = Input {
            rp_id: "example.com",
            ..GOOD
        };
        assert!(check(&input).is_ready());
    }

    #[test]
    fn a_lookalike_suffix_is_not_a_parent_domain() {
        let input = Input {
            rp_id: "ample.com",
            ..GOOD
        };
        assert!(check(&input).has(ProblemKind::RpIdNotSuffix));
        let input = Input {
            rp_id: "other.com",
            ..GOOD
        };
        assert!(check(&input).has(ProblemKind::RpIdNotSuffix));
    }

    #[test]
    fn rp_id_localhost_with_a_real_host_is_named() {
        let input = Input {
            rp_id: "localhost",
            ..GOOD
        };
        let got = kinds(&input);
        assert!(got.contains(&ProblemKind::RpIdLocalhost));
        assert!(got.contains(&ProblemKind::OriginOutsideRpId));
    }

    #[test]
    fn local_development_is_ready() {
        let input = Input {
            rp_id: "localhost",
            origins: &["http://localhost:5173", "http://127.0.0.1:8080"],
            public_url: None,
            secrets_key_present: true,
        };
        let got = kinds(&input);
        // 127.0.0.1 is a loopback origin but not under the RP id "localhost".
        assert_eq!(got, vec![ProblemKind::OriginOutsideRpId]);
        let input = Input {
            origins: &["http://localhost:5173"],
            ..input
        };
        assert!(check(&input).is_ready());
    }

    #[test]
    fn a_missing_public_url_is_a_problem_unless_localhost() {
        let input = Input {
            public_url: None,
            ..GOOD
        };
        assert_eq!(kinds(&input), vec![ProblemKind::PublicUrlMissing]);
        let input = Input {
            public_url: Some("  "),
            ..GOOD
        };
        assert_eq!(kinds(&input), vec![ProblemKind::PublicUrlMissing]);
    }

    #[test]
    fn an_unparsable_public_url_is_named() {
        for url in ["app.example.com", "ftp://app.example.com", "https://"] {
            let input = Input {
                public_url: Some(url),
                ..GOOD
            };
            assert_eq!(kinds(&input), vec![ProblemKind::PublicUrlInvalid], "{url}");
        }
    }

    #[test]
    fn port_userinfo_and_case_do_not_confuse_the_host() {
        let input = Input {
            public_url: Some("https://user@APP.Example.com:8443/path?x=1#f"),
            ..GOOD
        };
        assert!(check(&input).is_ready());
    }

    #[test]
    fn an_ip_address_host_is_refused() {
        for url in ["https://192.168.1.5:8443", "https://[::1]:8443"] {
            let input = Input {
                rp_id: "192.168.1.5",
                public_url: Some(url),
                origins: &[],
                ..GOOD
            };
            assert!(check(&input).has(ProblemKind::HostIsIpAddress), "{url}");
        }
    }

    #[test]
    fn an_empty_rp_id_is_refused() {
        let input = Input { rp_id: " ", ..GOOD };
        assert!(check(&input).has(ProblemKind::RpIdNotSuffix));
    }

    #[test]
    fn origins_must_be_https_or_localhost_and_under_the_rp_id() {
        let input = Input {
            origins: &["http://app.example.com"],
            ..GOOD
        };
        assert_eq!(kinds(&input), vec![ProblemKind::OriginInsecure]);
        let input = Input {
            origins: &["https://evil.test"],
            ..GOOD
        };
        assert_eq!(kinds(&input), vec![ProblemKind::OriginOutsideRpId]);
        let input = Input {
            origins: &[],
            ..GOOD
        };
        assert_eq!(kinds(&input), vec![ProblemKind::NoOrigins]);
        let input = Input {
            origins: &["HTTPS://App.Example.com:8443"],
            ..GOOD
        };
        assert!(check(&input).is_ready());
    }

    #[test]
    fn a_missing_secrets_key_is_a_problem() {
        let input = Input {
            secrets_key_present: false,
            ..GOOD
        };
        assert_eq!(kinds(&input), vec![ProblemKind::SecretsKeyMissing]);
    }

    #[test]
    fn the_summary_is_one_line_with_every_reason() {
        let input = Input {
            secrets_key_present: false,
            origins: &[],
            ..GOOD
        };
        let report = check(&input);
        let line = report.summary();
        assert!(line.starts_with("auth not ready: "));
        assert!(!line.contains('\n'));
        for reason in report.reasons() {
            assert!(line.contains(reason));
        }
        assert_eq!(report.problems().len(), 2);
    }
}
