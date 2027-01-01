//! Several relying parties for one app reached at several hosts: each entry has its own RP ID, every stored
//! key remembers the one it was registered under, and the request's `Host` picks the entry
//! (`docs/decisions/0003-passkeys-on-several-hosts.md`).

use url::Url;

use super::{Credential, RelyingParty, refused};
use crate::readiness::normalized_domain;
use crate::second_factor::RpIdKeys;
use crate::{Error, Result};

/// The relying parties of one app. Build once at startup.
///
/// An entry's hosts are the hosts of its origins ([`RelyingParty::with_origins`], else `https://<rp_id>`), so
/// the two cannot disagree. Never share an RP ID between separate apps.
///
/// # Examples
///
/// ```
/// use auth::webauthn::{RelyingParty, RelyingPartySet};
///
/// let set = RelyingPartySet::new(
///     vec![RelyingParty::new("app.example.com")?, RelyingParty::new("app.example.net")?],
///     Some("app.example.com"),
/// )?;
/// assert_eq!(set.for_host("App.Example.net:443")?.rp_id(), "app.example.net");
/// assert!(set.for_host("evil.example.org").is_err());
/// # Ok::<(), auth::Error>(())
/// ```
#[derive(Clone, Debug)]
pub struct RelyingPartySet {
    entries: Vec<Entry>,
    legacy_rp_id: Option<String>,
}

#[derive(Clone, Debug)]
struct Entry {
    hosts: Vec<String>,
    party: RelyingParty,
}

/// How many keys one user has, seen from one entry: the numbers for
/// [`Enrolled`](crate::second_factor::Enrolled).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyCounts {
    /// Keys and passkeys of this RP ID (`Enrolled::webauthn`). On the legacy RP ID this includes rows
    /// without an RP ID, which cannot sign in: there step-up's `has_passkey` is `webauthn >
    /// without_rp_id`, on any other RP ID `webauthn > 0`.
    pub webauthn: usize,
    /// How many of those are discoverable passkeys (`Enrolled::passkeys`). A row without an RP ID is never
    /// one: it cannot sign in, so it is no spare.
    pub passkeys: usize,
    /// Keys of the other RP IDs still in the set (`Enrolled::webauthn_elsewhere`).
    pub elsewhere: usize,
    /// How many of `webauthn` and `elsewhere` together are rows without an RP ID
    /// (`Enrolled::webauthn_without_rp_id`). Always copy it: without it `may_remove` takes such a row for a
    /// usable key.
    pub without_rp_id: usize,
}

/// The host of a `Host` header without its port, as compared; `None` if it has no such form.
fn host_name(host: &str) -> Option<String> {
    let port_ok = |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    let name = if host.starts_with('[') {
        let (name, after) = host.split_at(host.find(']')?.checked_add(1)?);
        if !(after.is_empty() || after.strip_prefix(':').is_some_and(port_ok)) {
            return None;
        }
        name
    } else {
        match host.split_once(':') {
            Some((name, port)) if port_ok(port) => name,
            Some(_) => return None,
            None => host,
        }
    };
    Some(normalized_domain(name)).filter(|n| !n.is_empty() && name.trim() == name)
}

impl RelyingPartySet {
    /// `entries` is one [`RelyingParty`] per RP ID. `legacy_rp_id` is the RP ID that rows without one were
    /// registered under: the one-time migration writes it into them (see the [module
    /// doc](crate::webauthn#several-relying-parties)); `None` for a new app.
    ///
    /// # Errors
    ///
    /// [`Error::WebAuthn`] for no entry, an RP ID or a host in two entries, or a `legacy_rp_id` that is not
    /// an entry. Stop the startup.
    pub fn new(entries: Vec<RelyingParty>, legacy_rp_id: Option<&str>) -> Result<Self> {
        if entries.is_empty() {
            return Err(refused("the relying party set has no entry"));
        }
        let mut set = Self {
            entries: Vec::with_capacity(entries.len()),
            legacy_rp_id: None,
        };
        for party in entries {
            let mut hosts: Vec<String> = party
                .allowed_origins()?
                .iter()
                .filter_map(Url::host_str)
                .map(normalized_domain)
                .collect();
            hosts.sort_unstable();
            hosts.dedup();
            if set.entry(party.rp_id()).is_some() {
                return Err(refused(format!(
                    "the RP id {} is in two entries",
                    party.rp_id()
                )));
            }
            if let Some(host) = hosts
                .iter()
                .find(|h| set.entries.iter().any(|e| e.hosts.contains(h)))
            {
                return Err(refused(format!("the host {host} is in two entries")));
            }
            set.entries.push(Entry { hosts, party });
        }
        if let Some(legacy) = legacy_rp_id {
            let party = set
                .entry(legacy)
                .ok_or_else(|| refused("the legacy RP id is not an entry of the set"))?;
            set.legacy_rp_id = Some(party.rp_id().to_owned());
        }
        Ok(set)
    }

    fn entry(&self, rp_id: &str) -> Option<&RelyingParty> {
        let rp_id = normalized_domain(rp_id);
        self.entries
            .iter()
            .map(|e| &e.party)
            .find(|p| p.rp_id() == rp_id)
    }

    /// The entry for the request's `Host` (port allowed, any case): an exact match, never a suffix.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownHost`]: start no ceremony and do not tell the user which hosts exist. The host is
    /// the client's text: log it escaped (`{:?}`).
    pub fn for_host(&self, host: &str) -> Result<&RelyingParty> {
        host_name(host)
            .and_then(|host| self.entries.iter().find(|e| e.hosts.contains(&host)))
            .map(|e| &e.party)
            .ok_or(Error::UnknownHost)
    }

    /// The RP IDs, in configuration order.
    #[must_use]
    pub fn rp_ids(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.party.rp_id()).collect()
    }

    /// The legacy RP ID the set was built with, normalized.
    #[must_use]
    pub fn legacy_rp_id(&self) -> Option<&str> {
        self.legacy_rp_id.as_deref()
    }

    /// Count one user's rows (`CredentialStore::list`) as seen from `current`. A row without an RP ID counts
    /// as one of the legacy RP ID, or without one as [`KeyCounts::elsewhere`]: it never reads as "no factor".
    /// It works nowhere, so it is also in [`KeyCounts::without_rp_id`] and not in [`KeyCounts::passkeys`].
    /// Rows of an RP ID that left the set count nowhere.
    #[must_use]
    pub fn key_counts(&self, current: &RelyingParty, credentials: &[Credential]) -> KeyCounts {
        let mut counts = KeyCounts::default();
        for credential in credentials {
            let own = normalized_domain(&credential.rp_id);
            let blank = own.is_empty();
            let rp_id = match &self.legacy_rp_id {
                Some(legacy) if blank => legacy,
                _ => &own,
            };
            if rp_id == current.rp_id() {
                counts.webauthn += 1;
                counts.passkeys += usize::from(credential.discoverable && !blank);
            } else if blank || self.entry(rp_id).is_some() {
                counts.elsewhere += 1;
            } else {
                continue;
            }
            counts.without_rp_id += usize::from(blank);
        }
        counts
    }

    /// One user's rows per RP ID of the set, for [`may_remove`](crate::second_factor::may_remove). Rows
    /// without an RP ID come last, under `""`, with or without a legacy RP ID: they are never the key that
    /// is left.
    #[must_use]
    pub fn keys_per_rp_id(&self, credentials: &[Credential]) -> Vec<RpIdKeys<'_>> {
        let count = |rp_id| {
            let own = || {
                credentials
                    .iter()
                    .filter(|c| normalized_domain(&c.rp_id) == rp_id)
            };
            RpIdKeys {
                rp_id,
                keys: own().count(),
                passkeys: own().filter(|c| c.discoverable).count(),
            }
        };
        let mut out: Vec<_> = self
            .entries
            .iter()
            .map(|e| count(e.party.rp_id()))
            .collect();
        out.extend(Some(count("")).filter(|blank| blank.keys > 0));
        out
    }
}
