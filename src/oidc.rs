//! `OpenID` Connect relying party (feature `oidc`): the protocol half of a provider sign-in, over the
//! `openidconnect` crate. It ends where [`crate::federation`] begins: [`Provider::finish`] returns a
//! verified [`crate::federation::Identity`] and [`crate::federation::Claims`]; the link rules (never by e-mail,
//! link only after a step-up, never unlink the last way in) stay in [`crate::federation`].
//!
//! The crate does no HTTP and keeps no state. The app fetches the provider metadata (discovery) and runs
//! the token request with its own client (a closure or a type implementing `openidconnect::SyncHttpClient`;
//! it must not follow redirects), and it stores the [`Pending`] login between the redirect and the callback.
//! An app with several processes keeps pending logins in shared storage and consumes a row atomically
//! ([`PendingLogins`] is memory in one process).
//!
//! Flow:
//!
//! 1. [`Provider::begin`] returns the authorize URL (`response_type=code`, PKCE `S256`, a random `state` and
//!    `nonce`) and a [`Pending`] value. The app stores it, keyed by [`Pending::state`]
//!    ([`PendingLogins`] is an in-memory store), and redirects the browser.
//! 2. On the callback the app takes the pending value out of its store (single use: [`PendingLogins::take`]
//!    removes it) and calls [`Provider::finish`] with it. `finish` takes the value by move, so a login
//!    cannot be finished twice.
//! 3. [`Provider::begin_step_up`] is the same flow with `max_age=0` and `prompt=login` for an already
//!    linked identity; [`Provider::finish`] then accepts only an `auth_time` less than [`STEP_UP_MAX_AGE`]
//!    old and only the same `iss` and `sub`.
//!
//! Behind a broker (an issuer that signs people in at another provider, for example over SAML),
//! `auth_time` may be the time the broker got the answer, not the time the person proved themselves,
//! and the parameters travel through the browser. Treat such a step-up as weak: for managing roles,
//! factors or keys, ask for a factor of the app.
//!
//! Checks in `finish` (each has a test in `tests/oidc.rs`, none is switchable):
//!
//! - the pending login is not older than [`PENDING_TTL`] and was started at this issuer (a login started
//!   at one provider is never finished at another: mix-up);
//! - `state` equals the pending one (constant time); when the callback carries `iss` (RFC 9207) it equals
//!   the issuer; it is mandatory when the provider's metadata says it sends it
//!   (`authorization_response_iss_parameter_supported`), and [`Provider::require_callback_iss`] overrides that;
//! - the code is exchanged with the pending PKCE verifier, so the issuer refuses a code from another login;
//! - the ID token is signed with `RS256` or `ES256` by a key of the provider's JWKS (`alg: none`, `HS256`,
//!   and every other algorithm are refused, also when the key is the provider's public key); `iss` is the
//!   issuer, `aud` is only the client id, `exp` is in the future at `now`, `nonce` is the pending one;
//! - `sub` and `iss` are valid for [`crate::federation::Identity`]; absent claims stay absent.
//!
//! # Examples
//!
//! ```no_run
//! use auth::oidc::{Callback, Metadata, Provider};
//! use time::OffsetDateTime;
//!
//! # fn run(
//! #     metadata: Metadata, // `Metadata::discover`
//! #     http: impl openidconnect::SyncHttpClient,
//! #     callback: Callback,
//! # ) -> Result<(), auth::oidc::Error> {
//! let provider = Provider::new(metadata, "client-id", None, "https://app.example/callback")?;
//! let now = OffsetDateTime::now_utc();
//! let (url, pending) = provider.begin(now);
//! // store `pending` by `pending.state()`, redirect to `url`; on the callback take it out again:
//! let verified = provider.finish(pending, &callback, now, &http)?;
//! println!("{}", verified.identity.iss());
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration as StdDuration;

use chrono::{DateTime, Utc};
use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreClaimName, CoreClaimType,
    CoreClient, CoreClientAuthMethod, CoreGrantType, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreJwsSigningAlgorithm,
    CoreResponseMode, CoreResponseType, CoreSubjectIdentifierType,
};
use openidconnect::url::Url;
use openidconnect::{
    AdditionalProviderMetadata, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    EndpointMaybeSet, EndpointNotSet, EndpointSet, Nonce, PkceCodeChallenge, PkceCodeVerifier,
    ProviderMetadata, RedirectUrl, SyncHttpClient, TokenResponse as _,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::federation::{AUTH_TIME_SKEW, Claims, Identity};

/// How old an `auth_time` may be for a step-up to count: ten minutes.
pub const STEP_UP_MAX_AGE: Duration = Duration::minutes(10);

/// How long a [`Pending`] login lives between the redirect and the callback: ten minutes.
pub const PENDING_TTL: Duration = Duration::minutes(10);

/// The discovery field `openidconnect`'s core metadata drops.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssMetadata {
    /// The provider sends `iss` on the authorization response (RFC 9207). Absent means no.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_response_iss_parameter_supported: Option<bool>,
}

impl AdditionalProviderMetadata for IssMetadata {}

/// `OpenID` Connect Core provider metadata that keeps [`IssMetadata`]: `Metadata::discover`, or built by hand.
pub type Metadata = ProviderMetadata<
    IssMetadata,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// Why a provider sign-in was refused. No variant carries a token, a code or a key; the texts are for logs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The configuration is unusable (a URL, the metadata).
    Config(String),
    /// The pending login is older than [`PENDING_TTL`].
    PendingExpired,
    /// The pending login was started at another issuer (a mix-up attempt).
    WrongIssuer,
    /// The callback `state` is not the pending one.
    StateMismatch,
    /// The callback `iss` parameter is not this issuer, or it is missing and required (RFC 9207).
    CallbackIssuer,
    /// The code exchange failed: the issuer refused the code or the PKCE verifier, or the request failed.
    Exchange(String),
    /// The token response holds no ID token.
    NoIdToken,
    /// The ID token failed a check (signature, algorithm, `iss`, `aud`, `exp`, `nonce`); the text names it.
    IdToken(String),
    /// `iss` or `sub` of the ID token cannot form an [`Identity`].
    BadIdentity,
    /// Step-up: the `auth_time` is missing, older than [`STEP_UP_MAX_AGE`] or in the future.
    StaleAuthTime,
    /// Step-up: the identity that signed in is not the one the step-up was started for.
    OtherIdentity,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(why) => write!(f, "oidc configuration refused: {why}"),
            Self::PendingExpired => f.write_str("oidc refused: the pending login expired"),
            Self::WrongIssuer => {
                f.write_str("oidc refused: the login was started at another issuer")
            }
            Self::StateMismatch => f.write_str("oidc refused: state does not match"),
            Self::CallbackIssuer => f.write_str("oidc refused: callback iss is not this issuer"),
            Self::Exchange(why) => write!(f, "oidc refused: code exchange failed: {why}"),
            Self::NoIdToken => f.write_str("oidc refused: no ID token in the token response"),
            Self::IdToken(why) => write!(f, "oidc refused: ID token: {why}"),
            Self::BadIdentity => f.write_str("oidc refused: iss or sub is not a valid identity"),
            Self::StaleAuthTime => {
                f.write_str("oidc refused: auth_time is missing or too old for a step-up")
            }
            Self::OtherIdentity => f.write_str("oidc refused: step-up by another identity"),
        }
    }
}

impl std::error::Error for Error {}

/// What a pending login is for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Purpose {
    /// A sign-in or link: any identity of the issuer.
    Login,
    /// A step-up of this identity: `max_age=0` and `prompt=login`, a fresh `auth_time`, the same `iss`
    /// and `sub`.
    StepUp { iss: String, sub: String },
}

/// A login started and not yet finished: the values the callback must check. The app stores it between the
/// redirect and the callback (it implements `Serialize` and `Deserialize`; a server-side row, never a
/// cookie the browser can read) and passes it to [`Provider::finish`] by move. Not `Clone`: one login, one
/// finish. `Debug` shows only the state.
#[derive(Serialize, Deserialize)]
pub struct Pending {
    issuer: String,
    state: String,
    nonce: String,
    pkce_verifier: String,
    purpose: Purpose,
    created_at: i64,
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("issuer", &self.issuer)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Pending {
    /// The `state` sent to the provider: the key the callback finds this value by.
    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }

    /// The issuer the login was started at.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// When the login was started.
    ///
    /// A stored value tampered into an impossible time reads as the Unix epoch, which is long expired.
    #[must_use]
    pub fn created_at(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.created_at).unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }
}

/// Pending logins by `state`, in memory: [`PendingLogins::take`] removes the value, so a `state` works
/// once. An app with several processes keeps the rows in its own database with the same rule (delete on
/// read).
#[derive(Default)]
pub struct PendingLogins {
    entries: Mutex<HashMap<String, Pending>>,
}

impl fmt::Debug for PendingLogins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogins").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl PendingLogins {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Keep a pending login; drops the ones older than [`PENDING_TTL`].
    pub fn insert(&self, pending: Pending, now: OffsetDateTime) {
        let mut map = lock(&self.entries);
        map.retain(|_, p| now - p.created_at() < PENDING_TTL);
        map.insert(pending.state.clone(), pending);
    }

    /// Remove and return the pending login for this `state`: `None` when unknown, used before or expired.
    #[must_use]
    pub fn take(&self, state: &str, now: OffsetDateTime) -> Option<Pending> {
        lock(&self.entries)
            .remove(state)
            .filter(|p| now - p.created_at() < PENDING_TTL)
    }
}

/// The query of the redirect back to the app (`code`, `state`, and `iss` when the provider sends it).
/// `Debug` hides the code.
#[derive(Clone, PartialEq, Eq)]
pub struct Callback {
    /// The authorization code.
    pub code: String,
    /// The `state` the provider echoes.
    pub state: String,
    /// The `iss` parameter of RFC 9207, when present.
    pub iss: Option<String>,
}

impl fmt::Debug for Callback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Callback")
            .field("state", &self.state)
            .field("iss", &self.iss)
            .finish_non_exhaustive()
    }
}

/// A verified provider sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The provider identity (`iss`, `sub`): the only key of a provider user.
    pub identity: Identity,
    /// The assurance claims (`iss`, `amr`, `acr`, `auth_time`) for [`crate::federation::assurance`].
    pub claims: Claims,
    /// The `email` claim, never a key and never a link ([`crate::federation::decide_sign_in`]).
    pub email: Option<String>,
    /// The `email_verified` claim, when sent.
    pub email_verified: Option<bool>,
}

/// One provider (issuer) and this app's client at it.
pub struct Provider {
    client: Client,
    issuer: String,
    require_callback_iss: bool,
    step_up_prompt_login: bool,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// An error and its causes in one line (`openidconnect` keeps the signature failure in `source`).
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

fn to_chrono(t: OffsetDateTime) -> DateTime<Utc> {
    DateTime::from_timestamp(t.unix_timestamp(), 0).unwrap_or_default()
}

fn from_chrono(t: DateTime<Utc>) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(t.timestamp()).ok()
}

impl Provider {
    /// A provider from its metadata (`Metadata::discover`, or built by hand) and this app's client at it.
    /// `client_secret` is `None` for a public client. The redirect URI is the callback route. A callback
    /// without `iss` is refused when the metadata says the provider sends it.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] when the redirect URI is not a URL.
    pub fn new(
        metadata: Metadata,
        client_id: &str,
        client_secret: Option<&str>,
        redirect_uri: &str,
    ) -> Result<Self, Error> {
        let issuer = metadata.issuer().as_str().to_owned();
        let redirect = RedirectUrl::new(redirect_uri.to_owned())
            .map_err(|e| Error::Config(format!("redirect uri: {e}")))?;
        let require_callback_iss = metadata
            .additional_metadata()
            .authorization_response_iss_parameter_supported
            == Some(true);
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(client_id.to_owned()),
            client_secret.map(|s| ClientSecret::new(s.to_owned())),
        )
        .set_redirect_uri(redirect);
        Ok(Self {
            client,
            issuer,
            require_callback_iss,
            step_up_prompt_login: true,
        })
    }

    /// Whether [`Provider::begin_step_up`] also sends `prompt=login` next to `max_age=0` (on by
    /// default). Turn it off only for an issuer that refuses the parameter. A broker may forward only
    /// `prompt=login` to the provider behind it (Keycloak's SAML broker sets `ForceAuthn` for it, not for
    /// `max_age=0`).
    #[must_use]
    pub fn step_up_prompt_login(mut self, send: bool) -> Self {
        self.step_up_prompt_login = send;
        self
    }

    /// Whether to refuse a callback without the `iss` parameter of RFC 9207. The default follows the
    /// metadata (see [`Provider::new`]); an `iss` naming another issuer is always refused.
    #[must_use]
    pub fn require_callback_iss(mut self, required: bool) -> Self {
        self.require_callback_iss = required;
        self
    }

    /// The issuer URL as the provider's metadata states it.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    fn start(&self, purpose: Purpose, now: OffsetDateTime) -> (Url, Pending) {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = self
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge);
        if matches!(purpose, Purpose::StepUp { .. }) {
            request = request.set_max_age(StdDuration::ZERO);
            if self.step_up_prompt_login {
                request = request.add_prompt(CoreAuthPrompt::Login);
            }
        }
        let (url, state, nonce) = request.url();
        let pending = Pending {
            issuer: self.issuer.clone(),
            state: state.secret().clone(),
            nonce: nonce.secret().clone(),
            pkce_verifier: verifier.secret().clone(),
            purpose,
            created_at: now.unix_timestamp(),
        };
        (url, pending)
    }

    /// Start a sign-in or link: the authorize URL to redirect to and the [`Pending`] value to store.
    /// The scope is `openid`; add nothing the app does not use.
    #[must_use]
    pub fn begin(&self, now: OffsetDateTime) -> (Url, Pending) {
        self.start(Purpose::Login, now)
    }

    /// Start a step-up for an identity of this issuer: like [`Provider::begin`] with `max_age=0` and
    /// `prompt=login` (see [`Provider::step_up_prompt_login`]). The finished login must be this identity
    /// with an `auth_time` under [`STEP_UP_MAX_AGE`] old.
    #[must_use]
    pub fn begin_step_up(&self, identity: &Identity, now: OffsetDateTime) -> (Url, Pending) {
        self.start(
            Purpose::StepUp {
                iss: identity.iss().to_owned(),
                sub: identity.sub().to_owned(),
            },
            now,
        )
    }

    /// Finish a login from the callback: run the checks listed in the module docs and return the verified
    /// identity and claims. `now` is the app's clock; `http` runs the token request.
    ///
    /// # Errors
    ///
    /// An [`Error`] naming the first check that failed; nothing partial is returned.
    pub fn finish<C: SyncHttpClient>(
        &self,
        pending: Pending,
        callback: &Callback,
        now: OffsetDateTime,
        http: &C,
    ) -> Result<Verified, Error> {
        if now - pending.created_at() >= PENDING_TTL || pending.created_at() > now + AUTH_TIME_SKEW
        {
            return Err(Error::PendingExpired);
        }
        if pending.issuer != self.issuer {
            return Err(Error::WrongIssuer);
        }
        if !crate::constant_time_eq(pending.state.as_bytes(), callback.state.as_bytes()) {
            return Err(Error::StateMismatch);
        }
        match &callback.iss {
            Some(iss) if *iss != self.issuer => return Err(Error::CallbackIssuer),
            None if self.require_callback_iss => return Err(Error::CallbackIssuer),
            _ => {}
        }
        // From here the pending login is spent, whatever the answer.
        let Pending {
            nonce,
            pkce_verifier,
            purpose,
            ..
        } = pending;
        let token = self
            .client
            .exchange_code(AuthorizationCode::new(callback.code.clone()))
            .map_err(|e| Error::Config(e.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier))
            .request(http)
            .map_err(|e| Error::Exchange(describe(&e)))?;
        let id_token = token.id_token().ok_or(Error::NoIdToken)?;
        let verifier = self
            .client
            .id_token_verifier()
            .set_allowed_algs([
                CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                CoreJwsSigningAlgorithm::EcdsaP256Sha256,
            ])
            .set_time_fn(move || to_chrono(now));
        let nonce = Nonce::new(nonce);
        let claims = id_token
            .claims(&verifier, &nonce)
            .map_err(|e| Error::IdToken(describe(&e)))?;
        let iss = claims.issuer().as_str();
        let identity = Identity::new(iss, claims.subject().as_str()).ok_or(Error::BadIdentity)?;
        let auth_time = claims.auth_time().and_then(from_chrono);
        if let Purpose::StepUp { iss, sub } = &purpose {
            if identity.iss() != iss || identity.sub() != sub {
                return Err(Error::OtherIdentity);
            }
            let fresh =
                auth_time.is_some_and(|t| t <= now + AUTH_TIME_SKEW && now - t < STEP_UP_MAX_AGE);
            if !fresh {
                return Err(Error::StaleAuthTime);
            }
        }
        Ok(Verified {
            claims: Claims {
                iss: iss.to_owned(),
                amr: claims
                    .auth_method_refs()
                    .map_or_default(|m| m.iter().map(|a| a.as_str().to_owned()).collect()),
                acr: claims.auth_context_ref().map(|a| a.as_str().to_owned()),
                auth_time,
            },
            identity,
            email: claims.email().map(|e| e.as_str().to_owned()),
            email_verified: claims.email_verified(),
        })
    }
}
