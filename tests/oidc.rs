//! The `oidc` feature against a fake in-process issuer: it signs ID tokens with a key made in the test, serves
//! its JWKS from the provider metadata and answers the token request through the client function the app
//! passes. No network.
#![cfg(feature = "oidc")]
use std::collections::HashMap;
use std::io;
use std::sync::Mutex;

use auth::federation::{Claims, Identity, MAX_SUB_LEN};
use auth::oidc::{
    Callback, Error, IssMetadata, Metadata, PENDING_TTL, Pending, PendingLogins, Provider, Verified,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use openidconnect::core::{CoreJsonWebKeySet, CoreResponseType, CoreSubjectIdentifierType};
use openidconnect::http::{Request, Response, StatusCode};
use openidconnect::url::{Url, form_urlencoded};
use openidconnect::{AuthUrl, IssuerUrl, JsonWebKeySetUrl, ResponseTypes, TokenUrl};
use p256::ecdsa::signature::Signer as _;
use rsa::pkcs1v15;
use rsa::signature::SignatureEncoding as _;
use rsa::traits::PublicKeyParts as _;
use rsa::{BoxedUint, PrivateKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

const CLIENT_ID: &str = "app-client";
const REDIRECT: &str = "https://app.test/callback";
const ISS_A: &str = "https://idp-a.test";
const ISS_B: &str = "https://idp-b.test";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

/// HMAC-SHA-256 (RFC 2104), written out for the algorithm-confusion test.
fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = [0_u8; 64];
    if key.len() > block.len() {
        let hashed = Sha256::digest(key);
        block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().to_vec()
}

/// The Mersenne prime `2^bits - 1`: an RSA key made of public constants is worthless as a key, reproducible and
/// a valid signer (the same trick as `tests/support/authenticator.rs`).
fn mersenne(bits: u32) -> BoxedUint {
    let len = usize::try_from(bits.div_ceil(8)).unwrap();
    let mut bytes = vec![0xff_u8; len];
    bytes[0] = 0xff >> (len * 8 - usize::try_from(bits).unwrap());
    BoxedUint::from_be_slice_vartime(&bytes)
}

/// The issuer's signing key.
enum Key {
    Es256(p256::ecdsa::SigningKey),
    Rs256(Box<pkcs1v15::SigningKey<Sha256>>),
}

impl Key {
    fn es256(seed: u8) -> Self {
        Self::Es256(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    fn rs256() -> Self {
        let primes = [31, 127, 607, 1279].into_iter().map(mersenne).collect();
        let key = PrivateKey::from_primes(primes, BoxedUint::from(65_537_u32)).unwrap();
        Self::Rs256(Box::new(pkcs1v15::SigningKey::<Sha256>::new(key)))
    }

    fn alg(&self) -> &'static str {
        match self {
            Self::Es256(_) => "ES256",
            Self::Rs256(_) => "RS256",
        }
    }

    /// The public half as a JWK, and its bytes (what an attacker would use as an HMAC secret).
    fn jwk(&self) -> (Value, Vec<u8>) {
        match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let (x, y) = (point.x().unwrap(), point.y().unwrap());
                let jwk = json!({
                    "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "k1",
                    "x": B64.encode(x), "y": B64.encode(y),
                });
                (jwk, point.as_bytes().to_vec())
            }
            Self::Rs256(key) => {
                let private: &PrivateKey = (**key).as_ref();
                let public = private.to_public_key();
                let n = public.n().to_be_bytes_trimmed_vartime();
                let e = public.e().to_be_bytes_trimmed_vartime();
                let jwk = json!({
                    "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
                    "n": B64.encode(&n), "e": B64.encode(&e),
                });
                (jwk, n.to_vec())
            }
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(message);
                signature.to_bytes().to_vec()
            }
            Self::Rs256(key) => key.sign(message).to_vec(),
        }
    }
}

/// How the fake issuer signs the next token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    /// The issuer's own algorithm.
    Own,
    /// `alg: none`, empty signature.
    None,
    /// `HS256` keyed with the issuer's public key bytes.
    Hs256PublicKey,
}

/// The claims of the next token; every field starts valid.
#[derive(Clone)]
struct Spec {
    iss: String,
    aud: String,
    sub: String,
    /// `None`: echo the nonce of the authorization request.
    nonce: Option<String>,
    exp: i64,
    auth_time: Option<i64>,
    amr: Vec<String>,
    alg: Alg,
}

struct Grant {
    challenge: String,
    nonce: String,
    spec: Spec,
}

/// A fake `OpenID` Provider: authorization is a function call, the token endpoint is a client function.
struct Issuer {
    url: String,
    key: Key,
    grants: Mutex<HashMap<String, Grant>>,
}

impl Issuer {
    fn new(url: &str, key: Key) -> Self {
        Self {
            url: url.to_owned(),
            key,
            grants: Mutex::new(HashMap::new()),
        }
    }

    fn metadata(&self) -> Metadata {
        let (jwk, _) = self.key.jwk();
        let jwks: CoreJsonWebKeySet = serde_json::from_value(json!({ "keys": [jwk] })).unwrap();
        let alg = serde_json::from_value(json!(self.key.alg())).unwrap();
        Metadata::new(
            IssuerUrl::new(self.url.clone()).unwrap(),
            AuthUrl::new(format!("{}/authorize", self.url)).unwrap(),
            JsonWebKeySetUrl::new(format!("{}/jwks", self.url)).unwrap(),
            vec![ResponseTypes::new(vec![CoreResponseType::Code])],
            vec![CoreSubjectIdentifierType::Public],
            vec![alg],
            IssMetadata::default(),
        )
        .set_token_endpoint(Some(TokenUrl::new(format!("{}/token", self.url)).unwrap()))
        .set_jwks(jwks)
    }

    fn provider(&self) -> Provider {
        Provider::new(self.metadata(), CLIENT_ID, None, REDIRECT).unwrap()
    }

    /// The claims of a good token for `sub` at `now()`.
    fn spec(&self, sub: &str) -> Spec {
        Spec {
            iss: self.url.clone(),
            aud: CLIENT_ID.to_owned(),
            sub: sub.to_owned(),
            nonce: None,
            exp: now().unix_timestamp() + 300,
            auth_time: Some(now().unix_timestamp() - 30),
            amr: vec!["pwd".to_owned(), "otp".to_owned()],
            alg: Alg::Own,
        }
    }

    /// The user signs in at the issuer: it reads the authorize URL the app redirected to and returns the
    /// callback the browser brings back. `tweak` bends the claims of the token the code will buy.
    fn authorize(&self, url: &Url, sub: &str, tweak: impl FnOnce(&mut Spec)) -> Callback {
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["redirect_uri"], REDIRECT);
        assert_eq!(query["code_challenge_method"], "S256");
        assert!(query["scope"].split(' ').any(|s| s == "openid"));
        let mut spec = self.spec(sub);
        tweak(&mut spec);
        let mut grants = self.grants.lock().unwrap();
        let code = format!("code-{}", grants.len());
        grants.insert(
            code.clone(),
            Grant {
                challenge: query["code_challenge"].clone(),
                nonce: query["nonce"].clone(),
                spec,
            },
        );
        Callback {
            code,
            state: query["state"].clone(),
            iss: Some(self.url.clone()),
        }
    }

    fn id_token(&self, grant: &Grant) -> String {
        let spec = &grant.spec;
        let alg = match spec.alg {
            Alg::Own => self.key.alg(),
            Alg::None => "none",
            Alg::Hs256PublicKey => "HS256",
        };
        let header = json!({ "alg": alg, "kid": "k1" });
        let mut claims = json!({
            "iss": spec.iss, "sub": spec.sub, "aud": [spec.aud],
            "nonce": spec.nonce.clone().unwrap_or_else(|| grant.nonce.clone()),
            "exp": spec.exp, "iat": now().unix_timestamp() - 60,
            "amr": spec.amr,
            "email": "someone@example.com", "email_verified": true,
        });
        if let Some(t) = spec.auth_time {
            claims["auth_time"] = json!(t);
        }
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let signature = match spec.alg {
            Alg::Own => self.key.sign(input.as_bytes()),
            Alg::None => Vec::new(),
            Alg::Hs256PublicKey => hmac_sha256(&self.key.jwk().1, input.as_bytes()),
        };
        format!("{input}.{}", B64.encode(signature))
    }

    /// The token endpoint: checks the PKCE verifier against the challenge the code was issued for.
    fn token(&self, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, io::Error> {
        let form: HashMap<String, String> = form_urlencoded::parse(request.body())
            .into_owned()
            .collect();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["redirect_uri"], REDIRECT);
        let grants = self.grants.lock().unwrap();
        let reply = |status: StatusCode, body: Value| {
            Ok(Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(body.to_string().into_bytes())
                .unwrap())
        };
        let Some(grant) = grants.get(&form["code"]) else {
            return reply(StatusCode::BAD_REQUEST, json!({ "error": "invalid_grant" }));
        };
        let verifier = form.get("code_verifier").map_or("", String::as_str);
        if B64.encode(Sha256::digest(verifier)) != grant.challenge {
            return reply(StatusCode::BAD_REQUEST, json!({ "error": "invalid_grant" }));
        }
        reply(
            StatusCode::OK,
            json!({
                "access_token": "access", "token_type": "Bearer", "expires_in": 3600,
                "id_token": self.id_token(grant),
            }),
        )
    }
}

fn http(issuer: &Issuer) -> impl Fn(Request<Vec<u8>>) -> Result<Response<Vec<u8>>, io::Error> + '_ {
    |request| issuer.token(&request)
}

/// Start a login, let the user sign in at the issuer, finish it. The store is the app's pending-login table.
fn sign_in(
    issuer: &Issuer,
    provider: &Provider,
    tweak: impl FnOnce(&mut Spec),
) -> Result<Verified, Error> {
    let store = PendingLogins::new();
    let (url, pending) = provider.begin(now());
    let state = pending.state().to_owned();
    store.insert(pending, now());
    let callback = issuer.authorize(&url, "subject-1", tweak);
    assert_eq!(callback.state, state);
    let pending = store.take(&state, now()).unwrap();
    provider.finish(pending, &callback, now(), &http(issuer))
}

/// The ID token was refused, and the reason names `why` (so a test cannot pass for the wrong check).
fn refused_id_token(result: Result<Verified, Error>, why: &str) {
    match result {
        Err(Error::IdToken(text)) => assert!(text.contains(why), "refused, but for: {text}"),
        other => panic!("expected an ID token refusal, got {other:?}"),
    }
}

#[test]
fn valid_code_flow_returns_federation_claims() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let verified = sign_in(&issuer, &issuer.provider(), |_| {}).unwrap();
    assert_eq!(
        verified.identity,
        Identity::new(ISS_A, "subject-1").unwrap()
    );
    assert_eq!(
        verified.claims,
        Claims {
            iss: ISS_A.to_owned(),
            amr: vec!["pwd".to_owned(), "otp".to_owned()],
            acr: None,
            auth_time: Some(now() - Duration::seconds(30)),
        }
    );
    assert_eq!(verified.email.as_deref(), Some("someone@example.com"));
    assert_eq!(verified.email_verified, Some(true));
}

#[test]
fn valid_code_flow_with_rs256() {
    let issuer = Issuer::new(ISS_A, Key::rs256());
    let verified = sign_in(&issuer, &issuer.provider(), |_| {}).unwrap();
    assert_eq!(verified.identity.sub(), "subject-1");
    assert_eq!(verified.claims.iss, ISS_A);
}

#[test]
fn authorize_url_has_pkce_s256_state_and_nonce_that_differ_per_login() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    let (url1, p1) = provider.begin(now());
    let (url2, p2) = provider.begin(now());
    assert_ne!(p1.state(), p2.state());
    let q = |u: &Url, k: &str| {
        u.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    assert_eq!(q(&url1, "code_challenge_method").as_deref(), Some("S256"));
    assert_ne!(q(&url1, "code_challenge"), q(&url2, "code_challenge"));
    assert_ne!(q(&url1, "nonce"), q(&url2, "nonce"));
    assert_eq!(q(&url1, "state").as_deref(), Some(p1.state()));
    assert_eq!(q(&url1, "max_age"), None);
}

#[test]
fn reused_state_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    let store = PendingLogins::new();
    let (url, pending) = provider.begin(now());
    let state = pending.state().to_owned();
    store.insert(pending, now());
    let callback = issuer.authorize(&url, "subject-1", |_| {});
    let first = store.take(&state, now()).unwrap();
    provider
        .finish(first, &callback, now(), &http(&issuer))
        .unwrap();
    // The same callback again: the state was spent, so there is no pending login to finish.
    assert!(store.take(&state, now()).is_none());
    // An unknown state is the same refusal.
    assert!(store.take("never-issued", now()).is_none());
}

#[test]
fn state_that_is_not_the_pending_one_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    let (url, pending) = provider.begin(now());
    let mut callback = issuer.authorize(&url, "subject-1", |_| {});
    callback.state = "another-state".to_owned();
    let result = provider.finish(pending, &callback, now(), &http(&issuer));
    assert_eq!(result, Err(Error::StateMismatch));
}

#[test]
fn pending_login_older_than_the_ttl_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    let store = PendingLogins::new();
    let (url, pending) = provider.begin(now());
    let state = pending.state().to_owned();
    store.insert(pending, now());
    assert!(store.take(&state, now() + PENDING_TTL).is_none());
    let (url2, pending2) = provider.begin(now());
    let callback = issuer.authorize(&url2, "subject-1", |_| {});
    let late = now() + PENDING_TTL;
    let result = provider.finish(pending2, &callback, late, &http(&issuer));
    assert_eq!(result, Err(Error::PendingExpired));
    drop(url);
}

#[test]
fn pending_login_from_the_future_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    // One second more than the 60 s of clock skew that is allowed.
    let (url, pending) = provider.begin(now() + Duration::seconds(61));
    let callback = issuer.authorize(&url, "subject-1", |_| {});
    let result = provider.finish(pending, &callback, now(), &http(&issuer));
    assert_eq!(result, Err(Error::PendingExpired));
}

#[test]
fn wrong_iss_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let result = sign_in(&issuer, &issuer.provider(), |s| {
        s.iss = "https://evil.test".to_owned();
    });
    refused_id_token(result, "Invalid issuer");
}

#[test]
fn wrong_aud_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let result = sign_in(&issuer, &issuer.provider(), |s| {
        s.aud = "another-client".to_owned();
    });
    refused_id_token(result, "Invalid audiences");
}

#[test]
fn wrong_nonce_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let result = sign_in(&issuer, &issuer.provider(), |s| {
        s.nonce = Some("replayed-nonce".to_owned());
    });
    refused_id_token(result, "Invalid nonce");
}

#[test]
fn expired_token_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let result = sign_in(&issuer, &issuer.provider(), |s| {
        s.exp = now().unix_timestamp() - 1;
    });
    refused_id_token(result, "Expired");
}

#[test]
fn alg_none_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let result = sign_in(&issuer, &issuer.provider(), |s| s.alg = Alg::None);
    refused_id_token(result, "Signature verification failed");
}

#[test]
fn hs256_signed_with_the_public_key_is_refused() {
    for key in [Key::es256(7), Key::rs256()] {
        let issuer = Issuer::new(ISS_A, key);
        let result = sign_in(&issuer, &issuer.provider(), |s| s.alg = Alg::Hs256PublicKey);
        refused_id_token(result, "Disallowed signature algorithm");
    }
}

#[test]
fn token_signed_by_a_key_outside_the_jwks_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let rogue = Issuer::new(ISS_A, Key::es256(9));
    let provider = issuer.provider();
    let (url, pending) = provider.begin(now());
    let callback = rogue.authorize(&url, "subject-1", |_| {});
    let result = provider.finish(pending, &callback, now(), &http(&rogue));
    refused_id_token(result, "Signature verification failed");
}

#[test]
fn pkce_verifier_mismatch_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    // Two logins; the code of the first is used with the verifier of the second.
    let (url1, _first) = provider.begin(now());
    let (_url2, second) = provider.begin(now());
    let mut callback = issuer.authorize(&url1, "subject-1", |_| {});
    callback.state = second.state().to_owned();
    let result = provider.finish(second, &callback, now(), &http(&issuer));
    assert!(matches!(result, Err(Error::Exchange(_))), "{result:?}");
}

#[test]
fn mix_up_between_two_issuers_is_refused() {
    let a = Issuer::new(ISS_A, Key::es256(7));
    let b = Issuer::new(ISS_B, Key::es256(8));
    let (provider_a, provider_b) = (a.provider(), b.provider());

    // A login started at A cannot be finished at B, whatever the callback says.
    let (url, pending) = provider_a.begin(now());
    let callback = a.authorize(&url, "subject-1", |_| {});
    assert_eq!(
        provider_b.finish(pending, &callback, now(), &http(&b)),
        Err(Error::WrongIssuer)
    );

    // B's authorization response (RFC 9207 `iss`) arriving for a login at A is refused before any exchange.
    let (url_a, pending_a) = provider_a.begin(now());
    let mut callback = b.authorize(&url_a, "subject-1", |_| {});
    callback.state = pending_a.state().to_owned();
    assert_eq!(
        provider_a.finish(pending_a, &callback, now(), &http(&b)),
        Err(Error::CallbackIssuer)
    );

    // A token endpoint that hands back B's ID token (B's signature, B's iss) is refused at A.
    let (url_a, pending_a) = provider_a.begin(now());
    let callback = b.authorize(&url_a, "subject-1", |_| {});
    let callback = Callback {
        iss: None,
        ..callback
    };
    let result = provider_a.finish(pending_a, &callback, now(), &http(&b));
    refused_id_token(result, "Invalid issuer");
}

#[test]
fn callback_without_iss_is_refused_when_required() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider().require_callback_iss(true);
    let (url, pending) = provider.begin(now());
    let callback = Callback {
        iss: None,
        ..issuer.authorize(&url, "subject-1", |_| {})
    };
    let result = provider.finish(pending, &callback, now(), &http(&issuer));
    assert_eq!(result, Err(Error::CallbackIssuer));
}

/// Sign in without the callback `iss`, at a provider whose discovery document says `supported`.
fn sign_in_without_iss(
    supported: Option<bool>,
    configure: impl FnOnce(Provider) -> Provider,
) -> Result<Verified, Error> {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    // Through JSON, as discovery reads it.
    let mut document = serde_json::to_value(issuer.metadata()).unwrap();
    if let Some(value) = supported {
        document["authorization_response_iss_parameter_supported"] = json!(value);
    }
    let jwks = issuer.metadata().jwks().clone();
    let metadata: Metadata = serde_json::from_value(document).unwrap();
    let provider =
        configure(Provider::new(metadata.set_jwks(jwks), CLIENT_ID, None, REDIRECT).unwrap());
    let (url, pending) = provider.begin(now());
    let callback = Callback {
        iss: None,
        ..issuer.authorize(&url, "subject-1", |_| {})
    };
    provider.finish(pending, &callback, now(), &http(&issuer))
}

#[test]
fn callback_without_iss_is_refused_when_the_metadata_says_it_is_sent() {
    assert_eq!(
        sign_in_without_iss(Some(true), |p| p),
        Err(Error::CallbackIssuer)
    );
}

#[test]
fn callback_without_iss_is_accepted_when_the_metadata_does_not_say_so() {
    assert!(sign_in_without_iss(None, |p| p).is_ok());
    assert!(sign_in_without_iss(Some(false), |p| p).is_ok());
}

#[test]
fn the_app_can_override_the_metadata_about_iss() {
    assert!(sign_in_without_iss(Some(true), |p| p.require_callback_iss(false)).is_ok());
}

/// The `(max_age, prompt)` of an authorize URL.
fn reauth_parameters(url: &Url) -> (Option<String>, Option<String>) {
    let q = |k: &str| {
        url.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    (q("max_age"), q("prompt"))
}

#[test]
fn step_up_asks_for_a_new_login_both_ways_and_a_sign_in_neither_way() {
    let provider = Issuer::new(ISS_A, Key::es256(7)).provider();
    let identity = Identity::new(ISS_A, "subject-1").unwrap();
    let (url, _) = provider.begin_step_up(&identity, now());
    assert_eq!(
        reauth_parameters(&url),
        (Some("0".to_owned()), Some("login".to_owned()))
    );
    let (url, _) = provider.begin(now());
    assert_eq!(reauth_parameters(&url), (None, None));
}

#[test]
fn the_app_can_drop_prompt_login_and_keeps_max_age() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider().step_up_prompt_login(false);
    let identity = Identity::new(ISS_A, "subject-1").unwrap();
    let (url, _) = provider.begin_step_up(&identity, now());
    assert_eq!(reauth_parameters(&url), (Some("0".to_owned()), None));
}

/// A step-up for the identity that signed in earlier.
fn step_up(issuer: &Issuer, sub: &str, tweak: impl FnOnce(&mut Spec)) -> Result<Verified, Error> {
    let provider = issuer.provider();
    let identity = Identity::new(ISS_A, "subject-1").unwrap();
    let (url, pending) = provider.begin_step_up(&identity, now());
    let max_age = url
        .query_pairs()
        .find(|(k, _)| k == "max_age")
        .map(|(_, v)| v.into_owned());
    assert_eq!(max_age.as_deref(), Some("0"));
    let callback = issuer.authorize(&url, sub, tweak);
    provider.finish(pending, &callback, now(), &http(issuer))
}

#[test]
fn step_up_accepts_a_fresh_auth_time() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let verified = step_up(&issuer, "subject-1", |s| {
        s.auth_time = Some(now().unix_timestamp() - 599);
    })
    .unwrap();
    assert_eq!(verified.identity.sub(), "subject-1");
}

#[test]
fn stale_auth_time_on_step_up_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let ten_minutes = now().unix_timestamp() - 600;
    assert_eq!(
        step_up(&issuer, "subject-1", |s| s.auth_time = Some(ten_minutes)),
        Err(Error::StaleAuthTime)
    );
    assert_eq!(
        step_up(&issuer, "subject-1", |s| s.auth_time = None),
        Err(Error::StaleAuthTime)
    );
    let future = now().unix_timestamp() + 3_600;
    assert_eq!(
        step_up(&issuer, "subject-1", |s| s.auth_time = Some(future)),
        Err(Error::StaleAuthTime)
    );
}

#[test]
fn step_up_by_another_identity_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    assert_eq!(
        step_up(&issuer, "someone-else", |_| {}),
        Err(Error::OtherIdentity)
    );
}

#[test]
fn step_up_of_the_same_sub_at_another_issuer_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    let identity = Identity::new(ISS_B, "subject-1").unwrap();
    let (url, pending) = provider.begin_step_up(&identity, now());
    let callback = issuer.authorize(&url, "subject-1", |_| {});
    assert_eq!(
        provider.finish(pending, &callback, now(), &http(&issuer)),
        Err(Error::OtherIdentity)
    );
}

#[test]
fn pending_login_survives_a_round_trip_through_json() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    let (url, pending) = provider.begin(now());
    let stored = serde_json::to_string(&pending).unwrap();
    let callback = issuer.authorize(&url, "subject-1", |_| {});
    let restored: Pending = serde_json::from_str(&stored).unwrap();
    assert!(!format!("{restored:?}").contains("pkce"));
    provider
        .finish(restored, &callback, now(), &http(&issuer))
        .unwrap();
}

#[test]
fn a_redirect_uri_that_is_no_url_and_a_missing_token_endpoint_are_config_errors() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    assert!(matches!(
        Provider::new(issuer.metadata(), CLIENT_ID, None, "not a url"),
        Err(Error::Config(_))
    ));

    let metadata = issuer.metadata().set_token_endpoint(None);
    let provider = Provider::new(metadata, CLIENT_ID, None, REDIRECT).unwrap();
    let (url, pending) = provider.begin(now());
    let callback = issuer.authorize(&url, "subject-1", |_| {});
    let result = provider.finish(pending, &callback, now(), &http(&issuer));
    assert!(matches!(result, Err(Error::Config(_))), "{result:?}");
}

#[test]
fn token_response_without_id_token_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    let (url, pending) = provider.begin(now());
    let callback = issuer.authorize(&url, "subject-1", |_| {});
    let no_id_token = |_: Request<Vec<u8>>| -> Result<Response<Vec<u8>>, io::Error> {
        let body = json!({ "access_token": "access", "token_type": "Bearer" }).to_string();
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(body.into_bytes())
            .unwrap())
    };
    let result = provider.finish(pending, &callback, now(), &no_id_token);
    assert_eq!(result, Err(Error::NoIdToken));
}

#[test]
fn empty_or_overlong_sub_is_refused() {
    let issuer = Issuer::new(ISS_A, Key::es256(7));
    let provider = issuer.provider();
    for sub in [String::new(), "x".repeat(MAX_SUB_LEN + 1)] {
        let result = sign_in(&issuer, &provider, |s| s.sub = sub);
        assert_eq!(result, Err(Error::BadIdentity));
    }
}
