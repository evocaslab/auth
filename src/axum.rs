//! axum 0.8 glue (feature `axum`): the generic part of a cookie-session login in an axum app.
//!
//! The library knows nothing about the app's database or session type. The app implements
//! [`SessionAuthority`] (cookie name, idle timeout, "cookie value to session") and gets:
//!
//! - [`resolve_session`]: the session of a request, cached in the request extensions; the app's own
//!   `CurrentUser` extractor is ten lines around it (a foreign trait cannot be implemented for a
//!   foreign type here, so the extractor types stay in the app).
//! - [`ensure_stepped_up`]: `403` unless the session passed the step-up check; for the app's
//!   `StepUp` extractor.
//! - [`require_auth`]: a middleware for `from_fn_with_state(authority, require_auth::<A>)`: `401`
//!   without a live session, the session in the request extensions, and a sliding cookie refresh.
//! - [`session_cookie`] and [`clear_session_cookie`] after login and logout.
//!
//! The cookie is `HttpOnly; Secure; SameSite=Strict` with the path the authority names and a
//! `Max-Age`. API fact: `axum_extra::extract::cookie` re-exports the `cookie` crate's `Cookie`,
//! whose `max_age` takes a `time::Duration`.

use std::future::Future;

use ::axum::extract::{Request, State};
use ::axum::http::StatusCode;
use ::axum::http::header::SET_COOKIE;
use ::axum::http::request::Parts;
use ::axum::middleware::Next;
use ::axum::response::{IntoResponse, Response};
use ::axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};

/// Why an extractor refused the request. The app maps it onto its own error body if it wants to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRejection {
    /// No live session: `401`.
    Unauthenticated,
    /// Live session, but no fresh second-factor check: `403`.
    StepUpRequired,
    /// The session lookup failed (database): `500`.
    Internal,
}

impl AuthRejection {
    /// HTTP status for this rejection.
    #[must_use]
    pub fn status(self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::StepUpRequired => StatusCode::FORBIDDEN,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Stable error code for the body.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Unauthenticated => "not_authenticated",
            Self::StepUpRequired => "step_up_required",
            Self::Internal => "internal",
        }
    }
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        (self.status(), self.code()).into_response()
    }
}

/// The session lookup failed (not "no such session": that is `Ok(None)`); the request gets `500`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticateError;

impl std::fmt::Display for AuthenticateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("session lookup failed")
    }
}

impl std::error::Error for AuthenticateError {}

/// What the app supplies: how a cookie value becomes a session. Usually a clone of the app's auth
/// service, used as the middleware state.
pub trait SessionAuthority: Clone + Send + Sync + 'static {
    /// The app's session (user id, step-up flag, ...); cached in the request extensions.
    ///
    /// The cache is keyed by the authority type, so two authorities may share a session type. Two
    /// instances of one type share the cache: when they back different session stores, give each its
    /// own type (a newtype).
    type Session: Clone + Send + Sync + 'static;

    /// Name of the session cookie.
    const COOKIE_NAME: &'static str;
    /// `Path` of the session cookie, usually `/`.
    const COOKIE_PATH: &'static str;

    /// Idle timeout: the `Max-Age` of the refreshed cookie.
    fn idle_timeout(&self) -> time::Duration;

    /// Look the cookie value up: `Ok(None)` for an unknown or expired session.
    ///
    /// # Errors
    ///
    /// [`AuthenticateError`] when the lookup itself failed.
    fn authenticate(
        &self,
        cookie_value: &str,
    ) -> impl Future<Output = Result<Option<Self::Session>, AuthenticateError>> + Send;

    /// Whether the session has a fresh second-factor check (the step-up window).
    fn stepped_up(session: &Self::Session) -> bool;
}

/// The cache entry in the request extensions, keyed by the authority: one authority's session never
/// passes for another's, even when both use one session type.
#[derive(Clone)]
struct Resolved<A: SessionAuthority>(A::Session);

/// Resolve the session cookie of a request against the authority; cached per authority type in the
/// request extensions. Only [`require_auth`] puts the bare [`SessionAuthority::Session`] there.
///
/// # Errors
///
/// [`AuthRejection::Unauthenticated`] without a cookie or a live session,
/// [`AuthRejection::Internal`] when the lookup failed.
pub async fn resolve_session<A: SessionAuthority>(
    parts: &mut Parts,
    authority: &A,
) -> Result<A::Session, AuthRejection> {
    if let Some(Resolved(cached)) = parts.extensions.get::<Resolved<A>>() {
        return Ok(cached.clone());
    }
    let jar = CookieJar::from_headers(&parts.headers);
    let Some(cookie) = jar.get(A::COOKIE_NAME) else {
        return Err(AuthRejection::Unauthenticated);
    };
    let session = authority
        .authenticate(cookie.value())
        .await
        .map_err(|_| AuthRejection::Internal)?
        .ok_or(AuthRejection::Unauthenticated)?;
    parts.extensions.insert(Resolved::<A>(session.clone()));
    Ok(session)
}

/// `403` unless the session has a fresh second-factor check.
///
/// # Errors
///
/// [`AuthRejection::StepUpRequired`].
pub fn ensure_stepped_up<A: SessionAuthority>(session: &A::Session) -> Result<(), AuthRejection> {
    if A::stepped_up(session) {
        Ok(())
    } else {
        Err(AuthRejection::StepUpRequired)
    }
}

/// Middleware for `axum::middleware::from_fn_with_state(authority, require_auth::<A>)`: `401`
/// without a live session; otherwise the session goes into the request extensions and the cookie
/// slides.
pub async fn require_auth<A: SessionAuthority>(
    State(authority): State<A>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    match resolve_session(&mut parts, &authority).await {
        Ok(session) => {
            // For the handlers behind this gate (`Extension<A::Session>`).
            parts.extensions.insert(session);
            let value = CookieJar::from_headers(&parts.headers)
                .get(A::COOKIE_NAME)
                .map(|c| c.value().to_owned());
            let mut response = next.run(Request::from_parts(parts, body)).await;
            // The session slides on every request, so the cookie does too; a handler that set or cleared
            // it (login, logout, password change) keeps its own.
            if let Some(value) = value
                && !sets_session_cookie::<A>(&response)
                // Percent-encoded, because `CookieJar` decodes what comes back.
                && let Ok(header) = session_cookie::<A>(&value, authority.idle_timeout())
                    .encoded()
                    .to_string()
                    .parse()
            {
                response.headers_mut().append(SET_COOKIE, header);
            }
            response
        }
        Err(rejection) => rejection.into_response(),
    }
}

/// Whether the response already carries a `Set-Cookie` for the session cookie.
fn sets_session_cookie<A: SessionAuthority>(response: &Response) -> bool {
    response.headers().get_all(SET_COOKIE).iter().any(|v| {
        // The name as the next request's `CookieJar` would read it; a value that does not decode
        // still names its cookie.
        v.to_str().is_ok_and(|s| {
            Cookie::parse_encoded(s)
                .or_else(|_| Cookie::parse(s))
                .is_ok_and(|c| c.name() == A::COOKIE_NAME)
        })
    })
}

/// The session cookie: `HttpOnly; Secure; SameSite=Strict`, the authority's path, `Max-Age` =
/// `max_age` (the idle timeout: the browser drops it when the server would too). Used for a fresh
/// login and for the sliding refresh.
#[must_use]
pub fn session_cookie<A: SessionAuthority>(
    token: &str,
    max_age: time::Duration,
) -> Cookie<'static> {
    Cookie::build((A::COOKIE_NAME, token.to_owned()))
        .path(A::COOKIE_PATH)
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .max_age(max_age)
        .build()
}

/// A cookie that removes the session cookie (logout).
#[must_use]
pub fn clear_session_cookie<A: SessionAuthority>() -> Cookie<'static> {
    session_cookie::<A>("", time::Duration::ZERO)
}
