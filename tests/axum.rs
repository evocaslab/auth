//! The `axum` feature against a real router and a tiny fake authority.

use auth::axum::{
    AuthRejection, AuthenticateError, SessionAuthority, clear_session_cookie, ensure_stepped_up,
    require_auth, resolve_session, session_cookie,
};
use axum::body::Body;
use axum::extract::{FromRequestParts, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{Request, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::response::{AppendHeaders, IntoResponse};
use axum::routing::get;
use axum::{Extension, Router};
use http_body_util::BodyExt;
use tower::ServiceExt;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Session {
    user: String,
    stepped_up: bool,
}

#[derive(Clone)]
struct Fake;

impl SessionAuthority for Fake {
    type Session = Session;
    const COOKIE_NAME: &'static str = "sid";
    const COOKIE_PATH: &'static str = "/";

    fn idle_timeout(&self) -> time::Duration {
        time::Duration::minutes(30)
    }

    async fn authenticate(&self, value: &str) -> Result<Option<Session>, AuthenticateError> {
        // A real authority awaits its database here.
        std::future::ready(match value {
            "boom" => Err(AuthenticateError),
            "plain" => Ok(Some(Session {
                user: "ann".into(),
                stepped_up: false,
            })),
            // Needs percent-encoding in a cookie.
            "a;b %20é" => Ok(Some(Session {
                user: "ann".into(),
                stepped_up: false,
            })),
            "fresh" => Ok(Some(Session {
                user: "ann".into(),
                stepped_up: true,
            })),
            _ => Ok(None),
        })
        .await
    }

    fn stepped_up(session: &Session) -> bool {
        session.stepped_up
    }
}

/// The app-side extractors the docs promise are ten lines each.
struct CurrentUser(Session);
struct StepUp(Session);

impl FromRequestParts<Fake> for CurrentUser {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &Fake) -> Result<Self, AuthRejection> {
        resolve_session(parts, state).await.map(Self)
    }
}

impl FromRequestParts<Fake> for StepUp {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &Fake) -> Result<Self, AuthRejection> {
        let session = resolve_session(parts, state).await?;
        ensure_stepped_up::<Fake>(&session)?;
        Ok(Self(session))
    }
}

fn router() -> Router {
    let protected = Router::new()
        .route(
            "/me",
            get(|CurrentUser(s): CurrentUser| async move { s.user }),
        )
        .route("/agents", get(|StepUp(s): StepUp| async move { s.user }))
        .route("/login", get(login))
        .route("/state", get(|State(_): State<Fake>| async { "ok" }))
        .layer(from_fn_with_state(Fake, require_auth::<Fake>));
    Router::new()
        .route(
            "/open",
            get(|CurrentUser(s): CurrentUser| async move { s.user }),
        )
        .merge(protected)
        .with_state(Fake)
}

async fn login() -> impl IntoResponse {
    let cookie = session_cookie::<Fake>("new-token", time::Duration::minutes(30));
    (AppendHeaders([(SET_COOKIE, cookie.to_string())]), "in")
}

async fn call(uri: &str, cookie: Option<&str>) -> (StatusCode, Vec<String>, String) {
    let mut request = Request::builder().uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, cookie);
    }
    let response = router()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let cookies = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("ascii").to_owned())
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (
        status,
        cookies,
        String::from_utf8(body.to_vec()).expect("utf8"),
    )
}

#[tokio::test]
async fn no_cookie_is_401_and_a_live_cookie_is_200() {
    let (status, cookies, body) = call("/me", None).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::UNAUTHORIZED, "not_authenticated")
    );
    assert_eq!(cookies.len(), 0);
    let (status, _, body) = call("/me", Some("sid=plain")).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "ann"));
    let (status, _, _) = call("/me", Some("sid=unknown")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call("/me", Some("other=plain")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn extractor_alone_works_without_the_middleware() {
    let (status, cookies, body) = call("/open", Some("sid=plain")).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "ann"));
    assert!(cookies.is_empty(), "no middleware, no refresh");
}

#[tokio::test]
async fn a_failed_lookup_is_500() {
    let (status, _, body) = call("/me", Some("sid=boom")).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    );
}

#[tokio::test]
async fn step_up_is_403_until_fresh() {
    let (status, _, body) = call("/agents", Some("sid=plain")).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::FORBIDDEN, "step_up_required")
    );
    let (status, _, body) = call("/agents", Some("sid=fresh")).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "ann"));
}

#[tokio::test]
async fn the_middleware_refreshes_the_cookie_once_with_the_attributes() {
    let (status, cookies, _) = call("/me", Some("sid=plain")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cookies.len(), 1);
    let cookie = &cookies[0];
    assert!(cookie.starts_with("sid=plain"), "{cookie}");
    for attribute in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=1800",
    ] {
        assert!(cookie.contains(attribute), "{attribute} in {cookie}");
    }
}

#[tokio::test]
async fn a_handler_that_sets_the_cookie_is_not_refreshed_over() {
    let (status, cookies, _) = call("/login", Some("sid=plain")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].starts_with("sid=new-token"), "{}", cookies[0]);
}

#[tokio::test]
async fn a_refreshed_cookie_reads_back_as_the_same_value() {
    let (status, cookies, _) = call("/me", Some("sid=a%3Bb%20%2520%C3%A9")).await;
    assert_eq!(status, StatusCode::OK);
    let pair = cookies[0].split(';').next().expect("name=value");
    let (status, _, _) = call("/me", Some(pair)).await;
    assert_eq!(status, StatusCode::OK, "{pair}");
}

#[tokio::test]
async fn a_handler_cookie_is_recognised_by_its_parsed_name() {
    for header in ["sid =; Max-Age=0", " sid=; Max-Age=0", "sid=%FF; Max-Age=0"] {
        let app = Router::new()
            .route(
                "/logout",
                get(move || async move { (AppendHeaders([(SET_COOKIE, header)]), "out") }),
            )
            .layer(from_fn_with_state(Fake, require_auth::<Fake>));
        let request = Request::builder()
            .uri("/logout")
            .header(COOKIE, "sid=plain");
        let response = app
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let cookies = response.headers().get_all(SET_COOKIE).iter().count();
        assert_eq!(cookies, 1, "{header:?}");
    }
}

#[tokio::test]
async fn a_rejection_sets_no_cookie() {
    let (status, cookies, _) = call("/state", Some("sid=unknown")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(cookies.len(), 0);
}

/// A second authority with its own cookie and the same session type as [`Fake`].
#[derive(Clone)]
struct Admin;

impl SessionAuthority for Admin {
    type Session = Session;
    const COOKIE_NAME: &'static str = "admin_sid";
    const COOKIE_PATH: &'static str = "/";

    fn idle_timeout(&self) -> time::Duration {
        time::Duration::minutes(5)
    }

    async fn authenticate(&self, value: &str) -> Result<Option<Session>, AuthenticateError> {
        std::future::ready(Ok((value == "root").then(|| Session {
            user: "root".into(),
            stepped_up: true,
        })))
        .await
    }

    fn stepped_up(session: &Session) -> bool {
        session.stepped_up
    }
}

fn parts(cookie: &str) -> Parts {
    Request::builder()
        .header(COOKIE, cookie)
        .body(())
        .expect("request")
        .into_parts()
        .0
}

#[tokio::test]
async fn a_cached_session_does_not_pass_for_another_authority() {
    let mut only_user = parts("sid=plain");
    resolve_session(&mut only_user, &Fake).await.expect("user");
    assert_eq!(
        resolve_session(&mut only_user, &Admin).await,
        Err(AuthRejection::Unauthenticated)
    );

    let mut both = parts("sid=plain; admin_sid=root");
    for _ in 0..2 {
        let user = resolve_session(&mut both, &Fake).await.expect("user");
        let admin = resolve_session(&mut both, &Admin).await.expect("admin");
        assert_eq!((user.user.as_str(), admin.user.as_str()), ("ann", "root"));
    }
}

#[tokio::test]
async fn the_middleware_of_one_authority_does_not_open_another() {
    let app = Router::new()
        .route(
            "/admin",
            get(|request: Request<Body>| async move {
                let mut parts = request.into_parts().0;
                resolve_session(&mut parts, &Admin).await.map(|s| s.user)
            }),
        )
        .route(
            "/who",
            get(|Extension(s): Extension<Session>| async move { s.user }),
        )
        .layer(from_fn_with_state(Fake, require_auth::<Fake>));
    for (uri, expected) in [
        ("/admin", StatusCode::UNAUTHORIZED),
        ("/who", StatusCode::OK),
    ] {
        let request = Request::builder().uri(uri).header(COOKIE, "sid=plain");
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        assert_eq!(response.status(), expected, "{uri}");
    }
}

#[test]
fn the_clear_cookie_expires_at_once() {
    let text = clear_session_cookie::<Fake>().to_string();
    for attribute in [
        "sid=;",
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=0",
    ] {
        assert!(text.contains(attribute), "{attribute} in {text}");
    }
}

#[test]
fn rejections_have_stable_status_and_code() {
    assert_eq!(
        AuthRejection::Unauthenticated.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        AuthRejection::StepUpRequired.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        AuthRejection::Internal.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(AuthRejection::StepUpRequired.code(), "step_up_required");
}
