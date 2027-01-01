# Why auth

A web login with a mandatory second factor needs password hashing, throttling, one-time codes, passkeys, recovery,
session limits and rules for adding and removing factors. Crates for single parts leave the rules between them to each
application. `auth` holds the parts and the rules in one library, and leaves the web framework, the database and the
clock to the application.

## In plain words

Every web app needs a login screen, and it is easy to get the security details wrong—like storing passwords safely,
slowing down guessers, or checking a second step. `auth` gives Rust apps tested building blocks for logins: password
hashing, authenticator codes, recovery codes, passkeys and security keys, session timeouts, and rate limits. It does
not take over your web framework or database; it handles the security math and rules while your app stores the data.
Use it when you are building a Rust web app and want reliable login and second-factor rules without rebuilding them from
scratch.

For example, when someone signs in, your app passes the password attempt to `auth`, which checks it and tells your app
whether to open a session, ask for a second factor like an authenticator code or security key, or block repeated wrong
tries.

## When not to use it

- You want a login server, or a library that creates your tables and serves your routes. `auth` stores nothing.
- You need one part only, such as TOTP codes ([totp-rs](https://github.com/constantoine/totp-rs)) or WebAuthn.
- You need your application to be an OAuth2 or OpenID Connect server. `auth` is a relying party only.
- You need a stable `1.0` API. `auth` is `0.x`, and a minor version may break callers.

## Compared with

Checked on 2026-12-31.

| Alternative | Best at | Pick it instead when |
| --- | --- | --- |
| [Ory Kratos](https://github.com/ory/kratos) | Login, registration, recovery and MFA as a separate server with HTTP APIs, in Go | You want identity outside your application and can run one more service |
| [Better Auth RS](https://github.com/better-auth-rs/better-auth-rs) | Routes, cookies and storage compatible with `better-auth`, with Axum and SeaORM (alpha) | Your client side speaks `better-auth`, or you want the routes and tables written for you |
| [Torii](https://github.com/cmackenzie1/torii-rs) | Passwords, OAuth, passkeys and magic links with SQLite, PostgreSQL or MySQL storage (says it is not production-ready) | You want user tables managed for you and do not need one-time codes |
| [auth-framework](https://github.com/ciresnave/auth-framework) | A large crate and standalone server with MFA, OAuth and roles (release candidate) | You want OAuth server features and many protocols from one place |
| [axum-login](https://github.com/maxcountryman/axum-login) | Sessions, user identification and route guards for Axum | You have your own sign-in rules and need the Axum layer only |
| [webauthn-rs](https://github.com/kanidm/webauthn-rs) | WebAuthn and passkeys for Rust servers | Passkeys and security keys are all you need |

Two parts are why `auth` exists. The sign-in policy is code, not advice: a second factor with a grace period, no account
linking by e-mail, step-up before factor changes, session capabilities that only narrow. And it is pure: no storage, no
framework, `now` is passed in, so each rule it promises has a test. It builds on `webauthn-rs-core` and `openidconnect`
rather than replacing them.

## What stays out

HTTP routes beyond the optional Axum cookie glue, database schemas, mail delivery, outbound HTTP calls, an OAuth2 server,
a user directory and login pages belong to the application or to the tools above.

## Sources

Opened on 2026-12-31:

- The READMEs of [Ory Kratos](https://github.com/ory/kratos),
  [Better Auth RS](https://github.com/better-auth-rs/better-auth-rs), [Torii](https://github.com/cmackenzie1/torii-rs),
  [auth-framework](https://github.com/ciresnave/auth-framework),
  [axum-login](https://github.com/maxcountryman/axum-login) and [webauthn-rs](https://github.com/kanidm/webauthn-rs).
- [totp-rs](https://github.com/constantoine/totp-rs), its repository description.

The alternatives' behaviour is taken from their own descriptions; their code was not reviewed.

The candidates came from web research and from GitHub repository searches for "rust authentication library totp passkeys" and "rust auth
framework second factor" (both searches returned nothing). Only pages that were opened are
listed. Other libraries may exist.
