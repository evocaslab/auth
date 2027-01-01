# Docs

| Where | What |
| --- | --- |
| [usage.md](usage.md) | every module, the cargo features, the second-factor example, upgrading |
| [needs.md](needs.md) | what to install to work on it, generated from `needs.yaml` |
| [use-cases.md](use-cases.md) | what the library is for, one row per login step, and what is out of scope |
| [sign-in-with-your-phone.md](sign-in-with-your-phone.md) | "sign in with your phone" (WebAuthn hybrid): what the site, phone and computer need, and what to offer a phone with no passkey |
| [backlog/](backlog/README.md) | where to report a bug or ask for a feature |
| [CHORES.md](CHORES.md) | recurring work: git cleanup, backlog review, upgrades (`just docs-chores`) |
| [runbook.md](runbook.md) | how to run, check and restart a service (stub) |
| [incidents/](incidents/README.md) | post-incident notes |
| [changelog/](changelog/README.md) | what landed, one file per landed branch |
| [decisions/](decisions/README.md) | decisions and their reasons |
| [design/](design/login-methods.md) | design notes before a decision: [login methods](design/login-methods.md) (guest sessions, e-mail links, OIDC, next improvements), [e-mail sending](design/email-sending.md) (providers, domain records, the mail crate and `auth::mail`), [roles, session scope and QR sign-in](design/session-scope-qr-and-roles.md) (what a shared role evaluator owns, policy caps and raising, cross-device passkeys against an own QR flow), [company SSO and risk step-up](design/company-sso-and-risk-step-up.md) (SAML brokered to OIDC, risk signals that only raise the demand, gaps in the new-device alert) |
| Maintainer questions | GitHub issues with the label `maintainer-question` (`just docs-questions`) |
| Manual actions | GitHub issues with the label `manual-action` (`just docs-actions`) |
