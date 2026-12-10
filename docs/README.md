# Docs

| Where | What |
| --- | --- |
| [use-cases.md](use-cases.md) | what the library is for, one row per login step, and what is out of scope |
| [backlog/](backlog/README.md) | open work, one file per item (`just docs-backlog`) |
| [CHORES.md](CHORES.md) | recurring work: git cleanup, backlog review, upgrades (`just docs-chores`) |
| [runbook.md](runbook.md) | how to run, check and restart a service (stub) |
| [incidents/](incidents/README.md) | post-incident notes |
| [changelog/](changelog/README.md) | what landed, one file per landed branch |
| [decisions/](decisions/README.md) | decisions and their reasons |
| [design/](design/login-methods.md) | design notes before a decision: [login methods](design/login-methods.md) (guest sessions, e-mail links, OIDC, next improvements), [e-mail sending](design/email-sending.md) (providers, domain records, the mail crate and `auth::mail`), [roles, session scope and QR sign-in](design/session-scope-qr-and-roles.md) (what a shared role evaluator owns, policy caps and raising, cross-device passkeys against an own QR flow) |
| Maintainer questions | GitHub issues with the label `maintainer-question` (`just docs-questions`) |
| Manual actions | GitHub issues with the label `manual-action` (`just docs-actions`) |

General practices live in HQ: [evocaslab/hq `practices/`](https://github.com/evocaslab/hq/tree/main/practices),
page [docs-backlog-changelog](https://github.com/evocaslab/hq/blob/main/practices/docs-backlog-changelog.md).
