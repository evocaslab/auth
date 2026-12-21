# Contributing

auth is a small hobby project: there is no SLA or support contract, and a first answer to an issue or pull request is
meant to come within a week.

```bash
just q-check   # the prek hooks on all files; CI runs the same ones
```

Keep a change small and focused, with a test for new behaviour. Every commit of an outside contribution carries a
`Signed-off-by` line (`git commit --signoff`): with it you certify the [DCO](https://developercertificate.org/). Say in
the pull request if an AI tool wrote part of the change; you must understand and be able to explain all of it. A
vulnerability goes through [SECURITY.md](SECURITY.md), not an issue.
