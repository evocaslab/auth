# claude/step-up-prompt-login

- `oidc`: a step-up sends `prompt=login` next to `max_age=0`; `Provider::step_up_prompt_login(false)` drops it
  (HQ B-261227-auth-step-up-prompt-login). Tests in `tests/oidc.rs`.
