# User stories: auth

Reviewed against the code on 2027-01-01.

One entry per goal an app developer reaches with `auth`, the Given/When/Then lines that confirm it, and the test that
proves it. The rows follow [use-cases.md](use-cases.md) (same numbers). Status: `built` (every line names a test that
exists in `tests/`), `partial` (a line is proved only by a unit test inside `src/`, which `dossier check` does not
read), `planned`, `gap`.

## Index

| Id    | Goal                                                    | Actor             | Status  |
| ----- | ------------------------------------------------------- | ----------------- | ------- |
| US-1  | hash a password and verify it at login                  | Rust app developer | built   |
| US-2  | answer an unknown user in the same time                 | Rust app developer | built   |
| US-3  | apply the password length policy                        | Rust app developer | built   |
| US-4  | enrol and check a TOTP second factor                    | Rust app developer | built   |
| US-5  | register and use a security key or passkey              | Rust app developer | built   |
| US-6  | decide the second-factor step after the password        | Rust app developer | built   |
| US-7  | refuse to remove the last primary factor                | Rust app developer | built   |
| US-8  | give and spend recovery codes                           | Rust app developer | built   |
| US-9  | issue opaque tokens and store only their digest         | Rust app developer | built   |
| US-10 | throttle login attempts and lock an account             | Rust app developer | built   |
| US-11 | keep a pending login between the two steps              | Rust app developer | built   |
| US-12 | encrypt a TOTP seed at rest                             | Rust app developer | built   |
| US-13 | ask for a fresh proof before a sensitive action         | Rust app developer | built   |
| US-14 | check the settings at startup                           | Rust app developer | partial |
| US-15 | normalise an e-mail address at the edge                 | Rust app developer | built   |
| US-16 | send a one-time e-mail link for one purpose             | Rust app developer | built   |
| US-17 | sign a user in through an OIDC provider                 | Rust app developer | built   |
| US-18 | alert on a sign-in from a new browser                   | Rust app developer | built   |
| US-19 | go from a typed password to a full session              | Rust app developer | built   |
| US-20 | end a signed-in session                                 | Rust app developer | built   |
| US-21 | keep an uploaded file encrypted in the database         | Rust app developer | built   |

## US-1: hash a password and verify it at login

```yaml
schema: 1
id: US-1
actor: Rust app developer
goal: hash a password and verify it at login
why: so that a stolen database does not give passwords, and parameters can rise later
status: built
accept:
  - gwt: Given a new password, when it is hashed, then the hash is Argon2id at the OWASP floor with a fresh salt.
    test: default_hash_is_argon2id_at_the_owasp_floor
  - gwt: Given a hash with older parameters, when the right password is verified, then it matches and asks for a rehash.
    test: a_hash_with_other_parameters_still_verifies_and_is_flagged_for_rehash
proof:
  cmd: cargo test --all-features --test practices
```

## US-2: answer an unknown user in the same time

```yaml
schema: 1
id: US-2
actor: Rust app developer
goal: answer an unknown user in the same time
why: so that the login answer does not tell whether the account exists
status: built
accept:
  - gwt: Given a login for an unknown user, when the app calls the dummy verify, then a full verification runs.
    test: unknown_users_burn_a_verification
proof:
  cmd: cargo test --all-features --test practices
```

## US-3: apply the password length policy

```yaml
schema: 1
id: US-3
actor: Rust app developer
goal: apply the password length policy
why: so that the policy matches NIST and OWASP without a cap that breaks passphrases
status: built
accept:
  - gwt: Given a password shorter than 12 characters or a long passphrase, when the policy checks it, then the short one is refused and the long one accepted.
    test: policy_follows_nist
  - gwt: Given a long password, when it is hashed and verified, then it is never truncated.
    test: a_long_password_is_never_truncated
proof:
  cmd: cargo test --all-features --test practices
```

## US-4: enrol and check a TOTP second factor

```yaml
schema: 1
id: US-4
actor: Rust app developer
goal: enrol and check a TOTP second factor
why: so that an authenticator app works as a second factor and a seen code cannot be replayed
status: built
accept:
  - gwt: Given the RFC 6238 test vectors, when codes are computed, then they match.
    test: totp_matches_the_rfc_6238_vectors
  - gwt: Given a code that was accepted, when it is sent again, then it is refused.
    test: totp_code_is_accepted_once
  - gwt: Given an enrolment, when the otpauth URL and QR code are made, then they carry the parameters.
    test: otpauth_url_carries_the_parameters
proof:
  cmd: cargo test --all-features --test practices
```

## US-5: register and use a security key or passkey

```yaml
schema: 1
id: US-5
actor: Rust app developer
goal: register and use a security key or passkey
why: so that the user signs in with WebAuthn, with origin, RP id and counter checked
status: built
accept:
  - gwt: Given a software authenticator, when it registers and then logs in, then both ceremonies succeed.
    test: register_then_log_in
  - gwt: Given an assertion from another origin, when it is checked, then it is refused.
    test: another_origin_is_refused
  - gwt: Given a counter that does not grow, when the login is checked, then it is refused.
    test: a_counter_that_does_not_grow_is_refused
proof:
  cmd: cargo test --all-features --test webauthn
```

## US-6: decide the second-factor step after the password

```yaml
schema: 1
id: US-6
actor: Rust app developer
goal: decide the second-factor step after the password
why: so that one policy (off, optional, required with a grace period) covers TOTP, keys and recovery codes
status: built
accept:
  - gwt: Given every policy and factor set, when the decision is made, then it matches the decision table.
    test: decide_matrix
  - gwt: Given a user with only recovery codes, when the decision is made, then codes are offered only after a primary factor.
    test: recovery_codes_are_offered_only_after_a_primary_factor
proof:
  cmd: cargo test --all-features --test second_factor_model --test practices
```

## US-7: refuse to remove the last primary factor

```yaml
schema: 1
id: US-7
actor: Rust app developer
goal: refuse to remove the last primary factor
why: so that a required second factor cannot be switched off by accident
status: built
accept:
  - gwt: Given a required policy and one primary factor, when its removal is asked, then it is refused.
    test: the_last_primary_factor_cannot_be_removed_under_required
  - gwt: Given any short sequence of removals under required, when it is applied, then a primary factor remains.
    test: no_sequence_removes_the_last_primary_factor_under_required
proof:
  cmd: cargo test --all-features --test practices --test second_factor_model
```

## US-8: give and spend recovery codes

```yaml
schema: 1
id: US-8
actor: Rust app developer
goal: give and spend recovery codes
why: so that a locked-out user gets back in, and a stolen database does not give the codes
status: built
accept:
  - gwt: Given a new set, when ten codes are made, then they are distinct and of the expected shape.
    test: ten_distinct_codes_of_the_expected_shape
  - gwt: Given a stored digest, when the code is typed with other case or spaces, then it still matches the keyed digest.
    test: recovery_digest_is_keyed_and_lenient_about_typing
proof:
  cmd: cargo test --all-features --test practices
```

## US-9: issue opaque tokens and store only their digest

```yaml
schema: 1
id: US-9
actor: Rust app developer
goal: issue opaque tokens and store only their digest
why: so that a leaked database or memory dump holds no usable token
status: built
accept:
  - gwt: Given a new token, when it is issued, then it is 256-bit hex, unique and redacted in Debug.
    test: tokens_are_256_bit_hex_unique_and_redacted
  - gwt: Given a token, when it is stored, then only its digest is kept and it differs from the token.
    test: only_the_digest_is_stored_and_it_is_not_the_token
proof:
  cmd: cargo test --all-features --test practices
```

## US-10: throttle login attempts and lock an account

```yaml
schema: 1
id: US-10
actor: Rust app developer
goal: throttle login attempts and lock an account
why: so that guessing is slow and the client gets a Retry-After
status: built
accept:
  - gwt: Given a client over its limit, when it tries again, then it is refused with a retry-after and other keys are not touched.
    test: throttle_refuses_with_a_retry_after_and_keys_are_independent
  - gwt: Given five failures, when the next attempt comes within fifteen minutes, then the account is locked.
    test: lockout_defaults_to_five_failures_for_fifteen_minutes
proof:
  cmd: cargo test --all-features --test practices
```

## US-11: keep a pending login between the two steps

```yaml
schema: 1
id: US-11
actor: Rust app developer
goal: keep a pending login between the two steps
why: so that the second step is single use and short lived
status: built
accept:
  - gwt: Given a pending login, when it is used, expires or gets five wrong codes, then it is gone.
    test: pending_login_is_single_use_expires_and_drops_after_five_wrong_codes
proof:
  cmd: cargo test --all-features --test practices
```

## US-12: encrypt a TOTP seed at rest

```yaml
schema: 1
id: US-12
actor: Rust app developer
goal: encrypt a TOTP seed at rest
why: so that a leaked database alone gives no secret, and a ciphertext moved to another row fails
status: built
accept:
  - gwt: Given a sealed secret, when it is opened with the right key, label and row data, then it round trips.
    test: a_sealed_secret_round_trips
  - gwt: Given a sealed secret, when it is opened with another row's data, then it fails.
    test: the_wrong_aad_fails
  - gwt: Given a key file open to group or others, when it is loaded, then it is refused.
    test: a_key_file_open_to_group_or_others_is_refused
proof:
  cmd: cargo test --all-features --test practices
```

## US-13: ask for a fresh proof before a sensitive action

```yaml
schema: 1
id: US-13
actor: Rust app developer
goal: ask for a fresh proof before a sensitive action
why: so that changing a password or a factor needs a fresh password, code or passkey
status: built
accept:
  - gwt: Given a password step-up, when each input of the table is checked, then the grant matches the table.
    test: step_up_password_table
  - gwt: Given a grant, when its age passes the lifetime, then it no longer counts as fresh.
    test: grant_freshness_table_for_several_lifetimes
  - gwt: Given an e-mail link, when it is offered as a step-up proof, then it never satisfies it.
    test: a_link_never_satisfies_a_step_up
proof:
  cmd: cargo test --all-features --test policy_tables --test practices
```

## US-14: check the settings at startup

```yaml
schema: 1
id: US-14
actor: Rust app developer
goal: check the settings at startup
why: so that a wrong RP id or a missing key shows in one log line, not when a user first enrols
status: partial
accept:
  - gwt: Given a good WebAuthn setup, when readiness is checked, then it is ready.
    test: a_good_setup_is_ready
  - gwt: Given an RP id that only looks like a parent domain, when readiness is checked, then the problem is named.
    test: a_lookalike_suffix_is_not_a_parent_domain
proof:
  cmd: cargo test --all-features --lib readiness
```

## US-15: normalise an e-mail address at the edge

```yaml
schema: 1
id: US-15
actor: Rust app developer
goal: normalise an e-mail address at the edge
why: so that an address and its punycode form are one account, and a malformed address is refused
status: built
accept:
  - gwt: Given an address with spaces and capitals, when it is normalised, then it is trimmed, the domain lower-cased and the local part kept.
    test: an_address_is_trimmed_and_lower_cased_and_the_local_part_is_kept
  - gwt: Given a non-ASCII domain, when it is normalised, then the domain becomes punycode.
    test: a_non_ascii_domain_becomes_punycode
  - gwt: Given a malformed address, when it is normalised, then it is refused.
    test: bad_shapes_are_refused
proof:
  cmd: cargo test --all-features --test practices
```

## US-16: send a one-time e-mail link for one purpose

```yaml
schema: 1
id: US-16
actor: Rust app developer
goal: send a one-time e-mail link for one purpose
why: so that a link for one purpose fails for another and a sign-in link works only in the browser that asked
status: built
accept:
  - gwt: Given a link for one purpose, when it is checked for another, then it is refused.
    test: a_link_for_one_purpose_is_refused_for_every_other
  - gwt: Given a sign-in link opened in another browser, when it is checked, then the asking browser's binding is required.
    test: a_sign_in_link_requires_the_asking_browsers_binding
  - gwt: Given a sign-in link that passed, when the login is decided, then the second factor is still asked.
    test: a_sign_in_link_is_a_first_factor_and_the_second_factor_is_still_decided
proof:
  cmd: cargo test --all-features --test practices
```

## US-17: sign a user in through an OIDC provider

```yaml
schema: 1
id: US-17
actor: Rust app developer
goal: sign a user in through an OIDC provider
why: so that the provider user is (iss, sub), an existing address is never linked silently, and the last way in stays
status: built
accept:
  - gwt: Given an unknown provider identity with an address that has an account, when it signs in, then it is not linked to that account.
    test: an_unknown_identity_never_links_to_the_account_with_its_address
  - gwt: Given a user whose only way in is a provider, when unlinking is asked, then it is refused.
    test: the_last_way_in_is_never_unlinked
  - gwt: Given a provider that reports MFA, when the login is decided, then it counts only from a trusted issuer and when fresh.
    test: provider_mfa_counts_only_when_trusted_and_fresh
proof:
  cmd: cargo test --all-features --test practices
```

## US-18: alert on a sign-in from a new browser

```yaml
schema: 1
id: US-18
actor: Rust app developer
goal: alert on a sign-in from a new browser
why: so that a successful sign-in from a new browser alerts, a failed one never does, and "this was not me" ends every session
status: built
accept:
  - gwt: Given a successful sign-in from a new or cookie-less browser, when the device is classified, then an alert is due.
    test: a_successful_sign_in_from_a_new_or_cookie_less_browser_alerts
  - gwt: Given a failed sign-in, when the device is classified, then no alert is sent.
    test: a_failed_sign_in_never_alerts
  - gwt: Given a "this was not me" link, when it is used, then it ends every session once.
    test: this_was_not_me_is_a_single_use_link_that_ends_every_session
proof:
  cmd: cargo test --all-features --test practices
```

## US-19: go from a typed password to a full session

```yaml
schema: 1
id: US-19
actor: Rust app developer
goal: go from a typed password to a full session
why: so that the app does not write the sign-in state machine, and a stranger cannot lock the account
status: built
accept:
  - gwt: Given a wrong, unknown, over-long or passwordless login, when the password step runs, then the answers are alike.
    test: unknown_wrong_long_and_passwordless_accounts_answer_alike
  - gwt: Given a third party who keeps failing, when the user signs in, then the user is not locked out.
    test: a_third_party_cannot_lock_the_user_out
  - gwt: Given a half signed-in session of an account with a factor, when a factor change is asked, then it is refused.
    test: a_pending_session_never_changes_factors_when_one_exists
proof:
  cmd: cargo test --all-features --test sign_in
```

## US-20: end a signed-in session

```yaml
schema: 1
id: US-20
actor: Rust app developer
goal: end a signed-in session after a pause and after an absolute time, and delete the expired rows
why: so that a forgotten or stolen session stops working, however busy it is kept
status: built
accept:
  - gwt: Given a session with no request for the idle timeout, when it is checked, then it is expired.
    test: an_idle_session_ends
  - gwt: Given a busy session, when its lifetime ends, then it is expired and the cleanup bounds select it.
    test: activity_does_not_extend_a_session_past_its_lifetime
proof:
  cmd: cargo test --all-features --test practices
```

## US-21: keep an uploaded file encrypted in the database

```yaml
schema: 1
id: US-21
actor: Rust app developer
goal: keep an uploaded file encrypted in the database
why: so that a dump alone shows nothing and a row moved elsewhere does not open
status: built
accept:
  - gwt: Given a file, when it is sealed and opened, then it round trips and the stored value shows nothing of it.
    test: what_is_sealed_opens_again_and_shows_nothing_of_itself
  - gwt: Given a sealed file, when it is opened with another key, label or context, then it does not open.
    test: another_master_label_or_context_does_not_open
proof:
  cmd: cargo test --all-features --test sealed
```

## Retired

None.
