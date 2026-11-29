//! Property tests for the parsers of client-supplied text: none panics on arbitrary input, and every
//! parse/render pair round-trips. Dependency-free: a seeded xorshift generator (reproducible; a failing
//! case names its seed and input). Moving to `proptest` (with shrinking) is a dependency decision, see
//! `docs/backlog/B-261110-proptest-for-property-tests.md`.

use auth::password::pwned;
use auth::secret::Key;
use auth::{device, email, email_link, recovery, token, totp};

/// Cases per property.
const CASES: u64 = 2_000;

/// Deterministic xorshift64* generator.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A string of up to `max` chars drawn from ASCII, separators, controls and non-ASCII characters.
    fn text(&mut self, max: usize) -> String {
        const POOL: &[char] = &[
            'a', 'f', 'g', 'Z', '0', '9', '@', '.', '-', ' ', '\t', '\n', '\0', '<', '"', ',', 'é',
            'ß', 'я', '€', '\u{202e}', '😀', 'İ',
        ];
        let len = usize::try_from(self.next() % (max as u64 + 1)).expect("fits");
        (0..len)
            .map(|_| POOL[usize::try_from(self.next() % POOL.len() as u64).expect("fits")])
            .collect()
    }
}

fn each_case(property: impl Fn(u64, &mut Rng)) {
    for seed in 1..=CASES {
        property(seed, &mut Rng::new(seed));
    }
}

#[test]
fn token_parse_never_panics_and_accepts_only_its_own_shape() {
    each_case(|seed, rng| {
        let input = rng.text(100);
        let parsed = token::Token::parse(&input);
        let digest = token::digest_of_received(&input);
        assert_eq!(parsed.is_some(), digest.is_some(), "seed {seed}: {input:?}");
        if let Some(t) = parsed {
            assert_eq!(t.expose(), input, "seed {seed}");
        }
    });
}

#[test]
fn token_round_trips_and_digest_is_stable() {
    for _ in 0..200 {
        let t = token::Token::generate();
        let back = token::Token::parse(t.expose()).expect("own token parses");
        assert_eq!(back.expose(), t.expose());
        assert_eq!(token::digest_of_received(t.expose()), Some(t.digest()));
    }
}

#[test]
fn token_rejects_every_out_of_alphabet_character() {
    let t = token::Token::generate();
    for i in 0..token::TOKEN_LEN {
        let mut text = t.expose().to_owned();
        text.replace_range(i..=i, "G");
        assert!(token::Token::parse(&text).is_none(), "position {i}");
    }
}

#[test]
fn email_normalize_never_panics_and_is_idempotent() {
    each_case(|seed, rng| {
        let input = rng.text(40);
        if let Ok(once) = email::normalize(&input) {
            assert_eq!(
                email::normalize(&once).as_deref(),
                Ok(once.as_str()),
                "seed {seed}: {input:?}"
            );
            assert_eq!(once.matches('@').count(), 1, "seed {seed}: {input:?}");
        }
    });
}

#[test]
fn code_normalizers_never_panic_and_are_idempotent() {
    each_case(|seed, rng| {
        let input = rng.text(60);
        let digits = totp::normalize_code(&input);
        assert!(digits.chars().all(|c| c.is_ascii_digit()), "seed {seed}");
        assert_eq!(totp::normalize_code(&digits), digits, "seed {seed}");
        let canon = recovery::normalize(&input);
        assert!(
            canon
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()),
            "seed {seed}"
        );
        assert_eq!(recovery::normalize(&canon), canon, "seed {seed}");
    });
}

#[test]
fn recovery_codes_round_trip_through_digest() {
    let key = [7_u8; 32];
    let codes = recovery::Codes::generate();
    for code in codes.codes() {
        let stored = recovery::digest(&key, code);
        assert!(recovery::matches(&key, code, &stored));
        assert!(recovery::matches(
            &key,
            &code.to_uppercase().replace('-', " "),
            &stored
        ));
    }
}

#[test]
fn key_hex_parse_never_panics_and_round_trips() {
    each_case(|seed, rng| {
        let input = rng.text(80);
        if let Ok(key) = Key::from_hex(&input) {
            assert_eq!(key.to_hex(), input.trim().to_lowercase(), "seed {seed}");
        }
    });
    for _ in 0..200 {
        let key = Key::generate();
        let back = Key::from_hex(&key.to_hex()).expect("own hex parses");
        assert_eq!(back.to_hex(), key.to_hex());
    }
}

#[test]
fn pwned_count_never_panics_and_finds_its_own_line_among_noise() {
    let query = pwned::Query::new("password");
    let own = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:17";
    each_case(|seed, rng| {
        let noise = format!("{}:{}\n{}", rng.text(40), rng.text(8), rng.text(60));
        let _ = pwned::count(&query, &noise);
        let with_own = format!("{noise}\n{own}\r\n{}", rng.text(40));
        assert!(
            pwned::count(&query, &with_own).is_some(),
            "seed {seed}: {with_own:?}"
        );
    });
}

#[test]
fn email_link_check_never_panics_on_any_received_text_and_accepts_its_own() {
    use email_link::{Outcome, Purpose, Received, check, issue};
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid");
    let issued = issue(Purpose::SignIn, now);
    let binding = issued.binding.as_ref().map(token::Token::expose);
    each_case(|seed, rng| {
        let (text, other) = (rng.text(80), rng.text(80));
        for received in [
            Received::Link {
                purpose: Purpose::SignIn,
                token: &text,
                binding: Some(&other),
            },
            Received::Link {
                purpose: Purpose::SignIn,
                token: issued.token.expose(),
                binding: Some(&text),
            },
            Received::Code {
                purpose: Purpose::SignIn,
                binding,
                code: &text,
            },
            Received::Code {
                purpose: Purpose::SignIn,
                binding: Some(&text),
                code: &other,
            },
        ] {
            assert!(
                matches!(check(&issued.stored, &received, now), Outcome::Refused(_)),
                "seed {seed}: {received:?}"
            );
        }
    });
    // Round trip: the own code, with the separators a user types, is accepted.
    let code = issued.code.as_ref().expect("sign-in code").expose();
    let spaced = format!(" {}-{} ", &code[..4], &code[4..]);
    for typed in [code, spaced.as_str()] {
        let received = Received::Code {
            purpose: Purpose::SignIn,
            binding,
            code: typed,
        };
        assert!(
            matches!(check(&issued.stored, &received, now), Outcome::Accepted(_)),
            "{typed}"
        );
    }
}

#[test]
fn device_classify_never_panics_on_any_cookie_and_knows_its_own() {
    let now = time::OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid");
    let issued = device::issue(now);
    let rows = [issued.known.clone()];
    each_case(|seed, rng| {
        let text = rng.text(80);
        assert_ne!(
            device::classify(&rows, Some(&text), now),
            device::Seen::Known,
            "seed {seed}: {text:?}"
        );
    });
    // Round trip: the own cookie is known.
    assert_eq!(
        device::classify(&rows, Some(issued.cookie.expose()), now),
        device::Seen::Known
    );
}

#[test]
fn totp_check_never_panics_on_arbitrary_codes_and_accepts_its_own() {
    let secret = totp::Secret::generate();
    each_case(|seed, rng| {
        let input = rng.text(12);
        let _ = secret.check(&input, 1_700_000_000 + seed);
    });
    for step in 0..200_u64 {
        let at = 1_700_000_000 + step * 30;
        assert!(
            secret.check(&secret.code_at(at), at).is_some(),
            "step {step}"
        );
    }
}

#[test]
fn link_url_never_panics_and_keeps_the_token_in_the_fragment_only() {
    let token = token::Token::generate();
    each_case(|seed, rng| {
        let base = format!("https://{}", rng.text(30));
        let route = rng.text(30);
        if let Ok(link) = auth::mail::LinkUrl::new(&base, &route, &token) {
            let text = link.expose();
            let (target, fragment) = text.split_once('#').expect("a fragment");
            assert!(
                !target.contains(token.expose()),
                "seed {seed}: {base:?} {route:?}"
            );
            assert_eq!(fragment, format!("token={}", token.expose()), "seed {seed}");
        }
    });
}
