//! Property tests for the parsers of client-supplied text: none panics on arbitrary input, and every
//! parse/render pair round-trips. Dependency-free: a seeded xorshift generator (reproducible; a failing
//! case names its seed and input). Moving to `proptest` (with shrinking) is a dependency decision, see
//! `docs/backlog/B-261110-proptest-for-property-tests.md`.

use auth::key_ring::KeyRing;
use auth::password::pwned;
use auth::secret::Key;
use auth::session_cap::{Cap, Class};
use auth::{device, email, email_link, recovery, sealed, token, totp};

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
fn sealed_open_never_panics_on_any_stored_bytes_and_a_context_is_never_ambiguous() {
    let master = Key::from_bytes([7; 32]);
    let own = sealed::Context::new(&["app:file:v1", "row-1"]).expect("context");
    let good = sealed::seal(&master, "app:file-key:v1", &own, b"bytes");
    each_case(|seed, rng| {
        let (ids, noise) = ([rng.text(8), rng.text(8)], rng.text(80).into_bytes());
        let row = sealed::Sealed {
            key_id: rng.text(8),
            wrapped_key: if seed % 2 == 0 {
                good.wrapped_key.clone()
            } else {
                noise.clone()
            },
            content: noise,
        };
        assert!(
            sealed::open(&master, "app:file-key:v1", &own, &row).is_err(),
            "seed {seed}"
        );
        let built = sealed::Context::new(&[&ids[0], &ids[1]]);
        let clean = ids.iter().all(|id| !id.is_empty() && !id.contains('|'));
        assert_eq!(built.is_ok(), clean, "seed {seed}: {ids:?}");
    });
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

/// Stored WebAuthn rows are parsed bytes: random ones, and damaged real ones (0.6.0 fixtures).
#[cfg(feature = "webauthn")]
mod webauthn_rows {
    use auth::webauthn::{
        Credential, CredentialStore as _, MemoryStore, RelyingParty, RelyingPartySet, UserHandle,
        upgrade_public_key,
    };
    use time::OffsetDateTime;

    use super::{Rng, each_case};

    const ROWS: &str = include_str!("fixtures/webauthn-0.6.0-rows.txt");

    fn below(rng: &mut Rng, bound: usize) -> usize {
        usize::try_from(rng.next() % u64::try_from(bound.max(1)).expect("fits")).expect("fits")
    }

    fn byte(rng: &mut Rng) -> u8 {
        rng.next().to_le_bytes()[0]
    }

    /// The public key (column 4) of every fixture row.
    fn real_keys() -> Vec<Vec<u8>> {
        ROWS.lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let hex = line.split(' ').nth(4).expect("six fields");
                (0..hex.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex"))
                    .collect()
            })
            .collect()
    }

    /// Random bytes, or a real value truncated, extended or with one byte changed.
    fn damaged(rng: &mut Rng, real: &[u8]) -> Vec<u8> {
        let mut bytes = real.to_vec();
        match below(rng, 4) {
            0 => {
                let len = below(rng, 400);
                bytes = (0..len).map(|_| byte(rng)).collect();
                if let Some(first) = bytes.first_mut() {
                    // Mostly a known tag, so that the body is parsed too.
                    *first &= 0x83;
                }
            }
            1 => bytes.truncate(below(rng, real.len())),
            2 => bytes.push(byte(rng)),
            _ => {
                let at = below(rng, bytes.len());
                if let Some(target) = bytes.get_mut(at) {
                    *target ^= byte(rng);
                }
            }
        }
        bytes
    }

    #[test]
    fn upgrade_public_key_never_panics_and_its_result_is_current() {
        let keys = real_keys();
        assert_eq!(keys.len(), 5);
        each_case(|seed, rng| {
            let pick = below(rng, keys.len());
            let input = damaged(rng, &keys[pick]);
            if let Ok(Some(current)) = upgrade_public_key(&input) {
                assert_eq!(upgrade_public_key(&current), Ok(None), "seed {seed}");
                assert!(matches!(current.first(), Some(0x81..=0x83)), "seed {seed}");
            }
        });
    }

    /// A request's host is client text: it finds only an entry that names exactly it, whatever it holds.
    #[test]
    fn finding_a_party_by_host_never_panics_and_is_exact() {
        const HOSTS: [&str; 2] = ["example.com", "app.example.net"];
        let parties = HOSTS.map(|host| RelyingParty::new(host).expect("valid"));
        let set = RelyingPartySet::new(parties.to_vec(), Some("example.com")).expect("valid");
        each_case(|seed, rng| {
            let noise = rng.text(30);
            let pick = HOSTS[below(rng, HOSTS.len())];
            for input in [
                noise.clone(),
                format!("{noise}{pick}"),
                format!("{pick}{noise}"),
                format!("{pick}:{noise}"),
            ] {
                if let Ok(found) = set.for_host(&input) {
                    let name = input.split(':').next().unwrap_or_default();
                    let name = name.trim_end_matches('.').to_ascii_lowercase();
                    assert_eq!(found.rp_id(), name, "seed {seed}: {input:?}");
                }
            }
        });
    }

    #[test]
    fn a_damaged_row_never_panics_a_ceremony() {
        let keys = real_keys();
        let rp = RelyingParty::new("example.com").expect("valid");
        let user = UserHandle::from_bytes(&[0x11; 64]).expect("64 bytes");
        each_case(|seed, rng| {
            let pick = below(rng, keys.len());
            let credential = Credential {
                id: vec![1; below(rng, 40)],
                user: user.clone(),
                label: rng.text(10),
                transports: byte(rng),
                public_key: damaged(rng, &keys[pick]),
                // Half the cases keep a good state, so that the damaged key is reached.
                state: if rng.next() & 1 == 1 {
                    vec![0, 0, 0, 0, 0, 0, 1]
                } else {
                    damaged(rng, &[0, 0, 0, 0, 0, 0, 1])
                },
                created_at: OffsetDateTime::UNIX_EPOCH,
                last_used_at: None,
                discoverable: rng.next() & 1 == 1,
                rp_id: "example.com".to_owned(),
                aaguid: None,
            };
            let _ = credential.sign_count();
            let _ = (credential.attachment(), credential.transport_hints());
            let mut credentials = MemoryStore::default();
            assert!(credentials.insert(&credential).expect("infallible"));
            let mut ceremonies = MemoryStore::default();
            let Ok(options) = rp.start_authentication(&credentials, &mut ceremonies, &user) else {
                return;
            };
            let response = answer(&options, &credential.id);
            let result = rp.finish_authentication(
                &mut credentials,
                &mut ceremonies,
                &user,
                response.as_bytes(),
                OffsetDateTime::UNIX_EPOCH,
            );
            assert!(result.is_err(), "seed {seed}: unsigned answer accepted");
        });
    }

    /// An answer with the right challenge, origin, RP id and presence flag but no valid signature, so that
    /// the stored key is parsed.
    fn answer(options: &str, id: &[u8]) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use sha2::{Digest as _, Sha256};

        let options: serde_json::Value = serde_json::from_str(options).expect("options");
        let client = serde_json::json!({
            "type": "webauthn.get",
            "challenge": options["challenge"],
            "origin": "https://example.com",
        });
        let mut data = Sha256::digest(b"example.com").to_vec();
        data.extend([0x01, 0xff, 0xff, 0xff, 0xff]);
        let id = B64.encode(id);
        serde_json::json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": B64.encode(client.to_string()),
                "authenticatorData": B64.encode(data),
                "signature": B64.encode([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
            },
        })
        .to_string()
    }
}

#[test]
fn a_key_ring_file_never_panics_and_what_it_accepts_writes_back_unchanged() {
    each_case(|seed, rng| {
        let noise = rng.text(200);
        // One or two good lines around the noise, so that accepted rings are exercised too.
        let good = format!("{:02x}", rng.next() % 256).repeat(32);
        for text in [noise.clone(), good.clone(), format!("{good}\n#{noise}")] {
            if let Ok(ring) = KeyRing::parse(&text) {
                let written = ring.to_file_text();
                let back = KeyRing::parse(&written).expect("own text parses");
                assert_eq!(back.ids(), ring.ids(), "seed {seed}: {text:?}");
                assert_eq!(*back.to_file_text(), *written, "seed {seed}");
            }
        }
    });
}

#[test]
fn a_cap_column_never_panics_and_what_it_accepts_writes_back_unchanged() {
    each_case(|seed, rng| {
        // Half the cases keep the real prefix, so the class list itself is exercised.
        let tail = if rng.next() % 2 == 0 {
            (0..rng.next() % 5)
                .map(|_| {
                    let at = usize::try_from(rng.next() % 4).expect("fits");
                    Cap::of([Class::ALL[at]])
                        .to_column()
                        .expect("not full")
                        .replace("v1:class:", "")
                })
                .collect::<Vec<_>>()
                .join(",")
        } else {
            rng.text(30)
        };
        for text in [format!("v1:class:{tail}"), rng.text(40)] {
            if let Ok(cap) = Cap::from_column(Some(&text)) {
                assert_eq!(
                    cap.to_column().as_deref(),
                    Some(&*text),
                    "seed {seed}: {text:?}"
                );
            }
        }
    });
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
