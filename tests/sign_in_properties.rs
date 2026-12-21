//! Random operation sequences against `sign_in::Engine`, checked against what must always hold.
//! Dependency-free and seeded like `tests/properties.rs`: a failing case names its seed.

#![expect(
    clippy::expect_used,
    reason = "a failing test should panic with its cause"
)]

use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use auth::password::{Hasher, Params};
use auth::second_factor::{Account, Enrolled, Factor, Policy};
use auth::sign_in::{Attempt, Client, Config, Engine, Found, Next, Typed};
use time::{Duration, OffsetDateTime};

const CASES: u64 = 60;
const STEPS: usize = 120;
/// Accounts below this one have TOTP; this one must enrol its first factor.
const UNENROLLED: u64 = 2;

fn right_password() -> &'static str {
    static PASSWORD: LazyLock<String> =
        LazyLock::new(|| format!("{:016x}", RandomState::new().hash_one(())));
    PASSWORD.as_str()
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let value = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32;
        usize::try_from(value).expect("32 bits") % n
    }

    fn account(&mut self) -> u64 {
        self.below(3) as u64
    }
}

/// What the model knows about one pending token.
struct Token {
    text: String,
    account: u64,
    created_at: OffsetDateTime,
    begun: u32,
    consumed: bool,
    revoked: bool,
    client: Client,
}

impl Token {
    fn live(&self, now: OffsetDateTime, config: &Config) -> bool {
        !self.consumed && !self.revoked && now - self.created_at < config.pending_ttl
    }
}

/// The engine next to what must be true of it.
struct Model {
    engine: Engine<u64>,
    config: Config,
    rng: Rng,
    now: OffsetDateTime,
    tokens: Vec<Token>,
    open: Vec<(usize, Attempt<u64>)>,
    /// Password steps the lock let through, as (account, client, when).
    tries: Vec<(u64, Client, OffsetDateTime)>,
    /// The last revocation of each account.
    revoked_at: [Option<OffsetDateTime>; 3],
    /// How often each lock was met: a lock never met is a lock never checked.
    pair_locked: usize,
    account_locked: usize,
    /// Second steps that did not end in a sign-in, per account.
    guesses: Vec<(u64, OffsetDateTime)>,
    /// Where we are, for the failure message.
    at: String,
}

impl Model {
    fn new(seed: u64) -> Self {
        // Lower than the default, so that random sequences reach it.
        let config = Config {
            account_factor_attempts: 4,
            ..Config::default()
        };
        let policy = Policy::Required {
            since: OffsetDateTime::UNIX_EPOCH,
            grace: Duration::ZERO,
        };
        let hasher = Hasher::new(Params::cheap()).expect("params");
        Self {
            engine: Engine::new(hasher, policy, config),
            config,
            rng: Rng(seed),
            now: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("ts"),
            tokens: Vec::new(),
            open: Vec::new(),
            tries: Vec::new(),
            revoked_at: [None; 3],
            pair_locked: 0,
            account_locked: 0,
            guesses: Vec::new(),
            at: String::new(),
        }
    }

    fn client(&mut self) -> Client {
        let n = u8::try_from(self.rng.below(4)).expect("small");
        Client::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)))
    }

    fn password(&mut self, phc: &str) {
        let account = self.rng.account();
        let right = self.rng.below(4) != 0;
        let client = self.client();
        let password = right_password();
        let typed = Typed {
            login: &format!("user{account}"),
            password: if right { password } else { &password[1..] },
            client: &client,
            known_device: false,
        };
        let found = Found {
            id: account,
            password_hash: Some(phc),
            account: Account {
                created_at: OffsetDateTime::UNIX_EPOCH,
                enrolled: Enrolled {
                    totp: account != UNENROLLED,
                    ..Enrolled::default()
                },
            },
        };
        let recent = self
            .tries
            .iter()
            .filter(|(a, c, t)| *a == account && *c == client && self.now - *t < self.config.window)
            .count();
        let locked = recent >= self.config.password_attempts;
        if locked {
            self.pair_locked += 1;
        } else {
            self.tries.push((account, client.clone(), self.now));
        }
        let passed = self.engine.password_step(typed, Some(found), self.now);
        assert_eq!(
            passed.is_ok(),
            right && !locked,
            "{}: password step after {recent} tries",
            self.at
        );
        let Ok(passed) = passed else {
            return;
        };
        let pending = match passed.next {
            Next::SecondFactor { pending, .. } | Next::Enrol { pending } => pending,
            Next::SignedIn { .. } | Next::UseOtherAddress => {
                panic!("{}: signed in without a factor", self.at)
            }
        };
        self.tokens.push(Token {
            text: pending.to_string(),
            account,
            created_at: self.now,
            begun: 0,
            consumed: false,
            // A step that is not after the account's revocation is cancelled by it.
            revoked: self.revoked_at[usize::try_from(account).expect("small")]
                .is_some_and(|at| self.now <= at),
            client,
        });
    }

    fn begin(&mut self) {
        if self.tokens.is_empty() {
            return;
        }
        let i = self.rng.below(self.tokens.len());
        let client = self.client();
        let spent = self
            .guesses
            .iter()
            .filter(|(a, t)| *a == self.tokens[i].account && self.now - *t < self.config.window)
            .count();
        let Ok(attempt) = self.engine.begin(&self.tokens[i].text, &client, self.now) else {
            let token = &self.tokens[i];
            if token.live(self.now, &self.config)
                && token.begun < self.config.pending_attempts
                && spent >= self.config.account_factor_attempts
            {
                self.account_locked += 1;
            }
            return;
        };
        let (at, now, config) = (&self.at, self.now, self.config);
        let token = &mut self.tokens[i];
        assert!(token.live(now, &config), "{at}: began on a dead token");
        token.begun += 1;
        assert!(token.begun <= config.pending_attempts, "{at}: over budget");
        assert_eq!(*attempt.account(), token.account, "{at}: other account");
        self.guesses.push((token.account, now));
        let recent = self
            .guesses
            .iter()
            .filter(|(a, t)| *a == token.account && now - *t < config.window)
            .count();
        assert!(
            recent <= config.account_factor_attempts,
            "{at}: {recent} guesses in one window"
        );
        self.open.push((i, attempt));
    }

    fn finish(&mut self) {
        if self.open.is_empty() {
            return;
        }
        let (i, attempt) = self.open.swap_remove(self.rng.below(self.open.len()));
        let enrolment = self.rng.below(2) == 0;
        let has_factor = self.rng.below(2) == 0;
        let done = if enrolment {
            let enrolled = Enrolled {
                totp: has_factor,
                ..Enrolled::default()
            };
            self.engine.finish_enrolment(attempt, &enrolled, self.now)
        } else {
            let factor = if self.rng.below(4) == 0 {
                Factor::WebAuthn
            } else {
                Factor::Totp
            };
            let done = self.engine.finish(attempt, factor, self.now);
            assert!(
                done.is_err() || factor == Factor::Totp,
                "{}: a factor that was not offered finished",
                self.at
            );
            done
        };
        let Ok(account) = done else {
            return;
        };
        let at = &self.at;
        let token = &self.tokens[i];
        assert!(
            token.live(self.now, &self.config),
            "{at}: finished a dead token"
        );
        assert_eq!(account, token.account, "{at}: other account");
        // The enrolment path is for the account without a factor, and only for it.
        assert_eq!(
            enrolment,
            account == UNENROLLED,
            "{at}: wrong kind of finish"
        );
        assert!(!(enrolment && has_factor), "{at}: enrolled over a factor");
        self.tokens[i].consumed = true;
        let client = self.tokens[i].client.clone();
        self.tries.retain(|(a, c, _)| *a != account || *c != client);
        if let Some(own) = self.guesses.iter().rposition(|(a, _)| *a == account) {
            self.guesses.remove(own);
        }
        if enrolment {
            // One enrolment wins: the account's other pending sign-ins are dropped.
            self.drop_all(account);
        }
    }

    fn drop_all(&mut self, account: u64) {
        for token in self.tokens.iter_mut().filter(|t| t.account == account) {
            token.revoked = true;
        }
    }

    fn step(&mut self, phc: &str) {
        match self.rng.below(12) {
            0..=2 => self.password(phc),
            3..=5 => self.begin(),
            6 | 7 => self.finish(),
            8 => {
                let account = self.rng.account();
                self.engine.revoke(&account, self.now);
                self.revoked_at[usize::try_from(account).expect("small")] = Some(self.now);
                self.drop_all(account);
            }
            _ => {
                let seconds = i64::try_from(self.rng.below(60)).expect("small") + 1;
                self.now += Duration::seconds(seconds);
            }
        }
        // Nothing but its own use, its age or a revocation ends a pending sign-in.
        for token in &self.tokens {
            assert_eq!(
                self.engine.pending_account(&token.text, self.now),
                token.live(self.now, &self.config).then_some(token.account),
                "{}: pending sign-in appeared or vanished",
                self.at
            );
        }
    }
}

#[test]
fn no_sequence_of_steps_breaks_the_pending_rules() {
    let phc = Hasher::new(Params::cheap())
        .expect("params")
        .hash(right_password())
        .expect("hash");
    let (mut finished, mut pair_locked, mut account_locked) = (0, 0, 0);
    for seed in 1..=CASES {
        let mut model = Model::new(seed);
        for step in 0..STEPS {
            model.at = format!("seed {seed}, step {step}");
            model.step(&phc);
        }
        finished += model.tokens.iter().filter(|t| t.consumed).count();
        pair_locked += model.pair_locked;
        account_locked += model.account_locked;
    }
    // Guard against a model that never gets anywhere and so checks nothing.
    assert!(finished > 100, "only {finished} sign-ins finished");
    assert!(
        pair_locked > 10,
        "the password lock was met {pair_locked} times"
    );
    assert!(
        account_locked > 10,
        "the account lock was met {account_locked} times"
    );
}
