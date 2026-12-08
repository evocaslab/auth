//! Random operation sequences against `sign_in::Engine`, checked against what must always hold.
//! Dependency-free and seeded like `tests/properties.rs`: a failing case names its seed.

use auth::password::{Hasher, Params};
use auth::second_factor::{Account, Enrolled, Factor, Policy};
use auth::sign_in::{Attempt, Config, Engine, Found, Next, Typed};
use time::{Duration, OffsetDateTime};

const CASES: u64 = 60;
const STEPS: usize = 120;
const PASSWORD: &str = "correct horse battery";
/// Accounts below this one have TOTP; this one must enrol its first factor.
const UNENROLLED: u64 = 2;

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
    /// Second steps that did not end in a sign-in, per account.
    guesses: Vec<(u64, OffsetDateTime)>,
    /// Where we are, for the failure message.
    at: String,
}

impl Model {
    fn new(seed: u64) -> Self {
        let config = Config::default();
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
            guesses: Vec::new(),
            at: String::new(),
        }
    }

    fn client(&mut self) -> String {
        format!("client{}", self.rng.below(4))
    }

    fn password(&mut self, phc: &str) {
        let account = self.rng.account();
        let right = self.rng.below(4) != 0;
        let client = self.client();
        let typed = Typed {
            login: &format!("user{account}"),
            password: if right { PASSWORD } else { "guess" },
            client: &client,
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
        let Ok(passed) = self.engine.password_step(typed, Some(found), self.now) else {
            return;
        };
        assert!(right, "{}: a wrong password passed", self.at);
        let pending = match passed.next {
            Next::SecondFactor { pending, .. } | Next::Enrol { pending } => pending,
            Next::SignedIn { .. } => panic!("{}: signed in without a factor", self.at),
        };
        self.tokens.push(Token {
            text: pending.to_string(),
            account,
            created_at: self.now,
            begun: 0,
            consumed: false,
            // A step that is not after the account's revocation is cancelled by it.
            revoked: self.engine.pending_account(&pending, self.now).is_none(),
        });
    }

    fn begin(&mut self) {
        if self.tokens.is_empty() {
            return;
        }
        let i = self.rng.below(self.tokens.len());
        let client = self.client();
        let Ok(attempt) = self.engine.begin(&self.tokens[i].text, &client, self.now) else {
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
            self.engine.finish(attempt, Factor::Totp, self.now)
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
        .hash(PASSWORD)
        .expect("hash");
    let mut finished = 0;
    for seed in 1..=CASES {
        let mut model = Model::new(seed);
        for step in 0..STEPS {
            model.at = format!("seed {seed}, step {step}");
            model.step(&phc);
        }
        finished += model.tokens.iter().filter(|t| t.consumed).count();
    }
    // Guard against a model that never gets anywhere and so checks nothing.
    assert!(finished > 100, "only {finished} sign-ins finished");
}
