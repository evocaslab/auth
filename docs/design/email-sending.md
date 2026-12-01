# E-mail sending: providers, the domain, and the mail library (design, 2026-11-29)

Status: consultation, not built. Request R-2611291651-18d4 (translated): "Emails sending. We need to have a mail
service or something like that. Maybe a combination of them: Cloudflare Worker, mail services, a self-hosted solution
(we have a domain), etc."

This library's flows need mail: sign-in and confirmation links ([login-methods.md](login-methods.md#2-e-mail-one-time-link-magic-link)),
invites, security alerts (factor changed, new device). Today the library sends nothing; each app has a `Notifier`
with a log-only default, and three apps carry their own SMTP sender (HQ item `B-261127-mail-crate`). The apps are small
and low volume (tens to a few thousand mails a month), and some are client apps whose data must stay in the EU where we
can choose.

Labels: **strong** = a primary document (vendor docs, pricing page, RFC) read on the date given, **moderate** = a
search summary of primary pages, a secondary source, or our own read of our code and DNS, **weak** = our own reasoning
or not verified. Every source was read on 2026-11-29; numbers in brackets point to the Sources list.

## Answers in short

1. **Send through a transactional provider, never from our own VM.** Primary **Scaleway Transactional Email (TEM)**:
   an EU company, `fr-par` only, SMTP and API, 300 mails a month free then EUR 0.25 per 1,000. Fallback **Mailgun, EU
   region**: free 100 a day, an independent network, SMTP and API. Watch **Cloudflare Email Service** (beta): it sits
   on the DNS we already use, but needs Workers Paid, has an unpublished start quota and no EU residency statement. If
   TEM's deliverability disappoints, swap the primary to **Amazon SES** in an EU region (cheapest at volume, strongest
   deliverability record, more setup).
2. **Receive with Cloudflare Email Routing** (live for the domain): aliases `postmaster@`, `abuse@`, `dmarc@`,
   `tls-rpt@` and a reply address forward to the maintainer. An Email Worker only where mail must be parsed (DMARC
   reports into HQ later). No Worker relay in front of the providers: the outbox already queues.
3. **DNS:** app mail from `noreply@mail.evocaslab.com` (its own reputation, the root keeps human aliases); SPF and DKIM
   for both providers on `mail.`; DMARC on the root with `rua`, `p=none` for four weeks, then `quarantine`, then
   `reject`; MTA-STS (testing, then enforce) and TLS-RPT for the root's inbound mail; BIMI later or never.
4. **The code:** a separate crate `evocaslab/mail` (HQ `B-261127-mail-crate`) holds `MailTransport`, the providers
   behind features, failover, the outbox policy and a memory transport. This library stays pure and network-free: it
   gains `auth::mail` with the content of its own mails (kinds, templates, a redacting link type), which an app hands
   to the mail crate.

## Requirements

| Need | Source |
| --- | --- |
| Security alerts and links must arrive in minutes, or the link is dead (TTL 15 min to 24 h) | [login-methods.md](login-methods.md), HQ `transactional-email.md` rule 6 |
| Low volume: about 1k a month now, 50k a month as a ceiling to price | the request; our estimate (weak) |
| Client apps: their users' addresses and mail content should stay with an EU processor where possible | HQ AGENTS privacy rules for client apps (moderate) |
| One code path for apps; tests without network | HQ `transactional-email.md` rules 7 and 8 |
| A link token never in our logs | `token` keeps only digests; `login-methods.md` (moderate) |

## 1. Transactional providers

Prices exclude VAT. "Free" means a permanent free tier unless the row says otherwise.

| Provider | Price at low volume | Free tier | EU data residency | API / SMTP | Label | Source |
| --- | --- | --- | --- | --- | --- | --- |
| Amazon SES | USD 0.10 per 1,000 a la carte, no minimum; plans Essentials 0.16, Pro 0.22 (USD 105 a month minimum), Enterprise 0.23 per 1,000; dedicated IP USD 24.95 a month | none permanent; new AWS accounts get up to USD 200 credits for 6 months | sends and keeps data in the chosen region; EU regions exist (Frankfurt, Ireland, others) | both | strong for prices; moderate for residency | [1], [2] |
| Postmark | Basic USD 15 for 10,000 a month, overage 1.80 per 1,000; Pro 16.50 (1.30), Platform 18.00 (1.20) | 100 a month, no overage | none: US data centres; its GDPR FAQ says no plans for EU servers | both | strong for prices; moderate for residency (search summary) | [3], [4] |
| Resend | Pro USD 20 for 50,000 a month, overage 0.90 per 1,000 | 100 a day, 3,000 a month, 3 domains | none: an `eu-west-1` sending region exists, but "all account data, including email metadata, logs, and API records, is stored in the United States" | both | strong | [5], [6] |
| Mailgun | Basic USD 15 for 10,000 (overage from 1.80); Foundation USD 35 for 50,000 (overage from 1.30) | 100 a day, 1 domain, 1 day of logs | yes: "Send email through the US or the EU from a single account", data stays in the chosen region | both | strong | [7] |
| Brevo | Starter from about USD 9 a month (secondary source); 50k price not read | 300 a day, Brevo footer on the free plan | EU company (France); residency terms not read | both (`api.brevo.com/v3/smtp/email`) | moderate | [8], [9] |
| Scaleway TEM | Essential: EUR 0.25 per 1,000 after the free 300; Scale: EUR 80 a month for 100,000 with a dedicated IP, then 0.20 | 300 a month | yes: "only available in the `fr-par` region"; an EU provider | both | strong for region and quotas (docs source); moderate for prices (pricing page refused automated reads, figures from its FAQ and a search summary) | [10], [11], [12] |
| Cloudflare Email Service | Workers Paid (USD 5 a month): 3,000 included, then USD 0.35 per 1,000 | free plan sends only to verified destination addresses | not stated | Workers binding, REST, SMTP `smtp.mx.cloudflare.net:465` | strong | [13], [14], [15] |

Limits that shape the choice:

| Fact | Label | Source |
| --- | --- | --- |
| SES starts every account in a per-region sandbox: verified recipients only, 200 a day, 1 a second; production access is reviewed, first answer within 96 h | strong | [2] |
| TEM default quota 10,000 a month (raised by support), 10 recipients per mail, 2 MB per API mail; each recipient bills as one mail; recursive SPF `include` not supported | strong | [10] |
| TEM blocks a domain automatically when its rate of undelivered mail is high | strong | [11] |
| Cloudflare Email Service is beta; new accounts start with "a conservative daily quota" that grows with reputation; 50 recipients per mail; at the cap SMTP answers `451 4.7.1`, REST `429` | strong | [13], [15] |
| Cloudflare Email Service needs the domain on Cloudflare DNS and adds a `cf-bounce` return path (MX, SPF, DKIM) and a root `_dmarc` record | strong | [14] |
| Deliverability: SES, Postmark and Mailgun are long-standing transactional senders; TEM and Cloudflare are younger, shared IPs; no neutral primary measurement was found | weak (our reading; no inbox-placement study read) | none |

### Cost at about 1k and 50k mails a month

Computed from the table (weak: arithmetic on the prices above; VAT and data transfer excluded).

| Option | 1k a month | 50k a month |
| --- | --- | --- |
| Scaleway TEM (Essential) | EUR 0.18 | EUR 12.43 (after a quota raise above 10k) |
| Mailgun (EU) | USD 0 (free, under 100 a day) | USD 35 |
| Amazon SES (a la carte) | USD 0.10 | USD 5.00 |
| Resend | USD 0 | USD 20 |
| Postmark | USD 15 (Basic) | about USD 66 to 87 (base plan plus overage) |
| Cloudflare Email Service | USD 5 (the Workers Paid plan; 0 extra if already paid) | USD 21.45 |
| Brevo | USD 0 (300 a day, footer) | not read |
| **Recommended: TEM primary + Mailgun EU free fallback** | **about EUR 0.20** | **about EUR 12.40** (fallback stays free; see the failover rule on what it carries) |

## 2. Self-hosted (Postfix, Maddy, Stalwart on a VM)

| Fact | Label | Source |
| --- | --- | --- |
| GCP Compute Engine blocks connections to destination TCP port 25 outside the VPC; relaying through Google Workspace only on 465 or 587 | strong | [16] |
| Stalwart needs port 25 inbound, a PTR record matching its host name set by the IP provider, and about 2.4 GiB of memory at its default limits; "Many cloud and residential providers block connections on port 25 by default"; the answer is a smarthost relay | strong | [17] |
| A new cloud IP has no sending reputation; Gmail asks every sender for valid forward and reverse DNS and TLS, a spam rate under 0.3 % | strong for Gmail's rules | [18] |

So on our GCP VM a self-hosted server **still sends through a relay**: it would add a mail server to patch, a
spam filter, blocklist watching, TLS certificates and backups, and gain nothing for transactional mail. Maddy is
lighter than Stalwart (weak: not measured), Postfix is the most known, but the port 25 block applies to all three.
Self-hosting earns its upkeep only for real mailboxes, and then inbound only, sending through the same relay
(HQ item `B-261108-mail-via-cloudflare`, step 4). Not taken now. Local development keeps Mailpit.

## 3. Cloudflare

| Use | Verdict | Why |
| --- | --- | --- |
| **Email Routing** for receiving | **yes** (live) | MX `route1-3.mx.cloudflare.net` and SPF `include:_spf.mx.cloudflare.net ~all` answer for the domain (moderate: our `dig`, 2026-11-29). Aliases forward; no server |
| **Email Worker** on an alias | later, where mail must be parsed | a Worker can forward, reject with a permanent SMTP error, reply once (only to mail with a valid DMARC result, from the receiving domain) and parse with `postal-mime`; forwarding strips non-`X-` custom headers [19]. Use: DMARC aggregate reports into HQ, a bounce mailbox |
| **Worker as a relay or queue** in front of the providers | **no** | the app's outbox already gives durability, retries and failover; a Worker hop adds a second queue, a second secret store and a deploy, and still needs a provider behind it (weak: our reasoning). Exception: a static site with a form and no backend: Worker + Queue + Email Service |
| **Email Service** for sending | watch; third option | beta, Workers Paid, conservative quota, no residency statement [13], [15]; a fine primary for non-client apps once GA |
| **DMARC Management** | yes, as the report viewer | "available to all Cloudflare customers with Cloudflare DNS" [20]; price and `rua` address not stated on the page (check in the dashboard) |
| **MTA-STS** for the root's inbound mail | yes | `_mta-sts` CNAME to `_mta-sts.mx.cloudflare.net` (DNS only), the policy served by a Worker from the "MTA-STS" template on `mta-sts.<domain>`; start `mode: testing`, read TLS-RPT for weeks, then `enforce` (moderate: search summary of the Cloudflare page) [21] |

## 4. Domain setup

Facts about the domain today (moderate: `dig`, 2026-11-29): MX and SPF for Email Routing on `evocaslab.com`; no
`_dmarc`, no `mail.` records, no `_mta-sts`, no `_smtp._tls`.

| Record | Name | Value (shape) | Why |
| --- | --- | --- | --- |
| SPF | `mail.evocaslab.com` | `v=spf1 include:<TEM value> include:<Mailgun value> -all` (copy from each console) | both providers may send for the subdomain; one SPF record, under 10 lookups [22]; TEM does not follow a recursive include [10], so list its include directly |
| DKIM | `<selector>._domainkey.mail.evocaslab.com` | one per provider, from its console | DKIM is what aligns at DMARC when a provider's return path is its own domain |
| Return path | as each provider asks (a CNAME or MX on a host under `mail.`) | from the console | SPF alignment; bounces reach the provider, which tells us by webhook |
| DMARC | `_dmarc.evocaslab.com` | `v=DMARC1; p=none; rua=mailto:dmarc@evocaslab.com; adkim=s; aspf=r; pct=100` | required for 5,000+ a day to Gmail and recommended for all [18]; `sp` inherits for `mail.`; move to `p=quarantine` after four clean weeks, then `p=reject` |
| MTA-STS | `_mta-sts.evocaslab.com`, `mta-sts.evocaslab.com` | Cloudflare CNAME + Worker template | inbound TLS for the root [21] |
| TLS-RPT | `_smtp._tls.evocaslab.com` | `v=TLSRPTv1; rua=mailto:tls-rpt@evocaslab.com` | reports on failed TLS to our MX (RFC 8460 [23]) |
| BIMI | `default._bimi.evocaslab.com` | later or never | needs DMARC `quarantine` or `reject` at `pct=100` and a VMC (trademark) or CMC certificate for Gmail [24]; a cost with no deliverability gain at our volume (weak) |

All records are DNS only (grey cloud) and kept in OpenTofu with the other Cloudflare records (HQ `cloudflare.md`).

**Why a subdomain.** The sending reputation of `mail.` is separate from the root, where people write to the aliases;
a provider incident or a bounce storm on app mail does not touch the human addresses (weak: common provider advice,
not a standard). Replies go to a `Reply-To` alias on the root, which Email Routing forwards. A client app that must
send from the client's own domain gets its own sending identity (domain, provider account) through the same config;
nothing in the code assumes our domain.

## 5. The library design

### Where the code lives

| Option | For | Against |
| --- | --- | --- |
| A. `MailTransport` and providers in this crate, behind features | one dependency for apps | puts HTTP and SMTP clients (lettre, reqwest, TLS) into the security crate; "a library's dependencies become every consumer's" (AGENTS.md); couples auth releases to provider API changes |
| **B. A separate `evocaslab/mail` crate; `auth::mail` here holds only content** | auth stays pure and network-free; apps without auth (alerts, digests) reuse mail; matches HQ `B-261127-mail-crate` | two crates to version |
| C. In keel (the app framework) | apps on keel get it free | apps not on keel cannot use it; keel would carry provider code |

**Recommendation: B**, with keel re-exporting the mail crate (HQ `B-261127-keel-mail` becomes a consumer, not a
second implementation).

### `evocaslab/mail`

```rust
/// One message, ready to send. `body` holds the link token, so it has no `Debug` beyond kind and recipient domain.
pub struct Message { pub kind: Kind, pub to: Address, pub from: Mailbox, pub reply_to: Option<Mailbox>,
                     pub subject: String, pub body: Sensitive<Body>, pub message_id: MessageId,
                     pub idempotency_key: String, pub class: Class }

pub enum Class { Security, Transactional, Notification } // Security: alerts and links; may use the fallback

#[async_trait] // or return-position impl Future, per the crate's MSRV
pub trait MailTransport: Send + Sync {
    fn name(&self) -> &'static str;
    async fn send(&self, message: &Message) -> Result<Accepted, TransportError>;
}

pub enum TransportError {
    Transient(String),            // 4xx, timeout, connection: retry, may fail over
    Unavailable(String),          // auth failure, quota, account blocked, 5xx from the provider itself: fail over
    Rejected { permanent: bool }, // the recipient refused (5.1.1): never fail over, mark the address
}
```

| Part | Shape |
| --- | --- |
| Providers behind features | `smtp` (lettre, rustls, 20 s timeout: works with TEM, Mailgun, SES, Cloudflare, Gmail and Mailpit), `scaleway`, `mailgun`, `ses`, `cloudflare` (HTTP APIs, added only when a webhook or a feature needs them; SMTP is enough to start). Default features: none |
| Failover | `Failover { primary, fallback, breaker }` is itself a `MailTransport`. `Unavailable` or three `Transient` in a row open the primary's breaker for 10 min; while open, `Security` mail goes to the fallback, other classes wait in the outbox. `Rejected` never fails over (the second provider would get the same answer and both reputations pay). The same `Message-ID` on both paths, so a rare duplicate after a timeout threads as one mail |
| Outbox policy | pure and clock-injected, storage-agnostic: retry schedule 1, 5, 30 min, 2 h, 8 h, give up at 24 h or at the link's expiry, whichever is first; daily cap; 5 an hour per recipient (security exempt); idempotency. The app owns the table and inserts the row in the business transaction; an `OutboxStore` trait (claim with lease, mark sent, mark failed) is what the worker calls. Same rules as HQ `transactional-email.md` rule 4 |
| Templates | plain Rust functions, no template engine: a struct in, `Rendered { subject, text, html }` out; the HTML is the text with an escaping helper, one action button; the locale is a parameter. Shared footer (why you got this, to which address) |
| Test transport | `MemoryTransport` (records messages, readable in tests), `ScriptedTransport` (answers a list of results, for failover and retry tests), `DevInbox` (marks the row captured: HQ practice rule 8); e2e tests use Mailpit over SMTP |
| Webhooks | a pure parser per provider for bounce and complaint events (signature checked), returning `AddressEvent { address, kind }`; the app stores `unreachable` |

### `auth::mail` in this crate

| Part | Shape |
| --- | --- |
| Kinds | `VerifyEmail`, `Reset`, `SignIn`, `Invite` (the `email_link` purposes), `FactorChanged`, `NewDevice` |
| Content | `render(kind, &Context) -> Rendered` with the texts of the design notes (the 8-digit code in a `SignIn` mail, "type the code on the device where you asked"; "if this was not you" with the right next step) |
| `LinkUrl` | built from the configured public base URL and an `email_link` token, token in the fragment; `Debug` and `Display` print `https://host/path#<redacted>`; only `expose()` yields the text, and only `render` calls it |
| No dependency on the mail crate | `Rendered` is plain strings; the app wraps it into `mail::Message`. Auth keeps zero network dependencies |

### Logs never hold link tokens

1. `LinkUrl` and `mail::Sensitive<Body>` redact in `Debug` and `Display`; the body type has no `Serialize`.
2. A mail log line carries: kind, outbox id, provider, `Message-ID`, result, attempt, the recipient's domain (or a keyed
   digest of the address), never the address in full, the subject or the body.
3. Transport errors are truncated and stripped of anything after `#` or `token=` before they are stored or logged
   (SMTP servers echo lines back).
4. The outbox wipes the body after delivery or give-up (HQ rule 4).
5. **Provider click and open tracking off** on every sending domain: click tracking rewrites each link through the
   provider's redirect host, which would put the token into its logs and hand the spend to a scanner (weak: our
   reasoning from how link tracking works; check each console's default).
6. Accept that the provider stores the message for its retention period (TEM and Mailgun retain logs; Postmark keeps
   content 45 days per a secondary source [4]): tokens are single-use, short-lived and spent by `POST` only, so a
   stored copy is worth little after minutes (weak: our reasoning).
7. Tests: a property test renders every kind with a random token and asserts that `format!("{:?}")` of the message, the
   log capture and the stored error never contain it (`tests/practices.rs`).

## Build order

1. `auth::mail` content and `LinkUrl` (this repo; item `B-261129-auth-mail-content`), after or with `email_link`.
2. `evocaslab/mail` 0.1: `MailTransport`, `smtp`, `Failover`, the outbox policy, `MemoryTransport`, `ScriptedTransport`
   (HQ `B-261127-mail-crate`).
3. The domain and the two provider accounts (the maintainer's manual action; HQ `B-261108-mail-via-cloudflare`).
4. HQ's `Notifier` sends through it (HQ `B-261102-hq-auth-mail-sender`); then the other apps that send mail.

## Risks

| Risk | Answer |
| --- | --- |
| TEM's shared-IP deliverability is worse than the big providers' | watch DMARC reports and bounce rates for a month; swap the primary to SES (EU) by config; the code does not change |
| Fallback free tier (100 a day) is too small for a full outage at volume | only `Security` mail fails over; the rest waits in the outbox |
| A failover sends a duplicate | same `Message-ID`; links are single use |
| Cloudflare Email Service changes in beta | not on the critical path |
| A provider blocks the account after a bounce burst | per-recipient throttle, verify before other mail, stop at the first hard bounce (HQ rule 5); the breaker routes security mail away |

## Not taken

- **Self-hosting the sender** (section 2): the port 25 block makes it a relay client anyway.
- **Postmark and Resend as primary for client apps:** US data storage [4], [6]. Fine for HQ's own alerts if ever needed.
- **Gmail with an app password beyond the bridge:** HQ `transactional-email.md` rule 2 keeps it for dev and single-user
  instances.
- **A Worker relay** in front of the providers (section 3).
- **BIMI now** (section 4).

## Sources

All read 2026-11-29.

1. Amazon SES pricing: <https://aws.amazon.com/ses/pricing/>
2. Amazon SES, request production access (sandbox limits): <https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html>
3. Postmark pricing: <https://postmarkapp.com/pricing>
4. Postmark data location (search summary of its GDPR FAQ and listings): <https://postmarkapp.com/support/article/1218-gdpr-faq>,
   <https://postmarkapp.com/euprivacy>
5. Resend pricing: <https://resend.com/pricing>
6. Resend regions: <https://resend.com/docs/dashboard/domains/regions>
7. Mailgun pricing: <https://www.mailgun.com/pricing/>
8. Brevo plans (help centre, search summary): <https://help.brevo.com/hc/en-us/articles/208589409>
9. Brevo transactional API: <https://developers.brevo.com/docs/send-a-transactional-email>
10. Scaleway TEM capabilities and limits (docs source):
    <https://github.com/scaleway/docs-content/blob/main/pages/transactional-email/reference-content/tem-capabilities-and-limits.mdx>
11. Scaleway TEM FAQ (docs source): <https://github.com/scaleway/docs-content/blob/main/pages/transactional-email/faq.mdx>
12. Scaleway TEM pricing (search summary; the page refused automated reads): <https://www.scaleway.com/en/pricing/managed-services/>
13. Cloudflare Email Service overview: <https://developers.cloudflare.com/email-service/>; pricing:
    <https://developers.cloudflare.com/email-service/platform/pricing/>
14. Cloudflare Email Service, send emails (DNS, SMTP): <https://developers.cloudflare.com/email-service/get-started/send-emails/>
15. Cloudflare Email Service limits: <https://developers.cloudflare.com/email-service/platform/limits/>
16. Google Compute Engine, sending mail (port 25): <https://docs.cloud.google.com/compute/docs/tutorials/sending-mail>
17. Stalwart requirements: <https://stalw.art/docs/install/requirements/>
18. Google email sender guidelines: <https://support.google.com/a/answer/81126>
19. Cloudflare Email Workers: <https://developers.cloudflare.com/email-routing/email-workers/>
20. Cloudflare DMARC Management: <https://developers.cloudflare.com/dmarc-management/>
21. Cloudflare MTA-STS (search summary): <https://developers.cloudflare.com/email-service/configuration/mta-sts/>
22. RFC 7208 (SPF, 10 lookup limit): <https://www.rfc-editor.org/rfc/rfc7208> (cited from HQ `transactional-email.md`, not re-read)
23. RFC 8460 (TLS-RPT), RFC 8461 (MTA-STS): <https://www.rfc-editor.org/rfc/rfc8460>, <https://www.rfc-editor.org/rfc/rfc8461> (not re-read)
24. Google, set up BIMI (search summary): <https://support.google.com/a/answer/10911320>
