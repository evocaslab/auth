# Sign in with your phone (WebAuthn hybrid)

How a user signs in on a computer with the passkey that lives on their phone: what the site, the phone and the
computer each need, and what to offer a phone that has no passkey for the site. The button and screens are
application work; this page is the library's guidance. Design context:
[roles, session scope and QR sign-in](design/session-scope-qr-and-roles.md) (section 3a, build step 8).

Every claim about browser or system support carries a source link and the date it was read. **unknown** means no
source was found; do not treat it as "no".

## What it is

The computer's browser shows a QR code. The phone scans it, the two devices connect, and the phone signs the login
challenge with its passkey for the site. The specifications call this cross-device authentication (CDA); it uses the
CTAP protocol with the **hybrid** transport. The Relying Party (the site) does not implement it: "CTAP is implemented
by authenticators and client platforms, not Relying Parties" (passkeys.dev, "terms", read 2026-12-21:
<https://passkeys.dev/docs/reference/terms/>). The same page defines the "CDA Client" (the device where the site is
opened, the computer) and the "CDA Authenticator" (the device that makes the assertion, the phone).

A phone can also be linked to a computer so later sign-ins need no QR code; both devices must support it (same
page, read 2026-12-21). Whether a given browser does it is **unknown** here.

## What each side needs

### The site

- A passkey sign-in that works with a passkey held on **another** device: discoverable credentials with user
  verification. This library's `webauthn::RelyingParty::start_passwordless` and `Passwordless` are that path (the
  assertion is user verified, so it counts as both factors; see `second_factor::decide_login`).
- Do not restrict the sign-in to platform authenticators. If the application sets an authenticator attachment
  filter, `platform` hides the phone from another device. (Our reading of how the attachment filter works; no
  source read for the browser behaviour: **unknown** per browser.)
- Optional: pass the `hybrid` hint so the browser shows the phone/QR option first. MDN describes it: "The UI should
  recommend requesting the credential from a general-purpose authenticator, such as a smartphone-based authenticator
  app", hints "may also be ignored by the browser", and where hints and `transports` disagree the hints win (MDN,
  `PublicKeyCredentialRequestOptions`, read 2026-12-21:
  <https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredentialRequestOptions>). Which browsers honour the
  `hybrid` hint: **unknown** (MDN's page text read here carries no per-browser table).
- WebAuthn Level 3 is a W3C Recommendation dated 25 August 2026 (W3C, read 2026-12-21:
  <https://www.w3.org/TR/webauthn-3/>). That the Recommendation defines the `hybrid` hint and transport values was
  not confirmed in the part read (the sections are in its table of contents, §5.8.4 and §5.8.8, but their text was
  not read); MDN lists both values.
- Keep a non-passkey path (password plus second factor, see [login methods](design/login-methods.md)), because
  neither device is guaranteed to support this.

### The phone

Google's help page for signing in with a passkey on another computer (read 2026-12-21:
<https://support.google.com/accounts/answer/13548313>) lists:

- Android 9 or iOS 16 or later;
- screen lock turned on;
- Bluetooth turned on ("To use a passkey on a phone to sign in to another computer, turn on Bluetooth");
- a passkey for the site in the phone's passkey provider.

This is Google's page, written for Google Accounts. That other providers' phones follow the same minimums is
**unknown**. Apple's passkey page says passkeys work "across all of your Apple devices, and even non-Apple devices
within physical proximity" and syncs them through iCloud Keychain; it lists no iOS version or Bluetooth need
(Apple Support, read 2026-12-21: <https://support.apple.com/en-us/102195>).

### The computer

From the same Google page (read 2026-12-21):

- Windows 10, macOS Ventura or ChromeOS 109 or later;
- Chrome 109+, Edge 109+, Safari 16+ or Firefox 122+;
- Bluetooth turned on.

Linux: Mozilla bug 1895756, "Firefox lacks support for FIDO2 CDA cross-device authentication (Linux)", was closed as
a duplicate of bug 1543674. The bug reports that hybrid is available on recent macOS and Windows "because those
platforms supply it", and that a platform-independent implementation is tracked in 1543674. The page does not say
whether it has shipped (read 2026-12-21: <https://bugzilla.mozilla.org/show_bug.cgi?id=1895756>). So Firefox on Linux:
**unknown, not confirmed**. Chromium-based browsers on Linux: the bug says they offer the QR option, but it is a
reporter's observation on one version; no official statement was read: **unknown**.

Dates matter: these minimums come from vendor help pages and change; re-check before you publish a support table to
users.

## What to offer a phone that has no passkey for the site

The scan fails or shows an error when the phone holds no passkey for the site. A browser-level fallback that would
let the site name a URL for the phone to open is only a Chromium "Intent to Prototype" of 2026-05-05, as reported in
the design note (not re-read today: **unknown** whether it shipped; source:
<https://groups.google.com/a/chromium.org/g/blink-dev/c/sGm7WIm161w>). Do not depend on it. Offer instead, in this
order:

1. **Create a passkey on the phone first.** Text such as "Open the site on your phone, sign in, and add a passkey"
   next to the button. The application needs a signed-in "add a passkey" screen that works on a phone browser
   (`webauthn::RelyingParty::start_passkey_registration` and the `finish_` call).
2. **Keep the other sign-in methods visible** (password plus second factor, e-mail link, a federated sign-in), so a
   failed scan is not a dead end.
3. **Say what the button needs** on the page: Bluetooth on both devices, screen lock on the phone, an up-to-date
   browser. Show it after a failed attempt, since the browser does not tell the site why the ceremony failed.
4. **A shared or unsupported computer** (for example Firefox on Linux, above) gets a link to the other methods,
   not a retry loop. An own QR flow instead of hybrid is deliberately not recommended; see the design note, section 3b.

Count each failed passwordless attempt against the throttle as `PasswordlessError` documents.

## Checklist for the application

- [ ] Passkey sign-in with user verification and discoverable credentials works on one computer with a phone passkey.
- [ ] The attachment filter does not exclude cross-device authenticators.
- [ ] A "create a passkey on this phone" path exists and is linked from the sign-in screen.
- [ ] The sign-in screen keeps a method that needs no passkey.
- [ ] The support statements shown to users carry a date and are re-checked on a schedule.

## Sources

All read 2026-12-21.

1. passkeys.dev, terms: <https://passkeys.dev/docs/reference/terms/>
2. MDN, `PublicKeyCredentialRequestOptions` (`hints`, `transports`): <https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredentialRequestOptions>
3. Google Account Help, sign in with a passkey: <https://support.google.com/accounts/answer/13548313>
4. Apple Support, about passkeys: <https://support.apple.com/en-us/102195>
5. W3C, Web Authentication Level 3, Recommendation 2026-08-25: <https://www.w3.org/TR/webauthn-3/>
6. Mozilla Bugzilla 1895756: <https://bugzilla.mozilla.org/show_bug.cgi?id=1895756>
7. Chromium blink-dev, Intent to Prototype: WebAuthn Cross-Device Fallback URL Extension (2026-05-05; not re-read): <https://groups.google.com/a/chromium.org/g/blink-dev/c/sGm7WIm161w>
