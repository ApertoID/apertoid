# Changelog

All notable changes to the `apertoid` package are recorded here. This project
uses semantic versioning; while below 1.0.0, minor releases may carry small,
bounded breaking changes, called out explicitly.

## 0.2.1 - 2026-12-29

Security release. All users of `verify_request()` or `sig.verify()` should
upgrade. The drafts are not affected: they already require what is fixed here.

### Security

- Replay protection could be bypassed by changing the letter case of the nonce.
  `n=` was accepted in uppercase, while the signing input lowercases it, so a
  captured request with `n=a1b2...` rewritten as `n=A1B2...` still had a valid
  signature and looked new to the replay cache. Anyone able to capture a signed
  request could repeat it within the validity window. `n=` must now be 8 to 32
  lowercase hexadecimal characters, as the draft requires (`-sig` Section 2.3).
  Affects 0.1.0 and 0.2.0.
- A very long number in `t=` (request header) or `exp=` (DNS record) made
  verification raise `ValueError` instead of returning a result.
- With `DnsPythonResolver`, a name that DNS cannot represent, taken from the
  request header or from an `include=` tag, raised an exception instead of
  returning a result.

### Fixed

- Nonces of 17 to 32 characters, domains and selectors with a leading digit, and
  underscore-scoped domain labels are valid in the draft and are now accepted.
- Nonces shorter than 8 characters, `t=` with leading zeros or more than 20
  digits, names over the DNS length limits, and repeated header tags are not
  valid and are now `malformed`.
- `verify_request()` validates the whole header before any DNS lookup, in the
  order of the draft.

## 0.2.0 - 2026-08-14

### Breaking

- `sig.verify()` (and `verify_request()`) now reject a validity `window` outside
  60 to 600 seconds with a `ValueError`, raised at call time. Affects callers who
  pass a `window` outside that range; 0.1.0 accepted any integer. Callers using
  the default (300) or any value in range are unaffected. This is the only
  breaking change in this release.

### Added

- End-to-end verification (`apertoid.verify`): `verify_apertoid()` implements the
  DNS verification procedure (record lookup and Section 6.1 selection, revocation
  checked first, `include=` delegation with the Section 8 DoS limits, `exp`
  expiry, and URL matching), and `verify_request()` is the signature-to-DNS
  bridge that resolves the agent's key from DNS and then verifies the request
  signature. Both return a `VerificationResult` (`.outcome`, `.step`, `.policy`,
  `.pk`, `.signature_verified`).
- DNS transport (`apertoid.resolver`): the injectable `Resolver` protocol,
  `StaticResolver` (offline, for tests and self-contained use), `DnsPythonResolver`
  (live DNS, requires the optional `dnspython` package), and the `TxtLookup` /
  `LookupStatus` types.
- New exported symbols: `verify_apertoid`, `verify_request`, `VerificationResult`,
  `Outcome`, `Policy`, `Resolver`, `StaticResolver`, `TxtLookup`, `LookupStatus`,
  `DnsPythonResolver`.
- `sig.verify()` gained an optional `max_body_size` parameter: when set, a request
  body larger than the limit is rejected (new result value `body_too_large`)
  before the body is hashed, closing a body-hash denial-of-service vector. The
  result value only occurs when the parameter is set; existing callers are
  unaffected.
- Optional packaging extra `dns` (`pip install "apertoid[dns]"`) pulling in
  `dnspython` for `DnsPythonResolver`.

### Fixed

- Nonce-cache ordering: a request whose signature does not verify no longer
  inserts its nonce into the caller's replay cache. The nonce is checked
  read-only until the signature verifies, then inserted, so an unauthenticated
  request cannot burn a victim's nonce or flood the cache.

### Tests

- Added negative/adversarial cryptographic tests (tampered body/method/target,
  wrong key, expired and future timestamps, nonce reuse, flipped signature),
  body-size-guard tests, and validity-window-range tests.

### Notes

- No change to the parser's public API, diagnostic codes, or diagnostic message
  text since 0.1.0 (verified by comparison against the 0.1.0 tag).

## 0.1.0 - 2026-08-10

- Initial release: DNS TXT record parsing and validation (`apertoid.parser`) and
  HTTP request signing and local verification (`apertoid.sig`).
