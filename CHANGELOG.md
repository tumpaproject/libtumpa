# Changelog

## [Unreleased]

- Upgrade to wecanencrypt 0.19.0 and pgp 0.23.0. Revocation tests use rand 0.10.
- Generate all six post-quantum suites as V6 software keys. Resolve V6
  fingerprints for signing, verification, encryption and decryption.
- Skip smartcard discovery for post-quantum keys and reject explicit card
  operations before accessing hardware.
- Remove the obsolete dependency audit exceptions.

## [0.5.0] - 2026-12-10

### Breaking changes

- Key generation, software and card expiry updates, and key metadata now use
  `jiff::Timestamp` in place of `chrono::DateTime<Utc>`. Callers can use
  `jiff::Timestamp::now()` for the current time or parse an RFC 3339 string.

### Changed

- Update wecanencrypt to 0.18.0 and pgp to 0.22.0. Refresh the remaining
  compatible dependencies. Revocation tests use rand 0.8.8 for compatibility
  with pgp's signing API.
- Refresh the pinned GitHub Actions for CI, security audits, and publishing,
  and update sccache to 0.21.0.

## [0.4.6] - 2026-11-07

### Changed

- Update wecanencrypt to 0.17.0, pgp to 0.21, and dirs to 7.
- Refresh compatible dependencies in Cargo.lock.
