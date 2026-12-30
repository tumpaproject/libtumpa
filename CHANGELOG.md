# Changelog

## [0.5.3] - 2026-12-30

### Changed

- Upgrade wecanencrypt from 0.20.0 to 0.20.1. Its `get_ssh_pubkey` now
  returns an error if the comment contains control characters.

### Security

- Report the fingerprint of the key that verified a signature.
  `verify_detached` and `verify_inline` previously copied the first
  fingerprint named inside the signature, so a signer whose key was in the
  keystore could claim the fingerprint of a key that was not.
- Apply the same checks in `verify_inline` as in `verify_detached`. Expired
  and future-dated signatures, and signatures from subkeys that may not
  sign or lack a valid back-signature, are now `Bad`.
- Remove control characters from user IDs in `describe::format_key_info`,
  and from unknown key identifiers in `KeyNotFound` errors.
- `sanitize_uid_for_status` also removes Unicode line and paragraph
  separators and bidirectional embedding, override and isolate characters.

## [0.5.2] - 2026-12-29

### Changed

- Upgrade wecanencrypt from 0.19.1 to 0.20.0. Opening an existing keystore
  automatically migrates it to schema v10, rebuilding the subkey index and
  refreshing cached user IDs, expiry dates and revocation status.
- Resolve signer and recipient email addresses using the same selection
  rules for ambiguous matches. Fetch key bytes only after finding a single
  key usable for the requested operation.
- Share signing fallback, recipient preparation, signer lookup and key
  updates across software and smartcard operations. Consolidate verifier
  fingerprint selection and keyserver error handling.

### Fixed

- Skip revoked subkeys when renewing a key and its subkeys together, both
  in software and on smartcards. Explicitly requesting renewal of a revoked
  subkey still fails.

### Security

- Require verified subkey bindings, including back-signatures for signing
  subkeys, when indexing keys.
- Limit decompressed messages to 64 MiB during software and card decryption.
- Report a single error for invalid ciphertext during smartcard decryption
  while preserving distinct PIN and connection errors.
- Require direct HTTPS for WKD lookups and a live, self-certified user ID
  matching the requested email address.

## [0.5.1] - 2026-12-21

### Added

- Generate all six post-quantum suites as V6 software keys. Resolve V6
  fingerprints for signing, verification, encryption and decryption.

### Fixed

- Refresh cached V4 key expirations when opening existing keystores. Adding
  a user ID no longer restores an expired certification's key lifetime
  when another user ID remains valid without an expiry.
- Require a live, verified self-signature for V4 data signing.
- Skip smartcard discovery for post-quantum keys and reject explicit card
  operations before accessing hardware.

### Changed

- Upgrade to wecanencrypt 0.19.1 and pgp 0.23.0. Refresh compatible
  dependencies and use rand 0.10 for revocation tests.
- Update sccache to 0.22.0 and softprops/action-gh-release to 3.1.0.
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
