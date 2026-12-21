//! Smartcard operations.
//!
//! Wraps `wecanencrypt::card` with tumpa-specific conveniences: bitmask-
//! driven upload, card↔key linking persisted in the keystore's `card_keys`
//! table, high-level expiry updates that also touch the keystore.
//!
//! Ported from `tumpa/src-tauri/src/commands/card.rs`.

pub mod admin;
pub mod expiry;
pub mod link;
#[cfg(feature = "card-mobile")]
pub mod mobile;
pub mod upload;

/// Re-export of `wecanencrypt::card::external` so mobile consumers
/// (e.g. tumpa's `card_bridge` module) can register a backend
/// provider without taking a direct dep on wecanencrypt.
#[cfg(feature = "card-mobile")]
pub use wecanencrypt::card::external;

/// Re-export of the wecanencrypt error types needed inside a provider
/// closure registered via `external::set_backend_provider`. The
/// callback signature requires `wecanencrypt::error::Error` as the
/// error type, and that's not one of the types libtumpa otherwise
/// surfaces, so we make it accessible here specifically for mobile.
#[cfg(feature = "card-mobile")]
pub use wecanencrypt::card::CardError as WecanencryptCardError;
#[cfg(feature = "card-mobile")]
pub use wecanencrypt::Error as WecanencryptError;

// Note: `wecanencrypt::card::reset_card` is intentionally NOT
// re-exported. It is destructive (TERMINATE DF + factory reset) and
// silently targets the first enumerated reader when `ident` is `None`,
// which would defeat the multi-card guarantee that
// `card::admin::factory_reset_card` (the wrapped, guarded entry point)
// is built to enforce. Consumers who need a factory reset must go
// through the guarded wrapper.
pub use wecanencrypt::card::{
    get_card_details, CardInfo, CardKeyMatch, CardSummary, KeySlot, TouchMode,
};
use wecanencrypt::KeyInfo;

// Card enumeration is PCSC-only. Under `card-mobile` the mobile UI
// establishes a single session explicitly via the tauri plugin, so
// these aren't needed.
#[cfg(feature = "card")]
pub use wecanencrypt::card::{is_card_connected, list_all_cards};

use crate::error::{Error, Result};

/// Which key slot to target during upload / admin / expiry operations.
pub use wecanencrypt::card::upload::CardKeySlot;

/// Reject software-only certificates before accessing a card. Check subkeys
/// too, since the Ed25519 migration suite has a classical primary key.
pub fn ensure_card_supported(info: &KeyInfo) -> Result<()> {
    let algorithms = std::iter::once(info.primary_algorithm_detail)
        .chain(info.subkeys.iter().map(|sk| sk.algorithm_detail));
    for algorithm in algorithms {
        if crate::key::is_pqc_algorithm(algorithm) {
            return Err(Error::CardUnsupportedAlgorithm {
                card: "OpenPGP smartcard".into(),
                algorithm: algorithm.to_string(),
            });
        }
    }
    Ok(())
}

pub(crate) fn check_card_key(data: &[u8]) -> Result<()> {
    ensure_card_supported(&wecanencrypt::parse_key_bytes(data, true)?)
}

// Keep the original wecanencrypt result type for the low-level card API.
fn check_public_key(public_key: &[u8]) -> wecanencrypt::Result<()> {
    ensure_card_supported(&wecanencrypt::parse_key_bytes(public_key, true)?)
        .map_err(|e| wecanencrypt::Error::UnsupportedAlgorithm(e.to_string()))
}

/// Sign with a hardware-supported certificate.
pub fn sign_bytes_detached_on_card(
    data: &[u8],
    public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
) -> wecanencrypt::Result<String> {
    check_public_key(public_key)?;
    wecanencrypt::card::sign_bytes_detached_on_card(data, public_key, pin, ident)
}

/// Decrypt with a hardware-supported certificate.
pub fn decrypt_bytes_on_card(
    data: &[u8],
    public_key: &[u8],
    pin: &[u8],
    ident: Option<&str>,
) -> wecanencrypt::Result<Vec<u8>> {
    check_public_key(public_key)?;
    wecanencrypt::card::decrypt_bytes_on_card(data, public_key, pin, ident)
}

/// Software-only certificates have no matching cards.
#[cfg(feature = "card")]
pub fn find_cards_for_key(key_data: &[u8]) -> wecanencrypt::Result<Vec<CardKeyMatch>> {
    if ensure_card_supported(&wecanencrypt::parse_key_bytes(key_data, true)?).is_err() {
        return Ok(Vec::new());
    }
    wecanencrypt::card::find_cards_for_key(key_data)
}

/// Assert that the card we are about to operate on is unambiguous:
///
/// - At least one OpenPGP card must be connected.
/// - If `expected_ident` is `Some`, that specific card must be among the
///   connected cards.
/// - If `expected_ident` is `None`, there must be exactly one card
///   connected. Calling a card operation with `ident = None` while
///   multiple cards are plugged in is rejected rather than silently
///   targeting whichever card `wecanencrypt::card` happens to pick up
///   first; this matters for destructive operations (admin PIN change,
///   card reset, key upload) where writing to the wrong card can leak
///   credentials or wipe a user's key material.
#[cfg(feature = "card")]
pub(crate) fn require_safe_implicit_card_target(expected_ident: Option<&str>) -> Result<()> {
    let cards = list_all_cards().map_err(|e| Error::Card(e.to_string()))?;
    if cards.is_empty() {
        return Err(Error::CardNotConnected);
    }

    match expected_ident {
        Some(ident) => {
            // Caller picked the target card explicitly — that disambiguates
            // multi-card setups, so only check that the named card is
            // actually connected.
            if !cards.iter().any(|card| card.ident == ident) {
                return Err(Error::Card(format!("card {ident} is not connected")));
            }
        }
        None => {
            // No target given — refuse to guess when multiple cards are
            // plugged in, since wecanencrypt would silently pick the first
            // enumerated reader and a destructive op could hit the wrong
            // card.
            if cards.len() > 1 {
                let connected = cards
                    .iter()
                    .map(|card| card.ident.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(Error::Card(format!(
                    "multiple cards connected ({connected}); \
                     pass an ident to pick one"
                )));
            }
        }
    }

    Ok(())
}

/// Mobile variant of [`require_safe_implicit_card_target`]. Always
/// succeeds — mobile transports (NFC / USB) only expose one active
/// card session at a time, so the multi-card ambiguity this check
/// guards against on desktop can't arise. The backend provider in
/// `wecanencrypt::card::external` is responsible for rejecting a
/// mismatched `ident` if one is provided.
#[cfg(all(feature = "card-mobile", not(feature = "card")))]
pub(crate) fn require_safe_implicit_card_target(_expected_ident: Option<&str>) -> Result<()> {
    Ok(())
}
