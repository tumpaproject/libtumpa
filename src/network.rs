//! Network operations: WKD fetch and keys.openpgp.org (VKS) upload/verify.
//!
//! Ported from `tumpa/src-tauri/src/commands/keyserver.rs` and
//! `tumpa-cli/src/keystore.rs::cmd_fetch`.
//!
//! Enable with the `network` Cargo feature.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use wecanencrypt::KeyStore;

use crate::error::{Error, Result};

const VKS_UPLOAD_URL: &str = "https://keys.openpgp.org/vks/v1/upload";
const VKS_REQUEST_VERIFY_URL: &str = "https://keys.openpgp.org/vks/v1/request-verify";
const DEFAULT_TIMEOUT_SECS: u64 = 30;

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(DEFAULT_TIMEOUT_SECS))
        .build()
        .map_err(|e| Error::Network(format!("http client: {e}")))
}

/// Result of uploading a key to keys.openpgp.org.
#[derive(Debug, Clone, Serialize)]
pub struct VksUploadResult {
    pub fingerprint: String,
    /// Per-email verification status returned by the VKS API
    /// (`unpublished`, `published`, `revoked`, `pending`).
    pub email_status: Vec<EmailStatus>,
    pub token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmailStatus {
    pub email: String,
    pub status: String,
}

#[derive(Deserialize)]
struct VksUploadResponse {
    key_fpr: String,
    status: HashMap<String, String>,
    token: String,
}

async fn post_vks(
    url: &str,
    body: serde_json::Value,
    operation: &str,
) -> Result<reqwest::Response> {
    let resp = http_client()?
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| Error::Network(format!("{operation}: {e}")))?;
    check_response(resp).await
}

async fn check_response(resp: reqwest::Response) -> Result<reqwest::Response> {
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(Error::Network(format!("{status}: {text}")));
    }
    Ok(resp)
}

/// Upload the ASCII-armored public key for `fingerprint` to keys.openpgp.org.
///
/// After the upload, each email address needs to be verified via the token
/// returned by this call — see [`request_verification`].
///
/// This variant holds `&KeyStore` across the HTTP await, so the returned
/// future is **not `Send`** (rusqlite's `Connection` contains `RefCell`s).
/// If the caller needs a `Send` future — typically async Tauri commands,
/// which require `Send` because they're dispatched through a runtime
/// worker pool — use [`vks_upload_armored`] instead: export the armored
/// key under the keystore lock, drop the lock, and pass the string here.
pub async fn vks_upload(store: &KeyStore, fingerprint: &str) -> Result<VksUploadResult> {
    let armored = crate::key::export_public_armored(store, fingerprint)?;
    vks_upload_armored(&armored).await
}

/// Upload an already-armored public key to keys.openpgp.org.
///
/// This is the `Send`-friendly counterpart to [`vks_upload`]. The caller
/// is responsible for producing the armored text (usually via
/// [`crate::key::export_public_armored`]) before invoking this function,
/// which avoids keeping a `&KeyStore` (and therefore a rusqlite handle)
/// alive across the async HTTP round-trip.
pub async fn vks_upload_armored(armored: &str) -> Result<VksUploadResult> {
    let body = serde_json::json!({ "keytext": armored });
    let resp = post_vks(VKS_UPLOAD_URL, body, "upload").await?;

    let vks: VksUploadResponse = resp
        .json()
        .await
        .map_err(|e| Error::Network(format!("parse response: {e}")))?;

    Ok(VksUploadResult {
        fingerprint: vks.key_fpr,
        email_status: vks
            .status
            .into_iter()
            .map(|(email, status)| EmailStatus { email, status })
            .collect(),
        token: vks.token,
    })
}

/// Request that keys.openpgp.org send a verification email for `email`,
/// authorized by the `token` returned from [`vks_upload`].
pub async fn request_verification(token: &str, email: &str) -> Result<()> {
    let body = serde_json::json!({
        "token": token,
        "addresses": [email],
    });

    post_vks(VKS_REQUEST_VERIFY_URL, body, "request-verify").await?;
    Ok(())
}

/// Fetch a certificate by email via WKD and import it into `store`.
///
/// [`wecanencrypt::fetch_key_by_email`] connects directly over HTTPS without
/// system proxies. It requires a live, self-certified user ID matching
/// `email` and returns the complete certificate, including other user IDs.
pub fn wkd_fetch_and_import(store: &KeyStore, email: &str) -> Result<String> {
    let data = wecanencrypt::fetch_key_by_email(email)
        .map_err(|e| Error::Network(format!("fetch_key_by_email: {e}")))?;
    let fp = store
        .import_key(&data)
        .map_err(|e| Error::KeyStore(format!("import_key: {e}")))?;
    Ok(fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vks_response_preserves_success_body_and_reports_error_details() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let success = http::Response::builder()
                .status(201)
                .body("uploaded")
                .unwrap();
            let response = check_response(success.into()).await.unwrap();
            assert_eq!(response.text().await.unwrap(), "uploaded");

            let failure = http::Response::builder()
                .status(400)
                .body("invalid key")
                .unwrap();
            let err = check_response(failure.into()).await.unwrap_err();
            assert!(matches!(err, Error::Network(msg) if msg == "400 Bad Request: invalid key"));
        });
    }
}
