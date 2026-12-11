//! iroh plumbing shared by pairing and the connection actor

use std::{sync::Arc, time::Duration};

use companion_wire::MAX_BODY_BYTES;
use iroh::{
    Endpoint, SecretKey,
    endpoint::{Connection, presets},
};
use rustls::{NamedGroup, crypto::CryptoProvider};
use serde::{Serialize, de::DeserializeOwned};

/// How long one dial may take before it counts as failed
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

/// The TLS provider of the phone's iroh endpoint: aws-lc-rs with X25519 as the
/// first key share and the post-quantum hybrid last, still offered
///
/// iroh 1.7's `tls-aws-lc-rs` feature enables rustls's `prefer-post-quantum`,
/// which leads with X25519MLKEM768; n0's relays abort the QUIC address
/// discovery handshake of such a ClientHello, leaving the phone without its
/// public address
fn endpoint_crypto() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    // a stable sort keeps the classical groups' own order
    provider
        .kx_groups
        .sort_by_key(|group| group.name() == NamedGroup::X25519MLKEM768);

    Arc::new(provider)
}

/// An endpoint as `key` that only dials: the phone accepts nothing
///
/// With `discovery` it uses n0's relays and DNS, so it finds the gateway by
/// id alone, also off the home network; without, it reaches only the
/// addresses the invite carried
pub async fn bind(key: SecretKey, discovery: bool) -> Result<Endpoint, String> {
    let builder = if discovery {
        Endpoint::builder(presets::N0)
    } else {
        Endpoint::builder(presets::Minimal)
    };

    builder
        .secret_key(key)
        .crypto_provider(endpoint_crypto())
        .bind()
        .await
        .map_err(|error| format!("cannot start iroh: {error}"))
}

/// Sends `request` on a new stream and reads the one answer
pub async fn ask<R: DeserializeOwned>(
    connection: &Connection,
    request: &impl Serialize,
) -> Result<R, String> {
    let request = serde_json::to_vec(request).map_err(|error| error.to_string())?;
    let (mut send, mut receive) = connection
        .open_bi()
        .await
        .map_err(|error| error.to_string())?;
    send.write_all(&request)
        .await
        .map_err(|error| error.to_string())?;
    send.finish().map_err(|error| error.to_string())?;
    let body = receive
        .read_to_end(MAX_BODY_BYTES)
        .await
        .map_err(|error| error.to_string())?;

    serde_json::from_slice(&body).map_err(|error| format!("malformed answer: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The phone's endpoint leads with X25519 and still offers the post-quantum hybrid
    #[test]
    fn phone_endpoints_lead_with_x25519() {
        let groups: Vec<_> = endpoint_crypto()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();

        assert_eq!(groups.first(), Some(&NamedGroup::X25519), "{groups:?}");
        assert_eq!(
            groups.last(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
    }
}
