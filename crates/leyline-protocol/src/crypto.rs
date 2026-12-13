use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::ProtocolError;

/// Redacted, zeroize-on-drop 256-bit master key paired with its precomputed stealth header mask key.
#[derive(Clone)]
pub struct MasterKey
{
    raw: [u8; 32],
    stealth_mask: [u8; 32],
}

impl MasterKey
{
    pub fn as_bytes(&self) -> &[u8; 32]
    {
        &self.raw
    }

    pub fn stealth_mask_key(&self) -> &[u8; 32]
    {
        &self.stealth_mask
    }
}

impl fmt::Debug for MasterKey
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.write_str("MasterKey(<redacted-256bit>)")
    }
}

impl Drop for MasterKey
{
    fn drop(&mut self)
    {
        self.raw.zeroize();
        self.stealth_mask.zeroize();
    }
}

/// Derives a 256-bit `MasterKey` (and cached stealth header mask key) from an operator PSK.
pub fn derive_master_key(psk_passphrase: &str) -> Result<MasterKey, ProtocolError>
{
    let trimmed = psk_passphrase.trim();
    if trimmed.len() < 8
    {
        return Err(ProtocolError::InvalidKey(
            "Relay PSK must be at least 8 characters".to_string(),
        ));
    }

    let mut hasher = Sha256::new();
    hasher.update(b"leyline-relay-master-psk-v1:");
    hasher.update(trimmed.as_bytes());
    let raw: [u8; 32] = hasher.finalize().into();
    let stealth_mask = derive_stealth_mask_key(&raw);

    Ok(MasterKey
    {
        raw,
        stealth_mask,
    })
}

/// Derives a 32-byte key used to mask outer metadata bytes in `QuicMasque443` stealth mode.
pub fn derive_stealth_mask_key(master_key_bytes: &[u8; 32]) -> [u8; 32]
{
    let mut hasher = Sha256::new();
    hasher.update(b"leyline-stealth-hdr-mask-v1:");
    hasher.update(master_key_bytes);
    hasher.finalize().into()
}

/// Directional per-session AEAD keys preventing reflection attacks and counter-reset nonce reuse.
/// Redacts key bytes from `Debug` output and wipes key material from RAM on `Drop`.
#[derive(Clone)]
pub struct DirectionalSessionKeys
{
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub quic_dcid: [u8; 8],
}

impl fmt::Debug for DirectionalSessionKeys
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("DirectionalSessionKeys")
            .field("tx_key", &"<redacted-256bit>")
            .field("rx_key", &"<redacted-256bit>")
            .field("quic_dcid", &self.quic_dcid)
            .finish()
    }
}

impl Drop for DirectionalSessionKeys
{
    fn drop(&mut self)
    {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
        self.quic_dcid.zeroize();
    }
}

pub fn derive_session_keys(
    master_key: &MasterKey,
    session_id: u32,
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
    is_client: bool,
) -> DirectionalSessionKeys
{
    let derive = |label: &[u8]| -> [u8; 32]
    {
        let mut h = Sha256::new();
        h.update(label);
        h.update(master_key.as_bytes());
        h.update(session_id.to_be_bytes());
        h.update(client_nonce);
        h.update(server_nonce);
        h.finalize().into()
    };

    let mut c2s = derive(b"leyline-session-c2s-v1:");
    let mut s2c = derive(b"leyline-session-s2c-v1:");
    let mut dcid_full = derive(b"leyline-quic-dcid-v1:");
    let mut quic_dcid = [0u8; 8];
    quic_dcid.copy_from_slice(&dcid_full[..8]);
    dcid_full.zeroize();

    let (tx_key, rx_key) = if is_client
    {
        (c2s, s2c)
    }
    else
    {
        (s2c, c2s)
    };
    c2s.zeroize();
    s2c.zeroize();

    DirectionalSessionKeys
    {
        tx_key,
        rx_key,
        quic_dcid,
    }
}

/// Fills `dest` with OS cryptographically secure random bytes (`getrandom`).
pub fn fill_random(dest: &mut [u8]) -> Result<(), ProtocolError>
{
    getrandom::getrandom(dest)
        .map_err(|e| ProtocolError::Crypto(format!("OS CSPRNG failure: {e}")))
}
