use std::net::Ipv4Addr;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use leyline_shared::StealthProfile;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::crypto::{fill_random, MasterKey};
use crate::fec::CausalFecParity;
use crate::ProtocolError;

const KIND_CLIENT_HELLO: u8 = 0xA1;
const KIND_SERVER_HELLO: u8 = 0xA2;
const KIND_TRANSPORT: u8 = 0xB0;

const STEALTH_PREFIX_LEN: usize = 9;
const OUTER_META_LEN: usize = 13;
const AEAD_TAG_LEN: usize = 16;
const MAX_AAD_LEN: usize = 1 + STEALTH_PREFIX_LEN + OUTER_META_LEN;

/// Application frame carried inside an authenticated ChaCha20-Poly1305 transport packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportFrame
{
    /// Encapsulated Layer-3 IPv4 packet (`UDP` or `ICMP`).
    DataIpv4(Vec<u8>),
    /// Encrypted tunnel latency probe carrying sender timestamp in microseconds.
    ProbePing(u64),
    /// Encrypted tunnel latency reply echoing the sender's timestamp in microseconds.
    ProbePong(u64),
    /// Stateless keepalive maintaining NAT/CGNAT/NAT64 bindings.
    Keepalive,
    /// Sequenced Layer-3 IPv4 packet used for Dual-Path deduplication and Tetrys causal FEC.
    SequencedIpv4
    {
        pkt_id: u64,
        request_downstream_fec: bool,
        packet: Vec<u8>,
    },
    /// Causal sliding-window parity frame (`0 ms` source delay) recovering single erasures.
    FecParity(CausalFecParity),
    /// Encrypted second-leg RTT probe asking the relay to measure latency to a public game IP:port.
    TargetProbeRequest
    {
        probe_id: u32,
        target_ip: Ipv4Addr,
        target_port: u16,
    },
    /// Second-leg RTT measurement returned from the relay node (`rtt_us` in microseconds).
    TargetProbeResponse
    {
        probe_id: u32,
        reachable: bool,
        rtt_us: u32,
    },
}

impl TransportFrame
{
    fn encode_inner(&self, pad_len: u8) -> Result<Vec<u8>, ProtocolError>
    {
        let (code, body_len) = match self
        {
            Self::DataIpv4(pkt) => (0x01u8, pkt.len()),
            Self::ProbePing(_) => (0x02u8, 8),
            Self::ProbePong(_) => (0x03u8, 8),
            Self::Keepalive => (0x04u8, 0),
            Self::SequencedIpv4 { packet, .. } => (0x05u8, 9 + packet.len()),
            Self::FecParity(p) => (0x06u8, 11 + p.xor_payload.len()),
            Self::TargetProbeRequest { .. } => (0x07u8, 10),
            Self::TargetProbeResponse { .. } => (0x08u8, 9),
        };

        let mut buf = Vec::with_capacity(2 + usize::from(pad_len) + body_len);
        buf.push(code);
        buf.push(pad_len);
        if pad_len > 0
        {
            let start = buf.len();
            buf.resize(start + usize::from(pad_len), 0);
            fill_random(&mut buf[start..])?;
        }
        match self
        {
            Self::DataIpv4(pkt) => buf.extend_from_slice(pkt),
            Self::ProbePing(ts) | Self::ProbePong(ts) => buf.extend_from_slice(&ts.to_be_bytes()),
            Self::Keepalive => {}
            Self::SequencedIpv4
            {
                pkt_id,
                request_downstream_fec,
                packet,
            } =>
            {
                buf.extend_from_slice(&pkt_id.to_be_bytes());
                buf.push(u8::from(*request_downstream_fec));
                buf.extend_from_slice(packet);
            }
            Self::FecParity(p) =>
            {
                buf.extend_from_slice(&p.base_pkt_id.to_be_bytes());
                buf.push(p.count);
                buf.extend_from_slice(&p.xor_lengths.to_be_bytes());
                buf.extend_from_slice(&p.xor_payload);
            }
            Self::TargetProbeRequest
            {
                probe_id,
                target_ip,
                target_port,
            } =>
            {
                buf.extend_from_slice(&probe_id.to_be_bytes());
                buf.extend_from_slice(&target_ip.octets());
                buf.extend_from_slice(&target_port.to_be_bytes());
            }
            Self::TargetProbeResponse
            {
                probe_id,
                reachable,
                rtt_us,
            } =>
            {
                buf.extend_from_slice(&probe_id.to_be_bytes());
                buf.push(u8::from(*reachable));
                buf.extend_from_slice(&rtt_us.to_be_bytes());
            }
        }
        Ok(buf)
    }

    fn decode_inner(plain: &[u8]) -> Result<Self, ProtocolError>
    {
        if plain.len() < 2
        {
            return Err(ProtocolError::MalformedPacket(
                "Truncated inner transport frame".to_string(),
            ));
        }
        let code = plain[0];
        let pad_len = usize::from(plain[1]);
        let payload_offset = 2 + pad_len;
        let body = plain.get(payload_offset..).ok_or_else(||
        {
            ProtocolError::MalformedPacket("Invalid inner padding length".to_string())
        })?;

        match code
        {
            0x01 => Ok(Self::DataIpv4(body.to_vec())),
            0x02 =>
            {
                let bytes: [u8; 8] = body.try_into().map_err(|_|
                {
                    ProtocolError::MalformedPacket("Invalid ProbePing timestamp length".to_string())
                })?;
                Ok(Self::ProbePing(u64::from_be_bytes(bytes)))
            }
            0x03 =>
            {
                let bytes: [u8; 8] = body.try_into().map_err(|_|
                {
                    ProtocolError::MalformedPacket("Invalid ProbePong timestamp length".to_string())
                })?;
                Ok(Self::ProbePong(u64::from_be_bytes(bytes)))
            }
            0x04 => Ok(Self::Keepalive),
            0x05 =>
            {
                if body.len() < 10
                {
                    return Err(ProtocolError::MalformedPacket(
                        "Truncated SequencedIpv4 frame".to_string(),
                    ));
                }
                let pkt_id = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let request_downstream_fec = body[8] != 0;
                Ok(Self::SequencedIpv4
                {
                    pkt_id,
                    request_downstream_fec,
                    packet: body[9..].to_vec(),
                })
            }
            0x06 =>
            {
                if body.len() < 12
                {
                    return Err(ProtocolError::MalformedPacket(
                        "Truncated FecParity frame".to_string(),
                    ));
                }
                let base_pkt_id = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let count = body[8];
                let xor_lengths = u16::from_be_bytes([body[9], body[10]]);
                Ok(Self::FecParity(CausalFecParity
                {
                    base_pkt_id,
                    count,
                    xor_lengths,
                    xor_payload: body[11..].to_vec(),
                }))
            }
            0x07 =>
            {
                if body.len() != 10
                {
                    return Err(ProtocolError::MalformedPacket(
                        "Invalid TargetProbeRequest length".to_string(),
                    ));
                }
                let probe_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let target_ip = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
                let target_port = u16::from_be_bytes([body[8], body[9]]);
                Ok(Self::TargetProbeRequest
                {
                    probe_id,
                    target_ip,
                    target_port,
                })
            }
            0x08 =>
            {
                if body.len() != 9
                {
                    return Err(ProtocolError::MalformedPacket(
                        "Invalid TargetProbeResponse length".to_string(),
                    ));
                }
                let probe_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                let reachable = body[4] != 0;
                let rtt_us = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
                Ok(Self::TargetProbeResponse
                {
                    probe_id,
                    reachable,
                    rtt_us,
                })
            }
            other => Err(ProtocolError::MalformedPacket(format!(
                "Unknown inner frame code {other:#x}"
            ))),
        }
    }
}

/// Decoded outer packet header peeked before looking up per-session keys on the relay server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OuterPacketHeader
{
    ClientHello,
    ServerHello,
    Transport
    {
        session_id: u32,
        seq: u64,
    },
}

struct StackAad
{
    bytes: [u8; MAX_AAD_LEN],
    len: usize,
}

impl StackAad
{
    fn as_slice(&self) -> &[u8]
    {
        &self.bytes[..self.len]
    }
}

fn compute_stealth_xor_mask(
    mask_key: &[u8; 32],
    quic_prefix: &[u8; STEALTH_PREFIX_LEN],
) -> [u8; OUTER_META_LEN]
{
    let mut h = Sha256::new();
    h.update(b"leyline-quic-short-mask:");
    h.update(mask_key);
    h.update(quic_prefix);
    let digest = h.finalize();
    let mut out = [0u8; OUTER_META_LEN];
    out.copy_from_slice(&digest[..OUTER_META_LEN]);
    out
}

fn build_quic_short_prefix(
    dcid: Option<&[u8; 8]>,
) -> Result<[u8; STEALTH_PREFIX_LEN], ProtocolError>
{
    let mut prefix = [0u8; STEALTH_PREFIX_LEN];
    fill_random(&mut prefix)?;
    // RFC 9000 Short Header: Header Form (bit 7) = 0, Fixed Bit (bit 6) = 1 -> 0x40..=0x5F.
    prefix[0] = 0x40 | (prefix[0] & 0x1F);
    if let Some(id) = dcid
    {
        prefix[1..9].copy_from_slice(id);
    }
    Ok(prefix)
}

fn stealth_random_pad_len() -> Result<u8, ProtocolError>
{
    let mut b = [0u8; 1];
    fill_random(&mut b)?;
    Ok(8 + (b[0] % 24))
}

fn build_aad(
    profile: StealthProfile,
    quic_prefix: Option<&[u8; STEALTH_PREFIX_LEN]>,
    unmasked_meta: &[u8; OUTER_META_LEN],
) -> StackAad
{
    let mut bytes = [0u8; MAX_AAD_LEN];
    let len = match (profile, quic_prefix)
    {
        (StealthProfile::Standard, _) =>
        {
            bytes[0] = 0x00;
            bytes[1..1 + OUTER_META_LEN].copy_from_slice(unmasked_meta);
            1 + OUTER_META_LEN
        }
        (StealthProfile::QuicMasque443, Some(pfx)) =>
        {
            bytes[0] = 0x01;
            bytes[1..1 + STEALTH_PREFIX_LEN].copy_from_slice(pfx);
            bytes[1 + STEALTH_PREFIX_LEN..MAX_AAD_LEN].copy_from_slice(unmasked_meta);
            MAX_AAD_LEN
        }
        (StealthProfile::QuicMasque443, None) =>
        {
            bytes[0] = 0x01;
            bytes[1..1 + OUTER_META_LEN].copy_from_slice(unmasked_meta);
            1 + OUTER_META_LEN
        }
    };
    StackAad
    {
        bytes,
        len,
    }
}

struct UnmaskedOuter<'a>
{
    quic_prefix: Option<[u8; STEALTH_PREFIX_LEN]>,
    meta: [u8; OUTER_META_LEN],
    body_and_tag: &'a [u8],
}

/// Peeks the outer packet type (and `session_id` / `seq` for transport packets) cleanly.
pub fn peek_outer_header(
    packet: &[u8],
    profile: StealthProfile,
    master_key: &MasterKey,
) -> Result<OuterPacketHeader, ProtocolError>
{
    let outer = split_and_unmask_outer(packet, profile, master_key)?;
    match outer.meta[0]
    {
        KIND_CLIENT_HELLO => Ok(OuterPacketHeader::ClientHello),
        KIND_SERVER_HELLO => Ok(OuterPacketHeader::ServerHello),
        KIND_TRANSPORT =>
        {
            let session_id =
                u32::from_be_bytes([outer.meta[1], outer.meta[2], outer.meta[3], outer.meta[4]]);
            let seq = u64::from_be_bytes([
                outer.meta[5],
                outer.meta[6],
                outer.meta[7],
                outer.meta[8],
                outer.meta[9],
                outer.meta[10],
                outer.meta[11],
                outer.meta[12],
            ]);
            Ok(OuterPacketHeader::Transport { session_id, seq })
        }
        other => Err(ProtocolError::MalformedPacket(format!(
            "Unrecognized outer packet kind {other:#x}"
        ))),
    }
}

fn split_and_unmask_outer<'a>(
    packet: &'a [u8],
    profile: StealthProfile,
    master_key: &MasterKey,
) -> Result<UnmaskedOuter<'a>, ProtocolError>
{
    let min_len = match profile
    {
        StealthProfile::Standard => OUTER_META_LEN + AEAD_TAG_LEN,
        StealthProfile::QuicMasque443 => STEALTH_PREFIX_LEN + OUTER_META_LEN + AEAD_TAG_LEN,
    };
    if packet.len() < min_len
    {
        return Err(ProtocolError::MalformedPacket(
            "UDP datagram shorter than minimum AEAD frame".to_string(),
        ));
    }

    match profile
    {
        StealthProfile::Standard =>
        {
            let mut meta = [0u8; OUTER_META_LEN];
            meta.copy_from_slice(&packet[..OUTER_META_LEN]);
            Ok(UnmaskedOuter
            {
                quic_prefix: None,
                meta,
                body_and_tag: &packet[OUTER_META_LEN..],
            })
        }
        StealthProfile::QuicMasque443 =>
        {
            if (packet[0] & 0xC0) != 0x40
            {
                return Err(ProtocolError::MalformedPacket(
                    "Invalid QUIC short-header stealth prefix".to_string(),
                ));
            }
            let mut pfx = [0u8; STEALTH_PREFIX_LEN];
            pfx.copy_from_slice(&packet[..STEALTH_PREFIX_LEN]);
            let mask = compute_stealth_xor_mask(master_key.stealth_mask_key(), &pfx);

            let mut meta = [0u8; OUTER_META_LEN];
            for i in 0..OUTER_META_LEN
            {
                meta[i] = packet[STEALTH_PREFIX_LEN + i] ^ mask[i];
            }
            Ok(UnmaskedOuter
            {
                quic_prefix: Some(pfx),
                meta,
                body_and_tag: &packet[STEALTH_PREFIX_LEN + OUTER_META_LEN..],
            })
        }
    }
}

fn encode_handshake(
    kind: u8,
    master_key: &MasterKey,
    profile: StealthProfile,
    session_id: u32,
    peer_nonce: &[u8; 16],
) -> Result<Vec<u8>, ProtocolError>
{
    let mut wire_nonce = [0u8; 12];
    fill_random(&mut wire_nonce)?;

    let mut unmasked_meta = [0u8; OUTER_META_LEN];
    unmasked_meta[0] = kind;
    unmasked_meta[1..13].copy_from_slice(&wire_nonce);

    let quic_prefix = match profile
    {
        StealthProfile::Standard => None,
        StealthProfile::QuicMasque443 => Some(build_quic_short_prefix(None)?),
    };

    let pad_len = match profile
    {
        StealthProfile::Standard => 0u8,
        StealthProfile::QuicMasque443 => stealth_random_pad_len()?,
    };

    let mut buffer = Vec::with_capacity(21 + usize::from(pad_len));
    buffer.extend_from_slice(&session_id.to_be_bytes());
    buffer.extend_from_slice(peer_nonce);
    buffer.push(pad_len);
    if pad_len > 0
    {
        let start = buffer.len();
        buffer.resize(start + usize::from(pad_len), 0);
        fill_random(&mut buffer[start..])?;
    }

    let aad = build_aad(profile, quic_prefix.as_ref(), &unmasked_meta);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key.as_bytes()));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&wire_nonce), aad.as_slice(), &mut buffer)
        .map_err(|_| ProtocolError::Crypto("Handshake AEAD encryption failed".to_string()))?;

    assemble_outer_wire(master_key, quic_prefix, &unmasked_meta, &buffer, &tag)
}

fn decode_handshake(
    expected_kind: u8,
    packet: &[u8],
    master_key: &MasterKey,
    profile: StealthProfile,
) -> Result<(u32, [u8; 16]), ProtocolError>
{
    let outer = split_and_unmask_outer(packet, profile, master_key)?;
    if outer.meta[0] != expected_kind
    {
        return Err(ProtocolError::MalformedPacket(
            "Unexpected handshake packet kind".to_string(),
        ));
    }
    if outer.body_and_tag.len() < 21 + AEAD_TAG_LEN
    {
        return Err(ProtocolError::MalformedPacket(
            "Truncated handshake ciphertext".to_string(),
        ));
    }

    let mut wire_nonce = [0u8; 12];
    wire_nonce.copy_from_slice(&outer.meta[1..13]);
    let aad = build_aad(profile, outer.quic_prefix.as_ref(), &outer.meta);

    let split_at = outer.body_and_tag.len() - AEAD_TAG_LEN;
    let mut plain = outer.body_and_tag[..split_at].to_vec();
    let tag = Tag::from_slice(&outer.body_and_tag[split_at..]);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key.as_bytes()));
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&wire_nonce), aad.as_slice(), &mut plain, tag)
        .map_err(|_| ProtocolError::AuthFailed)?;

    let session_id = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
    let mut peer_nonce = [0u8; 16];
    peer_nonce.copy_from_slice(&plain[4..20]);
    let pad_len = usize::from(plain[20]);
    let actual_len = plain.len();
    plain.zeroize();
    if actual_len != 21 + pad_len
    {
        peer_nonce.zeroize();
        return Err(ProtocolError::MalformedPacket(
            "Handshake padding length mismatch".to_string(),
        ));
    }
    Ok((session_id, peer_nonce))
}

fn assemble_outer_wire(
    master_key: &MasterKey,
    quic_prefix: Option<[u8; STEALTH_PREFIX_LEN]>,
    unmasked_meta: &[u8; OUTER_META_LEN],
    ciphertext: &[u8],
    tag: &Tag,
) -> Result<Vec<u8>, ProtocolError>
{
    let extra = if quic_prefix.is_some()
    {
        STEALTH_PREFIX_LEN
    }
    else
    {
        0
    };
    let mut out = Vec::with_capacity(extra + OUTER_META_LEN + ciphertext.len() + AEAD_TAG_LEN);
    if let Some(pfx) = quic_prefix
    {
        let mask = compute_stealth_xor_mask(master_key.stealth_mask_key(), &pfx);
        out.extend_from_slice(&pfx);
        for i in 0..OUTER_META_LEN
        {
            out.push(unmasked_meta[i] ^ mask[i]);
        }
    }
    else
    {
        out.extend_from_slice(unmasked_meta);
    }
    out.extend_from_slice(ciphertext);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

pub fn encode_client_hello(
    master_key: &MasterKey,
    profile: StealthProfile,
    session_id: u32,
    client_nonce: &[u8; 16],
) -> Result<Vec<u8>, ProtocolError>
{
    encode_handshake(
        KIND_CLIENT_HELLO,
        master_key,
        profile,
        session_id,
        client_nonce,
    )
}

pub fn decode_client_hello(
    packet: &[u8],
    master_key: &MasterKey,
    profile: StealthProfile,
) -> Result<(u32, [u8; 16]), ProtocolError>
{
    decode_handshake(KIND_CLIENT_HELLO, packet, master_key, profile)
}

pub fn encode_server_hello(
    master_key: &MasterKey,
    profile: StealthProfile,
    session_id: u32,
    server_nonce: &[u8; 16],
) -> Result<Vec<u8>, ProtocolError>
{
    encode_handshake(
        KIND_SERVER_HELLO,
        master_key,
        profile,
        session_id,
        server_nonce,
    )
}

pub fn decode_server_hello(
    packet: &[u8],
    master_key: &MasterKey,
    profile: StealthProfile,
) -> Result<(u32, [u8; 16]), ProtocolError>
{
    decode_handshake(KIND_SERVER_HELLO, packet, master_key, profile)
}

/// Encrypts a session `TransportFrame` using directional `tx_key` and monotonic `seq`.
pub fn encode_transport_frame(
    master_key: &MasterKey,
    tx_key: &[u8; 32],
    quic_dcid: &[u8; 8],
    profile: StealthProfile,
    session_id: u32,
    seq: u64,
    frame: &TransportFrame,
) -> Result<Vec<u8>, ProtocolError>
{
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&session_id.to_be_bytes());
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());

    let mut unmasked_meta = [0u8; OUTER_META_LEN];
    unmasked_meta[0] = KIND_TRANSPORT;
    unmasked_meta[1..5].copy_from_slice(&session_id.to_be_bytes());
    unmasked_meta[5..13].copy_from_slice(&seq.to_be_bytes());

    let quic_prefix = match profile
    {
        StealthProfile::Standard => None,
        StealthProfile::QuicMasque443 => Some(build_quic_short_prefix(Some(quic_dcid))?),
    };

    // Randomize keepalive/probe frame lengths in stealth mode while keeping data/FEC zero-pad for MTU headroom.
    let pad_len = match (profile, frame)
    {
        (
            StealthProfile::QuicMasque443,
            TransportFrame::DataIpv4(_)
            | TransportFrame::SequencedIpv4 { .. }
            | TransportFrame::FecParity(_),
        ) => 0,
        (StealthProfile::QuicMasque443, _) => stealth_random_pad_len()?,
        (StealthProfile::Standard, _) => 0,
    };

    let mut buffer = frame.encode_inner(pad_len)?;
    let aad = build_aad(profile, quic_prefix.as_ref(), &unmasked_meta);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(tx_key));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_slice(), &mut buffer)
        .map_err(|_| ProtocolError::Crypto("Transport AEAD encryption failed".to_string()))?;

    assemble_outer_wire(master_key, quic_prefix, &unmasked_meta, &buffer, &tag)
}

/// Decrypts and authenticates an incoming session `TransportFrame` using directional `rx_key`.
pub fn decode_transport_frame(
    packet: &[u8],
    master_key: &MasterKey,
    rx_key: &[u8; 32],
    profile: StealthProfile,
) -> Result<(u32, u64, TransportFrame), ProtocolError>
{
    let outer = split_and_unmask_outer(packet, profile, master_key)?;
    if outer.meta[0] != KIND_TRANSPORT
    {
        return Err(ProtocolError::MalformedPacket(
            "Expected transport packet kind".to_string(),
        ));
    }
    if outer.body_and_tag.len() < 2 + AEAD_TAG_LEN
    {
        return Err(ProtocolError::MalformedPacket(
            "Truncated transport ciphertext".to_string(),
        ));
    }

    let session_id =
        u32::from_be_bytes([outer.meta[1], outer.meta[2], outer.meta[3], outer.meta[4]]);
    let seq = u64::from_be_bytes([
        outer.meta[5],
        outer.meta[6],
        outer.meta[7],
        outer.meta[8],
        outer.meta[9],
        outer.meta[10],
        outer.meta[11],
        outer.meta[12],
    ]);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&outer.meta[1..13]);
    let aad = build_aad(profile, outer.quic_prefix.as_ref(), &outer.meta);

    let split_at = outer.body_and_tag.len() - AEAD_TAG_LEN;
    let mut plain = outer.body_and_tag[..split_at].to_vec();
    let tag = Tag::from_slice(&outer.body_and_tag[split_at..]);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(rx_key));
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad.as_slice(), &mut plain, tag)
        .map_err(|_| ProtocolError::AuthFailed)?;

    let frame = TransportFrame::decode_inner(&plain)?;
    Ok((session_id, seq, frame))
}
