pub mod crypto;
pub mod ip_codec;
pub mod replay;
pub mod wire;

use std::fmt;
use std::net::Ipv4Addr;

use leyline_shared::StealthProfile;

pub const DEFAULT_RELAY_PORT: u16 = StealthProfile::Standard.default_port();
pub const DEFAULT_DEV_PSK: &str = "leyline-dev-shared-key-2026";
/// RFC 2544 isolated benchmark IPv4 address used for safe live Wintun & encrypted relay `/32` self-tests.
pub const SELF_TEST_VERIFY_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 254);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError
{
    InvalidKey(String),
    MalformedPacket(String),
    OversizedPacket(usize),
    AuthFailed,
    ReplayRejected(u64),
    Crypto(String),
}

impl fmt::Display for ProtocolError
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::InvalidKey(msg) => write!(f, "Invalid key: {msg}"),
            Self::MalformedPacket(msg) => write!(f, "Malformed packet: {msg}"),
            Self::OversizedPacket(len) => write!(f, "Oversized packet ({len} bytes)"),
            Self::AuthFailed => write!(f, "ChaCha20-Poly1305 AEAD authentication failed"),
            Self::ReplayRejected(seq) => write!(f, "Replay window rejected sequence {seq}"),
            Self::Crypto(msg) => write!(f, "Crypto failure: {msg}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

pub use crypto::{
    derive_master_key, derive_session_keys, derive_stealth_mask_key, fill_random,
    DirectionalSessionKeys, MasterKey,
};
pub use ip_codec::{
    build_ipv4_icmp_echo_reply, build_ipv4_udp_packet, internet_checksum,
    internet_checksum_slices, parse_ipv4_udp_packet, ParsedIpv4UdpPacket,
};
pub use replay::ReplayWindow;
pub use wire::{
    decode_client_hello, decode_server_hello, decode_transport_frame, encode_client_hello,
    encode_server_hello, encode_transport_frame, peek_outer_header, OuterPacketHeader,
    TransportFrame,
};

#[cfg(test)]
mod tests
{
    use std::net::Ipv4Addr;

    use leyline_shared::StealthProfile;

    use super::*;

    #[test]
    fn handshake_and_directional_transport_roundtrip_in_both_profiles()
    {
        let master = derive_master_key("super-secret-genshin-relay-key").unwrap();
        let wrong_master = derive_master_key("wrong-secret-genshin-relay-key").unwrap();

        for profile in [StealthProfile::Standard, StealthProfile::QuicMasque443]
        {
            let client_nonce = [0x11u8; 16];
            let server_nonce = [0x22u8; 16];
            let session_id = 0xCAFE_BABEu32;

            let ch = encode_client_hello(&master, profile, session_id, &client_nonce).unwrap();
            if profile == StealthProfile::QuicMasque443
            {
                // First byte mimics RFC 9000 QUIC v1 Short Header (01xxxxxx).
                assert_eq!(ch[0] & 0xC0, 0x40);
            }
            assert_eq!(
                peek_outer_header(&ch, profile, &master).unwrap(),
                OuterPacketHeader::ClientHello
            );
            assert!(decode_client_hello(&ch, &wrong_master, profile).is_err());

            let (dec_sid, dec_cn) = decode_client_hello(&ch, &master, profile).unwrap();
            assert_eq!(dec_sid, session_id);
            assert_eq!(dec_cn, client_nonce);

            let sh = encode_server_hello(&master, profile, session_id, &server_nonce).unwrap();
            let (dec_sid2, dec_sn) = decode_server_hello(&sh, &master, profile).unwrap();
            assert_eq!(dec_sid2, session_id);
            assert_eq!(dec_sn, server_nonce);

            let client_keys =
                derive_session_keys(&master, session_id, &client_nonce, &server_nonce, true);
            let server_keys =
                derive_session_keys(&master, session_id, &client_nonce, &server_nonce, false);

            let inner_udp = build_ipv4_udp_packet(
                Ipv4Addr::new(10, 66, 66, 2),
                Ipv4Addr::new(47, 253, 64, 230),
                54321,
                22101,
                46 << 2,
                b"kcp-combat-frame",
            )
            .unwrap();

            let wire_pkt = encode_transport_frame(
                &master,
                &client_keys.tx_key,
                &client_keys.quic_dcid,
                profile,
                session_id,
                1,
                &TransportFrame::DataIpv4(inner_udp.clone()),
            )
            .unwrap();

            // Reflection attack check: client cannot decrypt its own outbound frame with client rx_key.
            assert!(
                decode_transport_frame(&wire_pkt, &master, &client_keys.rx_key, profile).is_err()
            );

            let (rx_sid, rx_seq, rx_frame) =
                decode_transport_frame(&wire_pkt, &master, &server_keys.rx_key, profile).unwrap();
            assert_eq!(rx_sid, session_id);
            assert_eq!(rx_seq, 1);
            assert_eq!(rx_frame, TransportFrame::DataIpv4(inner_udp.clone()));

            let parsed_udp = parse_ipv4_udp_packet(&inner_udp).unwrap();
            assert_eq!(parsed_udp.src_port, 54321);
            assert_eq!(parsed_udp.dst_port, 22101);
            assert_eq!(parsed_udp.payload, b"kcp-combat-frame");
        }
    }

    #[test]
    fn replay_window_blocks_duplicates_and_stale_sequences()
    {
        let mut win = ReplayWindow::new();
        assert!(!win.check_and_accept(0));
        assert!(win.check_and_accept(1));
        assert!(!win.check_and_accept(1));
        assert!(win.check_and_accept(2));
        assert!(win.check_and_accept(70));
        assert!(!win.check_and_accept(2));
        assert!(win.check_and_accept(20));
        assert!(!win.check_and_accept(20));
    }

    #[test]
    fn redacts_secret_keys_in_debug_and_checksums_split_odd_slices()
    {
        let master = derive_master_key("super-secret-genshin-relay-key").unwrap();
        let keys = derive_session_keys(&master, 42, &[1u8; 16], &[2u8; 16], true);
        let master_dbg = format!("{master:?}");
        let keys_dbg = format!("{keys:?}");
        assert!(master_dbg.contains("<redacted-256bit>"));
        assert!(keys_dbg.contains("<redacted-256bit>"));

        let full = b"genshin-odd-boundary-udp-payload!";
        assert_eq!(
            internet_checksum(full),
            internet_checksum_slices(&[&full[..3], &full[3..10], &full[10..]])
        );
    }
}
