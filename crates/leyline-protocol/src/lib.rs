pub mod crypto;
pub mod fec;
pub mod ip_codec;
pub mod replay;
pub mod wire;

use std::fmt;
use std::net::Ipv4Addr;

use leyline_shared::StealthProfile;

pub const DEFAULT_RELAY_PORT: u16 = StealthProfile::Standard.default_port();
pub const DEFAULT_DEV_PSK: &str = "leyline-dev-shared-key-2026";
/// Clamped Layer-3 tunnel MTU leaving safe headroom for `QuicMasque443` + `FecParity` + IPv6/UDP (`<= 1420 B`).
pub const DEFAULT_TUNNEL_MTU: u32 = 1320;
/// Outer IPv6 (40 B) + UDP (8 B) header overhead used to verify path-MTU headroom.
pub const OUTER_IPV6_UDP_OVERHEAD_BYTES: usize = 48;
/// Conservative mobile/PPPoE/IPv6 path-MTU ceiling avoiding silent fragmentation or parity drops.
pub const MAX_SAFE_OUTER_PACKET_BYTES: usize = 1420;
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
pub use fec::{
    CausalFecDecoder, CausalFecEncoder, CausalFecParity, SequencedIngestOutcome,
    DEFAULT_FEC_STRIDE, DEFAULT_FEC_WINDOW,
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
        assert!(win.check_and_accept(140));
        assert!(!win.check_and_accept(2));
        assert!(win.check_and_accept(40));
        assert!(!win.check_and_accept(40));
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

    #[test]
    fn tetrys_causal_fec_recovers_variable_length_erasures_and_chained_windows()
    {
        // Window = 4, Stride = 2 -> overlapping sliding windows [1,2], [1,2,3,4], [3,4,5,6]
        let mut enc = CausalFecEncoder::new(4, 2);
        let mut dec = CausalFecDecoder::new();

        let p1 = b"kcp-short-1".to_vec();
        let p2 = b"kcp-longer-skill-cast-packet-2".to_vec();
        let p3 = b"kcp-burst-elemental-frame-number-3-with-different-size".to_vec();
        let p4 = b"kcp-tiny-4".to_vec();
        let p5 = b"kcp-movement-update-5".to_vec();
        let p6 = b"kcp- elemental-reaction-trigger-6".to_vec();

        assert!(enc.record_sent_and_maybe_encode(1, &p1).is_none());
        let par_12 = enc.record_sent_and_maybe_encode(2, &p2).unwrap();
        assert!(enc.record_sent_and_maybe_encode(3, &p3).is_none());
        let par_1234 = enc.record_sent_and_maybe_encode(4, &p4).unwrap();
        assert!(enc.record_sent_and_maybe_encode(5, &p5).is_none());
        let par_3456 = enc.record_sent_and_maybe_encode(6, &p6).unwrap();

        let _ = par_12;

        // Simulate packets #3 and #5 both dropping on lossy Wi-Fi, with par_1234 arriving before #4.
        assert!(dec.on_sequenced_packet(1, &p1).accepted_primary);
        // Duplicate Dual-Path arrival of #1 is deduplicated cleanly:
        assert!(!dec.on_sequenced_packet(1, &p1).accepted_primary);
        assert!(dec.on_sequenced_packet(2, &p2).accepted_primary);

        // Parity [1..=4] arrives while BOTH #3 and #4 are still missing -> buffered safely
        assert!(dec.on_parity(par_1234).is_empty());

        // Parity [3..=6] arrives along with #6 while #3, #4, #5 are missing -> buffered safely
        assert!(dec.on_sequenced_packet(6, &p6).accepted_primary);
        assert!(dec.on_parity(par_3456).is_empty());

        // Packet #4 arrives, solving [1..=4] -> #3, which chains into [3..=6] -> #5.
        let outcome = dec.on_sequenced_packet(4, &p4);
        assert!(outcome.accepted_primary);
        assert_eq!(outcome.fec_recovered.len(), 2);
        assert_eq!(outcome.fec_recovered[0], (3, p3.clone()));
        assert_eq!(outcome.fec_recovered[1], (5, p5.clone()));

        // Late delayed Wi-Fi copy of #3 arriving after FEC recovery must be dropped as duplicate
        assert!(!dec.on_sequenced_packet(3, &p3).accepted_primary);
    }

    #[test]
    fn new_day7_wire_frames_roundtrip_under_aead()
    {
        let master = derive_master_key("day7-wire-frame-test-secret").unwrap();
        let c_keys = derive_session_keys(&master, 99, &[3u8; 16], &[4u8; 16], true);
        let s_keys = derive_session_keys(&master, 99, &[3u8; 16], &[4u8; 16], false);

        let frames = [
            TransportFrame::SequencedIpv4
            {
                pkt_id: 77,
                request_downstream_fec: true,
                packet: vec![0x45, 0x00, 0x00, 0x1c],
            },
            TransportFrame::FecParity(CausalFecParity
            {
                base_pkt_id: 74,
                count: 4,
                xor_lengths: 0x002A,
                xor_payload: vec![0xAA, 0xBB, 0xCC],
            }),
            TransportFrame::TargetProbeRequest
            {
                probe_id: 501,
                target_ip: Ipv4Addr::new(47, 253, 64, 230),
                target_port: 443,
            },
            TransportFrame::TargetProbeResponse
            {
                probe_id: 501,
                reachable: true,
                rtt_us: 28_400,
            },
        ];

        for (idx, frame) in frames.iter().enumerate()
        {
            let wire = encode_transport_frame(
                &master,
                &c_keys.tx_key,
                &c_keys.quic_dcid,
                StealthProfile::QuicMasque443,
                99,
                (idx as u64) + 1,
                frame,
            )
            .unwrap();
            let (_, _, decoded) = decode_transport_frame(
                &wire,
                &master,
                &s_keys.rx_key,
                StealthProfile::QuicMasque443,
            )
            .unwrap();
            assert_eq!(&decoded, frame);
        }
    }

    #[test]
    fn worst_case_quic_stealth_sequenced_and_fec_frames_fit_within_path_mtu()
    {
        let master = derive_master_key("mtu-headroom-check-key-2026").unwrap();
        let c_keys = derive_session_keys(&master, 101, &[7u8; 16], &[8u8; 16], true);
        let max_inner = vec![0x5Au8; DEFAULT_TUNNEL_MTU as usize];

        let seq_wire = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            101,
            1,
            &TransportFrame::SequencedIpv4
            {
                pkt_id: 1,
                request_downstream_fec: true,
                packet: max_inner.clone(),
            },
        )
        .unwrap();
        let seq_outer_total = seq_wire.len() + OUTER_IPV6_UDP_OVERHEAD_BYTES;
        assert!(
            seq_outer_total <= MAX_SAFE_OUTER_PACKET_BYTES,
            "SequencedIpv4 outer IPv6+UDP size {seq_outer_total} exceeds {MAX_SAFE_OUTER_PACKET_BYTES}"
        );

        let fec_wire = encode_transport_frame(
            &master,
            &c_keys.tx_key,
            &c_keys.quic_dcid,
            StealthProfile::QuicMasque443,
            101,
            2,
            &TransportFrame::FecParity(CausalFecParity
            {
                base_pkt_id: 1,
                count: 4,
                xor_lengths: DEFAULT_TUNNEL_MTU as u16,
                xor_payload: max_inner,
            }),
        )
        .unwrap();
        let fec_outer_total = fec_wire.len() + OUTER_IPV6_UDP_OVERHEAD_BYTES;
        assert!(
            fec_outer_total <= MAX_SAFE_OUTER_PACKET_BYTES,
            "FecParity outer IPv6+UDP size {fec_outer_total} exceeds {MAX_SAFE_OUTER_PACKET_BYTES}"
        );
    }
}
