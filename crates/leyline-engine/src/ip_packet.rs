pub use leyline_protocol::{build_ipv4_icmp_echo_reply, internet_checksum};

use crate::traits::TunnelPacketForwarder;

/// Day 5 self-test packet forwarder answering ICMP Echo Requests inside Wintun userspace.
#[derive(Debug, Default)]
pub struct IcmpEchoLoopbackForwarder;

impl TunnelPacketForwarder for IcmpEchoLoopbackForwarder
{
    fn handle_outbound_ip_packet(&self, packet: &[u8]) -> Option<Vec<u8>>
    {
        build_ipv4_icmp_echo_reply(packet)
    }
}

/// Custom-route stub forwarder counting intercepted `/32` packets when no upstream relay is attached.
#[derive(Debug, Default)]
pub struct NullInspectForwarder;

impl TunnelPacketForwarder for NullInspectForwarder
{
    fn handle_outbound_ip_packet(&self, _packet: &[u8]) -> Option<Vec<u8>>
    {
        None
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn builds_valid_icmp_echo_reply_with_verified_rfc1071_checksums()
    {
        let mut req = vec![
            0x45, 0x00, 0x00, 0x20,
            0x12, 0x34, 0x40, 0x00,
            0x80, 0x01, 0x00, 0x00,
            10, 66, 66, 2,
            198, 18, 0, 254,
            0x08, 0x00, 0x00, 0x00,
            0xAB, 0xCD, 0x00, 0x01,
            b'p', b'i', b'n', b'g',
        ];
        let ip_csum = internet_checksum(&req[..20]).to_be_bytes();
        req[10] = ip_csum[0];
        req[11] = ip_csum[1];
        let icmp_csum = internet_checksum(&req[20..]).to_be_bytes();
        req[22] = icmp_csum[0];
        req[23] = icmp_csum[1];

        let reply = build_ipv4_icmp_echo_reply(&req).expect("should synthesize echo reply");
        assert_eq!(&reply[12..16], &[198, 18, 0, 254]);
        assert_eq!(&reply[16..20], &[10, 66, 66, 2]);
        assert_eq!(reply[20], 0);
        assert_eq!(internet_checksum(&reply[..20]), 0);
        assert_eq!(internet_checksum(&reply[20..]), 0);
    }
}
