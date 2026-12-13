use crate::traits::TunnelPacketForwarder;

const IPV4_VERSION: u8 = 4;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPPROTO_ICMP: u8 = 1;
const ICMP_MIN_LEN: usize = 8;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;

/// Computes the standard 16-bit one's-complement Internet Checksum (RFC 1071).
pub fn internet_checksum(data: &[u8]) -> u16
{
    let mut sum: u32 = 0;
    let (pairs, rem) = data.as_chunks::<2>();
    for &pair in pairs
    {
        sum += u32::from(u16::from_be_bytes(pair));
    }
    if let Some(&odd_byte) = rem.first()
    {
        sum += u32::from(u16::from_be_bytes([odd_byte, 0]));
    }
    while (sum >> 16) != 0
    {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// If `packet` is a valid IPv4 ICMP Echo Request (`type = 8, code = 0`), constructs a matching
/// IPv4 ICMP Echo Reply (`type = 0, code = 0`) with swapped endpoints and recalculated checksums.
pub fn build_ipv4_icmp_echo_reply(packet: &[u8]) -> Option<Vec<u8>>
{
    if packet.len() < IPV4_MIN_HEADER_LEN + ICMP_MIN_LEN
    {
        return None;
    }

    let version = packet[0] >> 4;
    let ihl_bytes = usize::from(packet[0] & 0x0F) * 4;
    if version != IPV4_VERSION
        || ihl_bytes < IPV4_MIN_HEADER_LEN
        || packet.len() < ihl_bytes + ICMP_MIN_LEN
    {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl_bytes + ICMP_MIN_LEN || total_len > packet.len()
    {
        return None;
    }

    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    // Ignore fragmented IPv4 packets (More Fragments bit 0x2000 or non-zero fragment offset 0x1FFF).
    if (frag_field & 0x3FFF) != 0
    {
        return None;
    }

    if packet[9] != IPPROTO_ICMP
    {
        return None;
    }

    let icmp_slice = &packet[ihl_bytes..total_len];
    if icmp_slice[0] != ICMP_ECHO_REQUEST || icmp_slice[1] != 0
    {
        return None;
    }

    let mut reply = packet[..total_len].to_vec();

    // Swap IPv4 source [12..16] and destination [16..20], reset TTL to 64, and recompute IPv4 checksum.
    for offset in 0..4
    {
        reply.swap(12 + offset, 16 + offset);
    }
    reply[8] = 64;
    reply[10] = 0;
    reply[11] = 0;
    let ip_csum = internet_checksum(&reply[..ihl_bytes]).to_be_bytes();
    reply[10] = ip_csum[0];
    reply[11] = ip_csum[1];

    // Convert ICMP Echo Request -> Echo Reply and recompute ICMP checksum.
    reply[ihl_bytes] = ICMP_ECHO_REPLY;
    reply[ihl_bytes + 1] = 0;
    reply[ihl_bytes + 2] = 0;
    reply[ihl_bytes + 3] = 0;
    let icmp_csum = internet_checksum(&reply[ihl_bytes..total_len]).to_be_bytes();
    reply[ihl_bytes + 2] = icmp_csum[0];
    reply[ihl_bytes + 3] = icmp_csum[1];

    Some(reply)
}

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

/// Day 5 custom-route stub forwarder counting intercepted `/32` packets until Day 6's VPS relay attaches.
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
            0x45, 0x00, 0x00, 0x20, // IPv4, IHL=20, TotalLen=32
            0x12, 0x34, 0x40, 0x00, // ID, DF
            0x80, 0x01, 0x00, 0x00, // TTL=128, Proto=ICMP(1), Checksum=0
            10, 66, 66, 2, // Src: 10.66.66.2
            198, 18, 0, 254, // Dst: 198.18.0.254
            0x08, 0x00, 0x00, 0x00, // ICMP Echo Request
            0xAB, 0xCD, 0x00, 0x01, // ID, Seq
            b'p', b'i', b'n', b'g', // Payload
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
        assert_eq!(reply[20], 0); // Echo Reply
        assert_eq!(&reply[24..32], &req[24..32]);
        // Checksum over a valid header+checksum equals 0.
        assert_eq!(internet_checksum(&reply[..20]), 0);
        assert_eq!(internet_checksum(&reply[20..]), 0);
    }

    #[test]
    fn ignores_non_icmp_or_truncated_packets()
    {
        assert!(build_ipv4_icmp_echo_reply(&[0x45; 10]).is_none());
        let mut udp_pkt = vec![0u8; 28];
        udp_pkt[0] = 0x45;
        udp_pkt[3] = 28;
        udp_pkt[9] = 17; // UDP
        assert!(build_ipv4_icmp_echo_reply(&udp_pkt).is_none());
    }
}
