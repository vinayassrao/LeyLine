use std::net::Ipv4Addr;

use crate::ProtocolError;

const IPV4_VERSION: u8 = 4;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_UDP: u8 = 17;
const ICMP_MIN_LEN: usize = 8;
const UDP_HEADER_LEN: usize = 8;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;

/// Parsed unfragmented Layer-3 IPv4 + UDP datagram captured from Wintun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpv4UdpPacket
{
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub dscp_ecn: u8,
    pub payload: Vec<u8>,
}

/// Computes the standard 16-bit one's-complement Internet Checksum (RFC 1071).
pub fn internet_checksum(data: &[u8]) -> u16
{
    internet_checksum_slices(&[data])
}

/// Computes the RFC 1071 checksum across multiple contiguous byte slices without heap allocation.
pub fn internet_checksum_slices(slices: &[&[u8]]) -> u16
{
    let mut sum: u32 = 0;
    let mut carry_byte: Option<u8> = None;

    for &slice in slices
    {
        if slice.is_empty()
        {
            continue;
        }
        let rest = if let Some(prev) = carry_byte.take()
        {
            sum += u32::from(u16::from_be_bytes([prev, slice[0]]));
            &slice[1..]
        }
        else
        {
            slice
        };

        let (pairs, rem) = rest.as_chunks::<2>();
        for &pair in pairs
        {
            sum += u32::from(u16::from_be_bytes(pair));
        }
        if let Some(&odd_byte) = rem.first()
        {
            carry_byte = Some(odd_byte);
        }
    }

    if let Some(odd_byte) = carry_byte
    {
        sum += u32::from(u16::from_be_bytes([odd_byte, 0]));
    }
    while (sum >> 16) != 0
    {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn validate_unfragmented_ipv4(packet: &[u8]) -> Option<(usize, usize)>
{
    if packet.len() < IPV4_MIN_HEADER_LEN
    {
        return None;
    }
    let version = packet[0] >> 4;
    let ihl_bytes = usize::from(packet[0] & 0x0F) * 4;
    if version != IPV4_VERSION || ihl_bytes < IPV4_MIN_HEADER_LEN || packet.len() < ihl_bytes
    {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ihl_bytes || total_len > packet.len()
    {
        return None;
    }
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    if (frag_field & 0x3FFF) != 0
    {
        return None;
    }
    if internet_checksum(&packet[..ihl_bytes]) != 0
    {
        return None;
    }
    Some((ihl_bytes, total_len))
}

/// If `packet` is a valid IPv4 ICMP Echo Request (`type = 8, code = 0`), constructs an
/// IPv4 ICMP Echo Reply (`type = 0, code = 0`) with swapped endpoints and fresh checksums.
pub fn build_ipv4_icmp_echo_reply(packet: &[u8]) -> Option<Vec<u8>>
{
    let (ihl_bytes, total_len) = validate_unfragmented_ipv4(packet)?;
    if total_len < ihl_bytes + ICMP_MIN_LEN || packet[9] != IPPROTO_ICMP
    {
        return None;
    }

    let icmp_slice = &packet[ihl_bytes..total_len];
    if icmp_slice[0] != ICMP_ECHO_REQUEST || icmp_slice[1] != 0
    {
        return None;
    }

    let mut reply = packet[..total_len].to_vec();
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

    reply[ihl_bytes] = ICMP_ECHO_REPLY;
    reply[ihl_bytes + 1] = 0;
    reply[ihl_bytes + 2] = 0;
    reply[ihl_bytes + 3] = 0;
    let icmp_csum = internet_checksum(&reply[ihl_bytes..total_len]).to_be_bytes();
    reply[ihl_bytes + 2] = icmp_csum[0];
    reply[ihl_bytes + 3] = icmp_csum[1];

    Some(reply)
}

/// Parses an unfragmented IPv4 UDP packet into endpoints, ports, DSCP byte, and payload.
pub fn parse_ipv4_udp_packet(packet: &[u8]) -> Option<ParsedIpv4UdpPacket>
{
    let (ihl_bytes, total_len) = validate_unfragmented_ipv4(packet)?;
    if total_len < ihl_bytes + UDP_HEADER_LEN || packet[9] != IPPROTO_UDP
    {
        return None;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let udp = &packet[ihl_bytes..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if src_port == 0 || dst_port == 0
    {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < UDP_HEADER_LEN || udp_len > udp.len()
    {
        return None;
    }

    Some(ParsedIpv4UdpPacket
    {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        dscp_ecn: packet[1],
        payload: udp[UDP_HEADER_LEN..udp_len].to_vec(),
    })
}

fn compute_udp_ipv4_checksum(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    udp_segment: &[u8],
) -> u16
{
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.octets());
    pseudo[4..8].copy_from_slice(&dst_ip.octets());
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_UDP;
    pseudo[10..12].copy_from_slice(&(udp_segment.len() as u16).to_be_bytes());

    let csum = internet_checksum_slices(&[&pseudo, udp_segment]);
    // Per RFC 768, a computed UDP checksum of 0x0000 is transmitted as all-ones (0xFFFF).
    if csum == 0
    {
        0xFFFF
    }
    else
    {
        csum
    }
}

/// Synthesizes a complete Layer-3 IPv4 + UDP packet with valid IPv4 and UDP pseudo-header checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    dscp_ecn: u8,
    payload: &[u8],
) -> Result<Vec<u8>, ProtocolError>
{
    let total_len = IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN + payload.len();
    if total_len > usize::from(u16::MAX)
    {
        return Err(ProtocolError::OversizedPacket(total_len));
    }

    let udp_len = (UDP_HEADER_LEN + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len);

    // IPv4 Header (20 bytes, DF set)
    pkt.push(0x45);
    pkt.push(dscp_ecn);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt.push(64);
    pkt.push(IPPROTO_UDP);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());

    let ip_csum = internet_checksum(&pkt[..IPV4_MIN_HEADER_LEN]).to_be_bytes();
    pkt[10] = ip_csum[0];
    pkt[11] = ip_csum[1];

    // UDP Header (8 bytes) + Payload
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum placeholder
    pkt.extend_from_slice(payload);

    let udp_csum =
        compute_udp_ipv4_checksum(src_ip, dst_ip, &pkt[IPV4_MIN_HEADER_LEN..]).to_be_bytes();
    pkt[IPV4_MIN_HEADER_LEN + 6] = udp_csum[0];
    pkt[IPV4_MIN_HEADER_LEN + 7] = udp_csum[1];

    Ok(pkt)
}
