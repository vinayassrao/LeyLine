use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use leyline_shared::{DnsBenchmarkReport, DnsResolverResult, GenshinRegion};

use crate::error::EngineError;
use crate::traits::DispatchDnsBenchmarker;
use crate::{current_unix_ms, round1};

pub const DEFAULT_DISPATCH_DOMAIN: &str = "dispatchosglobal.yuanshen.com";
pub const DEFAULT_DISPATCH_REGION_LABEL: &str = "Global Dispatch";

const DNS_PORT: u16 = 53;
const QUERIES_PER_RESOLVER: usize = 3;
const DNS_TIMEOUT_MS: u64 = 1200;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
struct ResolverCandidate
{
    name: String,
    ip: IpAddr,
    is_system_default: bool,
}

const PUBLIC_RESOLVERS: &[(&str, Ipv4Addr)] = &[
    ("Cloudflare Primary", Ipv4Addr::new(1, 1, 1, 1)),
    ("Cloudflare Secondary", Ipv4Addr::new(1, 0, 0, 1)),
    ("Google DNS", Ipv4Addr::new(8, 8, 8, 8)),
    ("Quad9", Ipv4Addr::new(9, 9, 9, 9)),
    ("OpenDNS", Ipv4Addr::new(208, 67, 222, 222)),
];

/// Returns `(domain, region_label)` for the HoYoverse dispatch host matching `region`.
pub fn default_dispatch_target_for_region(region: GenshinRegion) -> (&'static str, &'static str)
{
    match region
    {
        GenshinRegion::Asia => ("osasiadispatch.yuanshen.com", "Asia Dispatch"),
        GenshinRegion::America => ("osusadispatch.yuanshen.com", "America Dispatch"),
        GenshinRegion::Europe => ("oseurodispatch.yuanshen.com", "Europe Dispatch"),
        GenshinRegion::TwHkMo => ("oschtdispatch.yuanshen.com", "TW/HK/MO Dispatch"),
        GenshinRegion::China | GenshinRegion::Unknown =>
        {
            (DEFAULT_DISPATCH_DOMAIN, DEFAULT_DISPATCH_REGION_LABEL)
        }
    }
}

/// Validates a DNS domain name before encoding an RFC 1035 query.
pub fn validate_dns_domain(raw: &str) -> Result<String, EngineError>
{
    let domain = raw.trim().trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253
    {
        return Err(EngineError::Platform(format!(
            "Invalid DNS domain length for `{raw}`"
        )));
    }
    for label in domain.split('.')
    {
        if label.is_empty() || label.len() > 63
        {
            return Err(EngineError::Platform(format!(
                "Invalid DNS label `{label}` in `{domain}`"
            )));
        }
        let valid_chars = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_chars
        {
            return Err(EngineError::Platform(format!(
                "Unsupported character in DNS domain `{domain}`"
            )));
        }
    }
    Ok(domain.to_string())
}

/// Encodes an RFC 1035 standard Type-A (IN) DNS query packet with Recursion Desired.
pub fn encode_a_query(tx_id: u16, domain: &str) -> Result<Vec<u8>, EngineError>
{
    let clean = validate_dns_domain(domain)?;
    let mut packet = Vec::with_capacity(18 + clean.len());
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in clean.split('.')
    {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0); // Root label terminator
    packet.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(packet)
}

fn read_u16(packet: &[u8], offset: usize) -> Option<u16>
{
    let bytes = packet.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Advances `offset` past an RFC 1035 wire-encoded name (handling compression pointers safely).
fn skip_dns_name(packet: &[u8], start: usize) -> Option<usize>
{
    let mut idx = start;
    loop
    {
        let tag = *packet.get(idx)?;
        if tag == 0
        {
            return Some(idx + 1);
        }
        if (tag & 0xC0) == 0xC0
        {
            let ptr = read_u16(packet, idx)? & 0x3FFF;
            if usize::from(ptr) >= packet.len()
            {
                return None;
            }
            // A compression pointer terminates the inline name sequence at `idx + 2`.
            return Some(idx + 2);
        }
        if (tag & 0xC0) != 0
        {
            return None;
        }
        let next = idx + 1 + usize::from(tag);
        if next > packet.len()
        {
            return None;
        }
        idx = next;
    }
}

fn rcode_description(rcode: u16) -> String
{
    match rcode
    {
        1 => "Format Error (FORMERR)".to_string(),
        2 => "Server Failure (SERVFAIL)".to_string(),
        3 => "Domain Not Found (NXDOMAIN)".to_string(),
        4 => "Not Implemented".to_string(),
        5 => "Query Refused".to_string(),
        other => format!("DNS RCODE {other}"),
    }
}

/// Decodes A (and optional AAAA) answer IPs from an RFC 1035 DNS response packet.
pub fn decode_a_response(packet: &[u8], expected_tx_id: u16) -> Result<Vec<IpAddr>, EngineError>
{
    if packet.len() < 12
    {
        return Err(EngineError::Platform("Truncated DNS header".to_string()));
    }
    let tx_id = read_u16(packet, 0).unwrap_or(0);
    if tx_id != expected_tx_id
    {
        return Err(EngineError::Platform(format!(
            "DNS transaction ID mismatch: expected {expected_tx_id}, got {tx_id}"
        )));
    }
    let flags = read_u16(packet, 2).unwrap_or(0);
    if (flags & 0x8000) == 0
    {
        return Err(EngineError::Platform(
            "Received DNS query packet instead of response".to_string(),
        ));
    }
    let rcode = flags & 0x000F;
    if rcode != 0
    {
        return Err(EngineError::Platform(rcode_description(rcode)));
    }

    let qd_count = read_u16(packet, 4).unwrap_or(0);
    let an_count = read_u16(packet, 6).unwrap_or(0);
    let mut cursor = 12usize;

    for _ in 0..qd_count
    {
        cursor = skip_dns_name(packet, cursor)
            .ok_or_else(|| EngineError::Platform("Malformed DNS question name".to_string()))?;
        cursor = cursor
            .checked_add(4)
            .filter(|&end| end <= packet.len())
            .ok_or_else(|| EngineError::Platform("Truncated DNS question section".to_string()))?;
    }

    let mut ips = Vec::new();
    for _ in 0..an_count
    {
        cursor = skip_dns_name(packet, cursor)
            .ok_or_else(|| EngineError::Platform("Malformed DNS answer name".to_string()))?;
        let rtype = read_u16(packet, cursor)
            .ok_or_else(|| EngineError::Platform("Truncated DNS answer header".to_string()))?;
        let rclass = read_u16(packet, cursor + 2)
            .ok_or_else(|| EngineError::Platform("Truncated DNS answer class".to_string()))?;
        let rdlength = read_u16(packet, cursor + 8)
            .ok_or_else(|| EngineError::Platform("Truncated DNS RDLENGTH".to_string()))?;
        let rdata_start = cursor + 10;
        let rdata_end = rdata_start + usize::from(rdlength);
        let rdata = packet
            .get(rdata_start..rdata_end)
            .ok_or_else(|| EngineError::Platform("Truncated DNS answer RDATA".to_string()))?;

        if rclass == 1 && rtype == 1 && rdata.len() == 4
        {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )));
        }
        else if rclass == 1 && rtype == 28 && rdata.len() == 16
        {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }

        cursor = rdata_end;
    }

    Ok(ips)
}

fn is_windows_dummy_dns(ip: IpAddr) -> bool
{
    match ip
    {
        IpAddr::V6(v6) =>
        {
            // Windows pre-populates fec0:0:0:ffff::1..3 on IPv6 adapters without configured DNSv6.
            let seg = v6.segments();
            seg[0] == 0xFEC0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0xFFFF
        }
        IpAddr::V4(v4) => v4.is_unspecified(),
    }
}

#[cfg(windows)]
fn discover_system_dns_servers() -> Vec<IpAddr>
{
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const IF_OPER_STATUS_UP: i32 = 1;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut buf_len: u32 = 16_384;
    let mut buffer = vec![0u8; buf_len as usize];

    let mut status = unsafe
    {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            null_mut(),
            buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
            &mut buf_len,
        )
    };

    if status == ERROR_BUFFER_OVERFLOW && buf_len > 0
    {
        buffer.resize(buf_len as usize, 0);
        status = unsafe
        {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null_mut(),
                buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut buf_len,
            )
        };
    }

    if status != 0
    {
        return Vec::new();
    }

    let mut discovered = Vec::new();
    let mut seen = HashSet::new();
    let mut adapter_ptr = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

    while !adapter_ptr.is_null()
    {
        let adapter = unsafe { &*adapter_ptr };
        if adapter.OperStatus == IF_OPER_STATUS_UP
        {
            let mut dns_ptr = adapter.FirstDnsServerAddress;
            while !dns_ptr.is_null()
            {
                let dns_entry = unsafe { &*dns_ptr };
                let sock_addr = dns_entry.Address.lpSockaddr;
                if !sock_addr.is_null()
                {
                    let family = unsafe { (*sock_addr).sa_family };
                    let parsed = if family == AF_INET
                    {
                        let sin = unsafe { &*sock_addr.cast::<SOCKADDR_IN>() };
                        let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                        Some(IpAddr::V4(ip))
                    }
                    else if family == AF_INET6
                    {
                        let sin6 = unsafe { &*sock_addr.cast::<SOCKADDR_IN6>() };
                        let ip = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
                        Some(IpAddr::V6(ip))
                    }
                    else
                    {
                        None
                    };

                    if let Some(ip) = parsed
                    {
                        if !is_windows_dummy_dns(ip) && seen.insert(ip)
                        {
                            discovered.push(ip);
                        }
                    }
                }
                dns_ptr = dns_entry.Next;
            }
        }
        adapter_ptr = adapter.Next;
    }

    discovered
}

#[cfg(not(windows))]
fn discover_system_dns_servers() -> Vec<IpAddr>
{
    Vec::new()
}

fn build_resolver_candidates(system_dns: Vec<IpAddr>) -> Vec<ResolverCandidate>
{
    let mut candidates = Vec::new();
    let mut system_v4_or_primary: Option<IpAddr> = system_dns
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4())
        .or_else(|| system_dns.first().copied());

    for &(name, ipv4) in PUBLIC_RESOLVERS
    {
        let ip = IpAddr::V4(ipv4);
        let is_sys = system_v4_or_primary == Some(ip);
        if is_sys
        {
            system_v4_or_primary = None;
        }
        candidates.push(ResolverCandidate
        {
            name: if is_sys
            {
                format!("{name} (System Default)")
            }
            else
            {
                name.to_string()
            },
            ip,
            is_system_default: is_sys,
        });
    }

    if let Some(sys_ip) = system_v4_or_primary
    {
        candidates.insert(
            0,
            ResolverCandidate
            {
                name: "System Default DNS".to_string(),
                ip: sys_ip,
                is_system_default: true,
            },
        );
    }

    candidates
}

fn probe_single_dns_udp(
    resolver_ip: IpAddr,
    domain: &str,
    tx_id: u16,
    timeout: Duration,
) -> Result<(f64, Vec<IpAddr>), EngineError>
{
    let bind_addr: SocketAddr = match resolver_ip
    {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let socket = UdpSocket::bind(bind_addr)
        .map_err(|e| EngineError::Platform(format!("DNS UDP bind failed: {e}")))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| EngineError::Platform(format!("DNS socket timeout failed: {e}")))?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|e| EngineError::Platform(format!("DNS socket timeout failed: {e}")))?;

    let target = SocketAddr::new(resolver_ip, DNS_PORT);
    let query = encode_a_query(tx_id, domain)?;

    let started = Instant::now();
    socket
        .send_to(&query, target)
        .map_err(|e| EngineError::Platform(format!("DNS send failed: {e}")))?;

    let mut recv_buf = [0u8; 1500];
    loop
    {
        let (len, _) = socket
            .recv_from(&mut recv_buf)
            .map_err(|e| EngineError::Platform(format!("Timed out / {e}")))?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        match decode_a_response(&recv_buf[..len], tx_id)
        {
            Ok(ips) => return Ok((elapsed_ms, ips)),
            Err(err) if started.elapsed() >= timeout => return Err(err),
            Err(err) if !err.to_string().contains("transaction ID mismatch") => return Err(err),
            Err(_) => continue,
        }
    }
}

fn benchmark_candidate(
    candidate: &ResolverCandidate,
    domain: &str,
    query_count: usize,
    timeout: Duration,
    tx_seed: u16,
) -> DnsResolverResult
{
    let mut rtts = Vec::with_capacity(query_count);
    let mut seen_ips = HashSet::new();
    let mut resolved_ips = Vec::new();
    let mut last_error: Option<String> = None;

    for idx in 0..query_count
    {
        let tx_id = tx_seed.wrapping_add(idx as u16).wrapping_add(1);
        match probe_single_dns_udp(candidate.ip, domain, tx_id, timeout)
        {
            Ok((rtt_ms, ips)) =>
            {
                rtts.push(rtt_ms);
                for ip in ips
                {
                    let ip_text = ip.to_string();
                    if seen_ips.insert(ip_text.clone())
                    {
                        resolved_ips.push(ip_text);
                    }
                }
            }
            Err(err) =>
            {
                last_error = Some(err.to_string());
            }
        }
    }

    let success_count = rtts.len();
    let (avg_rtt_ms, min_rtt_ms, max_rtt_ms) = if rtts.is_empty()
    {
        (None, None, None)
    }
    else
    {
        let sum: f64 = rtts.iter().sum();
        let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let max = rtts.iter().copied().fold(0.0_f64, f64::max);
        (
            Some(round1(sum / success_count as f64)),
            Some(round1(min)),
            Some(round1(max)),
        )
    };

    let status = if success_count == query_count
    {
        "OK".to_string()
    }
    else if success_count > 0
    {
        "Partial".to_string()
    }
    else
    {
        last_error
            .map(|msg|
            {
                if msg.contains("Timed out") || msg.contains("10060")
                {
                    "Timed Out".to_string()
                }
                else
                {
                    msg
                }
            })
            .unwrap_or_else(|| "Timed Out".to_string())
    };

    DnsResolverResult
    {
        resolver_name: candidate.name.clone(),
        resolver_ip: candidate.ip.to_string(),
        is_system_default: candidate.is_system_default,
        avg_rtt_ms,
        min_rtt_ms,
        max_rtt_ms,
        success_count,
        query_count,
        resolved_ips,
        is_fastest: false,
        status,
    }
}

fn finalize_benchmark_report(
    domain: String,
    region_label: String,
    mut results: Vec<DnsResolverResult>,
) -> DnsBenchmarkReport
{
    results.sort_by(|a, b|
    {
        let a_ok = a.success_count > 0;
        let b_ok = b.success_count > 0;
        b_ok.cmp(&a_ok)
            .then_with(|| b.success_count.cmp(&a.success_count))
            .then_with(||
            {
                a.avg_rtt_ms
                    .unwrap_or(f64::MAX)
                    .total_cmp(&b.avg_rtt_ms.unwrap_or(f64::MAX))
            })
    });

    if let Some(first) = results.first_mut()
    {
        if first.success_count > 0
        {
            first.is_fastest = true;
        }
    }

    let fastest = results.iter().find(|r| r.is_fastest);
    let system = results.iter().find(|r| r.is_system_default);

    let (fastest_resolver, summary) = match (fastest, system)
    {
        (Some(best), Some(sys))
            if best.resolver_ip != sys.resolver_ip
                && best.avg_rtt_ms.is_some()
                && sys.avg_rtt_ms.is_some() =>
        {
            let best_ms = best.avg_rtt_ms.unwrap_or(0.0);
            let sys_ms = sys.avg_rtt_ms.unwrap_or(0.0);
            let diff = round1((sys_ms - best_ms).max(0.0));
            let label = format!("{} ({})", best.resolver_name, best.resolver_ip);
            let msg = if diff > 1.0
            {
                format!(
                    "{label} resolved {domain} in {best_ms:.1} ms ({diff:.1} ms faster than System DNS at {sys_ms:.1} ms)."
                )
            }
            else
            {
                format!(
                    "{label} and System DNS performed similarly (~{best_ms:.1} ms) for {domain}."
                )
            };
            (Some(label), msg)
        }
        (Some(best), _) =>
        {
            let best_ms = best.avg_rtt_ms.unwrap_or(0.0);
            let label = format!("{} ({})", best.resolver_name, best.resolver_ip);
            let msg = format!(
                "{label} is fastest at {best_ms:.1} ms avg ({} IP(s) returned for {domain}).",
                best.resolved_ips.len()
            );
            (Some(label), msg)
        }
        (None, _) => (
            None,
            format!(
                "No UDP:53 resolver replied for {domain} (network may block external port 53 or use IPv6-only DNS64)."
            ),
        ),
    };

    DnsBenchmarkReport
    {
        domain,
        region_label,
        completed_at_unix_ms: current_unix_ms(),
        fastest_resolver,
        summary,
        results,
    }
}

/// Safely flushes the local Windows DNS client cache without changing adapter settings.
#[cfg(windows)]
pub fn flush_windows_dns_cache() -> Result<String, EngineError>
{
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let output = Command::new("ipconfig.exe")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| EngineError::Platform(format!("Failed to run ipconfig /flushdns: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success()
    {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty()
        {
            stdout
        }
        else
        {
            stderr
        };
        return Err(EngineError::Platform(format!(
            "ipconfig /flushdns failed: {detail}"
        )));
    }
    Ok(if stdout.is_empty()
    {
        "Successfully flushed Windows DNS Resolver Cache.".to_string()
    }
    else
    {
        stdout
    })
}

#[cfg(not(windows))]
pub fn flush_windows_dns_cache() -> Result<String, EngineError>
{
    Err(EngineError::Platform(
        "DNS cache flushing is only implemented for Windows".to_string(),
    ))
}

/// Production benchmarker probing system + public resolvers over RFC 1035 UDP port 53.
#[derive(Debug, Default)]
pub struct UdpDnsBenchmarker;

impl UdpDnsBenchmarker
{
    pub fn new() -> Self
    {
        Self
    }
}

impl DispatchDnsBenchmarker for UdpDnsBenchmarker
{
    fn benchmark(&self, domain: &str, region_label: &str) -> DnsBenchmarkReport
    {
        let clean_domain = match validate_dns_domain(domain)
        {
            Ok(d) => d,
            Err(err) =>
            {
                return DnsBenchmarkReport
                {
                    domain: domain.to_string(),
                    region_label: region_label.to_string(),
                    completed_at_unix_ms: current_unix_ms(),
                    fastest_resolver: None,
                    summary: err.to_string(),
                    results: Vec::new(),
                };
            }
        };

        let candidates = build_resolver_candidates(discover_system_dns_servers());
        let timeout = Duration::from_millis(DNS_TIMEOUT_MS);
        let base_seed = (current_unix_ms() & 0xFFFF) as u16;

        let results: Vec<DnsResolverResult> = std::thread::scope(|scope|
        {
            let handles: Vec<_> = candidates
                .iter()
                .enumerate()
                .map(|(idx, candidate)|
                {
                    let domain_ref = clean_domain.as_str();
                    let seed = base_seed.wrapping_add((idx as u16) * 32);
                    scope.spawn(move ||
                    {
                        benchmark_candidate(
                            candidate,
                            domain_ref,
                            QUERIES_PER_RESOLVER,
                            timeout,
                            seed,
                        )
                    })
                })
                .collect();

            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });

        finalize_benchmark_report(clean_domain, region_label.to_string(), results)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn encodes_valid_rfc1035_query_and_rejects_bad_domains()
    {
        let packet = encode_a_query(0x1234, "osusadispatch.yuanshen.com").unwrap();
        assert_eq!(&packet[0..2], &[0x12, 0x34]);
        assert_eq!(&packet[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&packet[4..6], &[0x00, 0x01]); // QDCOUNT=1
        assert_eq!(packet[12], 13); // "osusadispatch".len()
        assert_eq!(&packet[packet.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);

        assert!(encode_a_query(1, "").is_err());
        assert!(encode_a_query(1, "bad host!").is_err());
        assert!(encode_a_query(1, "empty..label.com").is_err());
    }

    #[test]
    fn decodes_compressed_cname_and_a_records()
    {
        // Question: a.b.com (0x01 'a' 0x01 'b' 0x03 'c' 'o' 'm' 0x00), QTYPE=A, QCLASS=IN
        // Answer 1: pointer 0xC00C, TYPE=CNAME (5), CLASS=IN, TTL=60, RDLENGTH=2, ptr 0xC00C
        // Answer 2: pointer 0xC00C, TYPE=A (1), CLASS=IN, TTL=60, RDLENGTH=4, 47.253.211.216
        let packet: Vec<u8> = vec![
            0xAB, 0xCD, // TX ID
            0x81, 0x80, // Response, NoError
            0x00, 0x01, // QD=1
            0x00, 0x02, // AN=2
            0x00, 0x00, // NS=0
            0x00, 0x00, // AR=0
            // Offset 12: question QNAME
            0x01, b'a', 0x01, b'b', 0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
            // Answer 1: CNAME
            0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x0C,
            // Answer 2: A record 47.253.211.216
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 47, 253, 211,
            216,
        ];

        let ips = decode_a_response(&packet, 0xABCD).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(47, 253, 211, 216))]);
        assert!(decode_a_response(&packet, 0x9999).is_err());
    }

    #[test]
    fn builds_candidates_without_duplicating_system_cloudflare()
    {
        let deduped = build_resolver_candidates(vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
        assert_eq!(deduped.len(), PUBLIC_RESOLVERS.len());
        assert!(deduped[0].is_system_default);
        assert!(deduped[0].name.contains("System Default"));

        let custom = build_resolver_candidates(vec![IpAddr::V4(Ipv4Addr::new(10, 200, 144, 1))]);
        assert_eq!(custom.len(), PUBLIC_RESOLVERS.len() + 1);
        assert!(custom[0].is_system_default);
        assert_eq!(custom[0].resolver_ip_string_for_test(), "10.200.144.1");
    }

    impl ResolverCandidate
    {
        fn resolver_ip_string_for_test(&self) -> String
        {
            self.ip.to_string()
        }
    }

    #[test]
    fn ranks_fastest_resolver_and_builds_comparison_summary()
    {
        let results = vec![
            DnsResolverResult
            {
                resolver_name: "System Default DNS".to_string(),
                resolver_ip: "10.200.144.1".to_string(),
                is_system_default: true,
                avg_rtt_ms: Some(42.5),
                min_rtt_ms: Some(40.0),
                max_rtt_ms: Some(45.0),
                success_count: 3,
                query_count: 3,
                resolved_ips: vec!["47.253.211.216".to_string()],
                is_fastest: false,
                status: "OK".to_string(),
            },
            DnsResolverResult
            {
                resolver_name: "Cloudflare Primary".to_string(),
                resolver_ip: "1.1.1.1".to_string(),
                is_system_default: false,
                avg_rtt_ms: Some(12.0),
                min_rtt_ms: Some(11.2),
                max_rtt_ms: Some(13.1),
                success_count: 3,
                query_count: 3,
                resolved_ips: vec!["47.253.211.216".to_string()],
                is_fastest: false,
                status: "OK".to_string(),
            },
        ];

        let report = finalize_benchmark_report(
            "osusadispatch.yuanshen.com".to_string(),
            "America Dispatch".to_string(),
            results,
        );
        assert_eq!(
            report.fastest_resolver.as_deref(),
            Some("Cloudflare Primary (1.1.1.1)")
        );
        assert!(report.results[0].is_fastest);
        assert!(report.summary.contains("30.5 ms faster than System DNS"));
    }
}
