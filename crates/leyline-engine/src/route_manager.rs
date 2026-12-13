use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use leyline_shared::ActiveSplitRoute;

use crate::error::EngineError;

/// Clamped Layer-3 MTU leaving safe headroom for IPv6 NAT64 + outer UDP + AEAD + causal FEC headers.
pub const DEFAULT_TUNNEL_MTU: u32 = 1340;
/// Explicit low interface metric (`5`) so `LeylineTun` `/32` routes beat Windows `464XLAT` (`CLAT`).
pub const DEFAULT_TUNNEL_METRIC: u32 = 5;
pub const DEFAULT_TUNNEL_IPV4: Ipv4Addr = Ipv4Addr::new(10, 66, 66, 2);
pub const DEFAULT_TUNNEL_PREFIX_LEN: u8 = 24;
/// RFC 2544 isolated benchmark IPv4 address used for safe live Wintun `/32` self-tests.
pub const LOOPBACK_VERIFY_TARGET_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 254);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalEgressInspection
{
    pub interface_index: Option<u32>,
    pub adapter_name: Option<String>,
    pub prefers_ipv6: bool,
    pub clat_detected: bool,
}

fn is_rfc7335_clat_ipv4(ip: Ipv4Addr) -> bool
{
    // RFC 7335 Service Continuity Prefix `192.0.0.0/29` (`192.0.0.0` ..= `192.0.0.7`) used by WinCLAT.
    let oct = ip.octets();
    oct[0] == 192 && oct[1] == 0 && oct[2] == 0 && (oct[3] & 0xF8) == 0
}

fn is_inside_tunnel_subnet(ip: Ipv4Addr) -> bool
{
    let oct = ip.octets();
    oct[0] == 10 && oct[1] == 66 && oct[2] == 66
}

fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool
{
    // RFC 6598 Carrier-Grade NAT space `100.64.0.0/10`.
    let oct = ip.octets();
    oct[0] == 100 && (oct[1] & 0xC0) == 64
}

/// Validates that a destination IP is safe for a `/32` (or `/128`) host split-tunnel route.
/// Rejects reserved, private LAN (RFC 1918), CGNAT, Wintun subnet, and 464XLAT CLAT addresses
/// so a user typo can never blackhole localhost or the local LAN/Wi-Fi default gateway.
pub fn validate_split_route_target(target: IpAddr) -> Result<u8, EngineError>
{
    match target
    {
        IpAddr::V4(v4) =>
        {
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
            {
                return Err(EngineError::Platform(format!(
                    "Refusing to inject /32 split route for reserved IPv4 `{v4}`"
                )));
            }
            if is_inside_tunnel_subnet(v4)
            {
                return Err(EngineError::Platform(format!(
                    "Refusing to route LeylineTun internal subnet address `{v4}`"
                )));
            }
            if v4.is_private() || is_cgnat_ipv4(v4)
            {
                return Err(EngineError::Platform(format!(
                    "Refusing to route private LAN or CGNAT gateway address `{v4}`"
                )));
            }
            if is_rfc7335_clat_ipv4(v4)
            {
                return Err(EngineError::Platform(format!(
                    "Refusing to route Windows 464XLAT (CLAT) address `{v4}`"
                )));
            }
            Ok(32)
        }
        IpAddr::V6(v6) =>
        {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
            let is_unique_local = (seg0 & 0xFE00) == 0xFC00;
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_link_local
                || is_unique_local
            {
                return Err(EngineError::Platform(format!(
                    "Refusing to inject /128 split route for reserved or local IPv6 `{v6}`"
                )));
            }
            Ok(128)
        }
    }
}

#[cfg(windows)]
fn wide_ptr_to_string(ptr: *const u16) -> String
{
    if ptr.is_null()
    {
        return String::new();
    }
    let mut len = 0usize;
    unsafe
    {
        while *ptr.add(len) != 0
        {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

#[cfg(windows)]
fn make_sockaddr_inet(ip: IpAddr) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET
{
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKADDR_IN6_0, SOCKADDR_INET,
    };

    let mut out: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip
    {
        IpAddr::V4(v4) =>
        {
            out.Ipv4 = SOCKADDR_IN
            {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR
                {
                    S_un: IN_ADDR_0
                    {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
        }
        IpAddr::V6(v6) =>
        {
            out.Ipv6 = SOCKADDR_IN6
            {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR
                {
                    u: IN6_ADDR_0
                    {
                        Byte: v6.octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_0
                {
                    sin6_scope_id: 0,
                },
            };
        }
    }
    out
}

/// Inspects active UP Windows network adapters to locate the real physical egress interface
/// (excluding `LeylineTun` and loopback) and detect active Windows `464XLAT` (`CLAT`).
#[cfg(windows)]
pub fn inspect_physical_egress(exclude_adapter_name: &str) -> PhysicalEgressInspection
{
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetBestRoute2, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_INET,
    };

    const IF_OPER_STATUS_UP: i32 = 1;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buf_len: u32 = 32_768;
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

    let mut clat_detected = false;
    let mut candidates: Vec<(u32, u32, String, bool, bool)> = Vec::new();

    if status == 0
    {
        let mut ptr = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !ptr.is_null()
        {
            let adapter = unsafe { &*ptr };
            let friendly = wide_ptr_to_string(adapter.FriendlyName);
            let desc = wide_ptr_to_string(adapter.Description);

            let mut has_v4 = false;
            let mut has_v6 = false;
            let mut uni_ptr = adapter.FirstUnicastAddress;
            while !uni_ptr.is_null()
            {
                let uni = unsafe { &*uni_ptr };
                let sa = uni.Address.lpSockaddr;
                if !sa.is_null()
                {
                    let fam = unsafe { (*sa).sa_family };
                    if fam == AF_INET
                    {
                        has_v4 = true;
                        let sin = unsafe { &*sa.cast::<SOCKADDR_IN>() };
                        let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                        if is_rfc7335_clat_ipv4(ip)
                        {
                            clat_detected = true;
                        }
                    }
                    else
                    {
                        has_v6 = true;
                    }
                }
                uni_ptr = uni.Next;
            }

            if desc.to_ascii_lowercase().contains("clat")
                || friendly.to_ascii_lowercase().contains("clat")
            {
                clat_detected = true;
            }

            let is_excluded = friendly.eq_ignore_ascii_case(exclude_adapter_name)
                || desc.to_ascii_lowercase().contains("wintun");
            if adapter.OperStatus == IF_OPER_STATUS_UP
                && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                && !is_excluded
            {
                let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
                let metric = adapter.Ipv4Metric.min(adapter.Ipv6Metric);
                let label = if friendly.is_empty()
                {
                    desc
                }
                else
                {
                    format!("{friendly} ({desc})")
                };
                if if_index != 0
                {
                    candidates.push((metric, if_index, label, has_v4, has_v6));
                }
            }

            ptr = adapter.Next;
        }
    }

    // Prefer the OS best route toward an external public probe IP if it lands on a candidate NIC.
    let probe_targets = [
        (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), false),
        (
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            true,
        ),
    ];

    for (probe_ip, is_v6) in probe_targets
    {
        let dest = make_sockaddr_inet(probe_ip);
        let mut best_row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
        let mut best_src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        let zero_luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let rc = unsafe
        {
            GetBestRoute2(
                &zero_luid,
                0,
                null_mut(),
                &dest,
                0,
                &mut best_row,
                &mut best_src,
            )
        };
        if rc == 0
        {
            if let Some((_, idx, label, _, _)) = candidates
                .iter()
                .find(|(_, idx, _, _, _)| *idx == best_row.InterfaceIndex)
            {
                return PhysicalEgressInspection
                {
                    interface_index: Some(*idx),
                    adapter_name: Some(label.clone()),
                    prefers_ipv6: is_v6,
                    clat_detected,
                };
            }
        }
    }

    candidates.sort_by_key(|(metric, _, _, _, _)| *metric);
    if let Some((_, idx, label, has_v4, has_v6)) = candidates.into_iter().next()
    {
        return PhysicalEgressInspection
        {
            interface_index: Some(idx),
            adapter_name: Some(label),
            prefers_ipv6: !has_v4 && has_v6,
            clat_detected,
        };
    }

    PhysicalEgressInspection
    {
        interface_index: None,
        adapter_name: None,
        prefers_ipv6: false,
        clat_detected,
    }
}

#[cfg(not(windows))]
pub fn inspect_physical_egress(_exclude_adapter_name: &str) -> PhysicalEgressInspection
{
    PhysicalEgressInspection
    {
        interface_index: None,
        adapter_name: None,
        prefers_ipv6: false,
        clat_detected: false,
    }
}

/// Configures the Wintun adapter's IPv4 address (`10.66.66.2/24`), clamped MTU (`1340`),
/// and low interface metric (`5`) so `/32` routes take precedence over `464XLAT` (`WinCLAT`).
#[cfg(windows)]
pub fn configure_wintun_interface(
    luid_value: u64,
    ipv4: Ipv4Addr,
    prefix_len: u8,
    mtu: u32,
    metric: u32,
) -> Result<u32, EngineError>
{
    use std::thread::sleep;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry, GetIpInterfaceEntry,
        GetUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
        MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};

    let luid = NET_LUID_LH { Value: luid_value };
    let mut if_index: u32 = 0;
    let idx_rc = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) };
    if idx_rc != 0
    {
        return Err(EngineError::Win32Api
        {
            api: "ConvertInterfaceLuidToIndex",
            code: idx_rc,
        });
    }

    let mut uni_row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut uni_row) };
    uni_row.InterfaceLuid = luid;
    uni_row.InterfaceIndex = if_index;
    uni_row.Address = make_sockaddr_inet(IpAddr::V4(ipv4));
    uni_row.OnLinkPrefixLength = prefix_len;
    uni_row.DadState = IpDadStatePreferred;

    let addr_rc = unsafe { CreateUnicastIpAddressEntry(&uni_row) };
    if addr_rc != 0 && addr_rc != ERROR_OBJECT_ALREADY_EXISTS
    {
        return Err(EngineError::Win32Api
        {
            api: "CreateUnicastIpAddressEntry",
            code: addr_rc,
        });
    }

    // Retry briefly while tcpip.sys finishes binding AF_INET to the new NDIS miniport.
    let mut ip_iface: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    let mut get_rc = ERROR_NOT_FOUND;
    for _ in 0..8
    {
        ip_iface = unsafe { std::mem::zeroed() };
        ip_iface.Family = AF_INET;
        ip_iface.InterfaceLuid = luid;
        ip_iface.InterfaceIndex = if_index;
        get_rc = unsafe { GetIpInterfaceEntry(&mut ip_iface) };
        if get_rc != ERROR_NOT_FOUND
        {
            break;
        }
        sleep(Duration::from_millis(20));
    }

    if get_rc != 0
    {
        return Err(EngineError::Win32Api
        {
            api: "GetIpInterfaceEntry",
            code: get_rc,
        });
    }

    // MSDN requirement: SitePrefixLength must be cleared to 0 for AF_INET before SetIpInterfaceEntry.
    ip_iface.SitePrefixLength = 0;
    ip_iface.NlMtu = mtu;
    ip_iface.UseAutomaticMetric = 0;
    ip_iface.Metric = metric;

    let set_rc = unsafe { SetIpInterfaceEntry(&mut ip_iface) };
    if set_rc != 0
    {
        return Err(EngineError::Win32Api
        {
            api: "SetIpInterfaceEntry",
            code: set_rc,
        });
    }

    // Wait up to 300ms for 10.66.66.2 to reach IpDadStatePreferred so immediate self-test pings succeed.
    for _ in 0..12
    {
        let mut check_row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
        check_row.InterfaceLuid = luid;
        check_row.InterfaceIndex = if_index;
        check_row.Address = make_sockaddr_inet(IpAddr::V4(ipv4));
        if unsafe { GetUnicastIpAddressEntry(&mut check_row) } == 0
            && check_row.DadState == IpDadStatePreferred
        {
            break;
        }
        sleep(Duration::from_millis(25));
    }

    Ok(if_index)
}

/// Injects an exact `/32` (IPv4) or `/128` (IPv6) host route pointing directly to `LeylineTun`.
#[cfg(windows)]
pub fn add_host_split_route(
    luid_value: u64,
    if_index: u32,
    destination: IpAddr,
    metric: u32,
) -> Result<ActiveSplitRoute, EngineError>
{
    use windows_sys::Win32::Foundation::ERROR_OBJECT_ALREADY_EXISTS;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::MIB_IPPROTO_NETMGMT;

    let prefix_len = validate_split_route_target(destination)?;

    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH { Value: luid_value };
    row.InterfaceIndex = if_index;
    row.DestinationPrefix.Prefix = make_sockaddr_inet(destination);
    row.DestinationPrefix.PrefixLength = prefix_len;
    // On-link Layer-3 TUN route: zeroed next-hop matching the destination's address family.
    row.NextHop = make_sockaddr_inet(match destination
    {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });
    row.Metric = metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;

    let rc = unsafe { CreateIpForwardEntry2(&row) };
    if rc != 0 && rc != ERROR_OBJECT_ALREADY_EXISTS
    {
        return Err(EngineError::Win32Api
        {
            api: "CreateIpForwardEntry2",
            code: rc,
        });
    }

    Ok(ActiveSplitRoute
    {
        destination_ip: destination.to_string(),
        prefix_len,
        interface_luid: luid_value,
        interface_index: if_index,
        metric,
    })
}

/// Deletes a previously injected `/32` (or `/128`) host route idempotently (`ERROR_NOT_FOUND` is ignored).
#[cfg(windows)]
pub fn remove_host_split_route(route: &ActiveSplitRoute) -> Result<(), EngineError>
{
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let dest: IpAddr = route.destination_ip.parse().map_err(|_|
    {
        EngineError::Platform(format!(
            "Malformed route destination IP `{}`",
            route.destination_ip
        ))
    })?;

    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = NET_LUID_LH
    {
        Value: route.interface_luid,
    };
    row.InterfaceIndex = route.interface_index;
    row.DestinationPrefix.Prefix = make_sockaddr_inet(dest);
    row.DestinationPrefix.PrefixLength = route.prefix_len;
    row.NextHop = make_sockaddr_inet(match dest
    {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });

    let rc = unsafe { DeleteIpForwardEntry2(&row) };
    if rc != 0 && rc != ERROR_NOT_FOUND
    {
        return Err(EngineError::Win32Api
        {
            api: "DeleteIpForwardEntry2",
            code: rc,
        });
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn remove_host_split_route(_route: &ActiveSplitRoute) -> Result<(), EngineError>
{
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn enforces_strict_host_route_safety_guards()
    {
        assert_eq!(
            validate_split_route_target(IpAddr::V4(LOOPBACK_VERIFY_TARGET_IPV4)),
            Ok(32)
        );
        assert_eq!(
            validate_split_route_target(IpAddr::V4(Ipv4Addr::new(47, 253, 64, 230))),
            Ok(32)
        );

        // Reject 0.0.0.0, loopback, multicast, link-local, private LAN, CGNAT, Wintun subnet, and CLAT IPs.
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::new(10, 200, 144, 134))).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::new(10, 66, 66, 1))).is_err());
        assert!(validate_split_route_target(IpAddr::V4(Ipv4Addr::new(192, 0, 0, 2))).is_err());
        assert!(validate_split_route_target(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_err());
        assert!(
            validate_split_route_target(IpAddr::V6("fd00::1".parse().unwrap())).is_err()
        );
    }

    #[test]
    fn detects_physical_egress_without_panicking()
    {
        let info = inspect_physical_egress("LeylineTun");
        // In standard Windows environments (including sandbox), inspection completes safely.
        let _ = info;
    }
}
