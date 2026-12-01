use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use leyline_shared::{EndpointRole, GenshinRegion, GeoMetadata, TransportProtocol};
use serde::Deserialize;

use crate::traits::{ClassifiedEndpoint, EndpointClassifier};

/// Abstraction for online IP geolocation enrichment (DIP/OCP).
pub trait GeoEnricher: Send + Sync
{
    fn lookup_cached(&self, ip: IpAddr) -> Option<GeoMetadata>;
    fn schedule_lookup(&self, ip: IpAddr);
}

#[derive(Debug, Clone, Copy)]
struct StaticCidrRule
{
    network: Ipv4Addr,
    prefix_len: u8,
    region: GenshinRegion,
    country_code: &'static str,
    city: &'static str,
    datacenter: &'static str,
    asn: &'static str,
    isp: &'static str,
}

/// Curated fallback prefix catalog for common HoYoverse / AWS / Alibaba Cloud clusters.
const STATIC_PREFIXES: &[StaticCidrRule] = &[
    StaticCidrRule
    {
        network: Ipv4Addr::new(47, 91, 0, 0),
        prefix_len: 16,
        region: GenshinRegion::Asia,
        country_code: "JP",
        city: "Tokyo",
        datacenter: "Alibaba Cloud (ap-northeast-1)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
    StaticCidrRule
    {
        network: Ipv4Addr::new(47, 245, 0, 0),
        prefix_len: 16,
        region: GenshinRegion::Asia,
        country_code: "JP",
        city: "Tokyo",
        datacenter: "Alibaba Cloud (ap-northeast-1)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
    StaticCidrRule
    {
        network: Ipv4Addr::new(47, 74, 0, 0),
        prefix_len: 15,
        region: GenshinRegion::Asia,
        country_code: "SG",
        city: "Singapore",
        datacenter: "Alibaba Cloud (ap-southeast-1)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
    StaticCidrRule
    {
        network: Ipv4Addr::new(8, 219, 0, 0),
        prefix_len: 16,
        region: GenshinRegion::Asia,
        country_code: "SG",
        city: "Singapore",
        datacenter: "Alibaba Cloud (ap-southeast-1)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
    StaticCidrRule
    {
        network: Ipv4Addr::new(47, 244, 0, 0),
        prefix_len: 16,
        region: GenshinRegion::TwHkMo,
        country_code: "HK",
        city: "Hong Kong",
        datacenter: "Alibaba Cloud (cn-hongkong)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
    StaticCidrRule
    {
        network: Ipv4Addr::new(47, 254, 0, 0),
        prefix_len: 16,
        region: GenshinRegion::Europe,
        country_code: "DE",
        city: "Frankfurt",
        datacenter: "Alibaba Cloud (eu-central-1)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
    StaticCidrRule
    {
        network: Ipv4Addr::new(47, 88, 0, 0),
        prefix_len: 16,
        region: GenshinRegion::America,
        country_code: "US",
        city: "Silicon Valley / US",
        datacenter: "Alibaba Cloud (us-west-1)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
    StaticCidrRule
    {
        network: Ipv4Addr::new(47, 251, 0, 0),
        prefix_len: 16,
        region: GenshinRegion::America,
        country_code: "US",
        city: "Virginia",
        datacenter: "Alibaba Cloud (us-east-1)",
        asn: "AS45102",
        isp: "Alibaba Cloud",
    },
];

/// Non-blocking GeoIP cache backed by `ip-api.com` HTTP queries on a background worker thread.
pub struct AsyncIpApiEnricher
{
    cache: Arc<RwLock<HashMap<IpAddr, GeoMetadata>>>,
    inflight: Arc<Mutex<HashSet<IpAddr>>>,
}

impl Default for AsyncIpApiEnricher
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl AsyncIpApiEnricher
{
    pub fn new() -> Self
    {
        Self
        {
            cache: Arc::new(RwLock::new(HashMap::new())),
            inflight: Arc::new(Mutex::new(HashSet::new())),
        }
    }
}

impl GeoEnricher for AsyncIpApiEnricher
{
    fn lookup_cached(&self, ip: IpAddr) -> Option<GeoMetadata>
    {
        self.cache.read().ok()?.get(&ip).cloned()
    }

    fn schedule_lookup(&self, ip: IpAddr)
    {
        if let Ok(read_guard) = self.cache.read()
        {
            if read_guard.contains_key(&ip)
            {
                return;
            }
        }
        let Ok(mut inflight) = self.inflight.lock() else
        {
            return;
        };
        if inflight.len() >= 16 || !inflight.insert(ip)
        {
            return;
        }
        drop(inflight);

        let cache = Arc::clone(&self.cache);
        let inflight = Arc::clone(&self.inflight);
        std::thread::spawn(move ||
        {
            if let Some(geo) = fetch_ip_api_blocking(ip)
            {
                if let Ok(mut write_guard) = cache.write()
                {
                    write_guard.insert(ip, geo);
                }
            }
            if let Ok(mut inflight_guard) = inflight.lock()
            {
                inflight_guard.remove(&ip);
            }
        });
    }
}

/// No-op GeoIP enricher for deterministic offline unit tests.
#[derive(Debug, Default)]
pub struct OfflineNoopEnricher;

impl GeoEnricher for OfflineNoopEnricher
{
    fn lookup_cached(&self, _ip: IpAddr) -> Option<GeoMetadata>
    {
        None
    }

    fn schedule_lookup(&self, _ip: IpAddr) {}
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpApiResponse
{
    status: String,
    country_code: Option<String>,
    city: Option<String>,
    isp: Option<String>,
    #[serde(rename = "as")]
    as_field: Option<String>,
}

fn fetch_ip_api_blocking(ip: IpAddr) -> Option<GeoMetadata>
{
    let addr = ("ip-api.com", 80).to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let request = format!(
        "GET /json/{ip}?fields=status,countryCode,city,isp,as HTTP/1.0\r\nHost: ip-api.com\r\nUser-Agent: Leyline/0.1\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;

    let mut raw = String::new();
    stream.take(16 * 1024).read_to_string(&mut raw).ok()?;
    let (_, body) = raw.split_once("\r\n\r\n")?;
    let parsed: IpApiResponse = serde_json::from_str(body.trim()).ok()?;
    if parsed.status != "success"
    {
        return None;
    }

    let cc = parsed.country_code.as_deref().unwrap_or("");
    let region = infer_genshin_region_from_country(cc);
    let asn = parsed
        .as_field
        .as_deref()
        .and_then(|s| s.split_whitespace().next())
        .map(str::to_string);

    Some(GeoMetadata
    {
        region,
        country_code: parsed.country_code,
        city: parsed.city,
        datacenter: parsed.isp.clone(),
        asn,
        isp: parsed.isp,
        source: "ip-api".to_string(),
    })
}

/// Maps an ISO 3166-1 alpha-2 country code to the closest Genshin Impact server cluster.
pub fn infer_genshin_region_from_country(country_code: &str) -> GenshinRegion
{
    match country_code.trim().to_ascii_uppercase().as_str()
    {
        "JP" | "SG" | "KR" | "MY" | "TH" | "ID" | "PH" | "VN" | "IN" | "AU" => GenshinRegion::Asia,
        "TW" | "HK" | "MO" => GenshinRegion::TwHkMo,
        "CN" => GenshinRegion::China,
        "US" | "CA" | "MX" | "BR" | "CL" => GenshinRegion::America,
        "DE" | "FR" | "NL" | "GB" | "IE" | "FI" | "SE" | "PL" | "ES" | "IT" =>
        {
            GenshinRegion::Europe
        }
        _ => GenshinRegion::Unknown,
    }
}

/// Classifies endpoint roles and resolves Genshin region/cloud metadata.
pub struct DefaultEndpointClassifier
{
    enricher: Box<dyn GeoEnricher>,
}

impl Default for DefaultEndpointClassifier
{
    fn default() -> Self
    {
        Self::new(Box::new(AsyncIpApiEnricher::new()))
    }
}

impl DefaultEndpointClassifier
{
    pub fn new(enricher: Box<dyn GeoEnricher>) -> Self
    {
        Self { enricher }
    }

    pub fn offline() -> Self
    {
        Self::new(Box::new(OfflineNoopEnricher))
    }
}

impl EndpointClassifier for DefaultEndpointClassifier
{
    fn classify(
        &self,
        remote_addr: IpAddr,
        remote_port: u16,
        protocol: TransportProtocol,
        packets_tx: u64,
        packets_rx: u64,
    ) -> ClassifiedEndpoint
    {
        let role = classify_endpoint_role(protocol, remote_port, packets_tx, packets_rx);
        let lookup_ip = unwrap_nat64_ipv4(remote_addr);

        if let Some(cached) = self.enricher.lookup_cached(lookup_ip)
        {
            return ClassifiedEndpoint { role, geo: cached };
        }

        // Schedule asynchronous background enrichment for future scans without stalling UI ticks.
        if is_public_ip(lookup_ip)
        {
            self.enricher.schedule_lookup(lookup_ip);
        }

        let geo = classify_static_ip(lookup_ip);
        ClassifiedEndpoint { role, geo }
    }
}

/// Extracts the embedded IPv4 address from RFC 6052 well-known NAT64 prefix (`64:ff9b::/96`).
pub fn unwrap_nat64_ipv4(ip: IpAddr) -> IpAddr
{
    if let IpAddr::V6(v6) = ip
    {
        let segs = v6.segments();
        if segs[0] == 0x0064
            && segs[1] == 0xff9b
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0
        {
            let octets = v6.octets();
            return IpAddr::V4(Ipv4Addr::new(
                octets[12], octets[13], octets[14], octets[15],
            ));
        }
    }
    ip
}

/// Infers Genshin's network role from transport protocol, port, and bidirectional packet activity.
pub fn classify_endpoint_role(
    protocol: TransportProtocol,
    remote_port: u16,
    packets_tx: u64,
    packets_rx: u64,
) -> EndpointRole
{
    match protocol
    {
        TransportProtocol::Udp =>
        {
            if matches!(remote_port, 22101 | 22102)
                || ((22100..=22200).contains(&remote_port) && packets_tx > 0)
                || (packets_tx >= 5 && packets_rx >= 5)
            {
                EndpointRole::GameplayKcp
            }
            else
            {
                EndpointRole::Unknown
            }
        }
        TransportProtocol::Tcp => match remote_port
        {
            443 | 80 | 8999 | 42472 => EndpointRole::DispatchOrGate,
            8080 | 8443 => EndpointRole::CdnOrAssets,
            _ => EndpointRole::Unknown,
        },
    }
}

/// Resolves an IP against the built-in static CIDR prefix catalog.
pub fn classify_static_ip(ip: IpAddr) -> GeoMetadata
{
    if let IpAddr::V4(v4) = ip
    {
        for rule in STATIC_PREFIXES
        {
            if cidr_matches(v4, rule.network, rule.prefix_len)
            {
                return GeoMetadata
                {
                    region: rule.region,
                    country_code: Some(rule.country_code.to_string()),
                    city: Some(rule.city.to_string()),
                    datacenter: Some(rule.datacenter.to_string()),
                    asn: Some(rule.asn.to_string()),
                    isp: Some(rule.isp.to_string()),
                    source: "static-prefix".to_string(),
                };
            }
        }
    }

    GeoMetadata
    {
        region: GenshinRegion::Unknown,
        country_code: None,
        city: None,
        datacenter: None,
        asn: None,
        isp: None,
        source: "unresolved".to_string(),
    }
}

fn cidr_matches(ip: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool
{
    if prefix_len == 0
    {
        return true;
    }
    let mask = u32::MAX
        .checked_shl(u32::from(32 - prefix_len))
        .unwrap_or(0);
    (u32::from(ip) & mask) == (u32::from(network) & mask)
}

fn is_public_ip(ip: IpAddr) -> bool
{
    match ip
    {
        IpAddr::V4(v4) =>
        {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_unspecified()
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn matches_known_static_cloud_prefixes()
    {
        let sg = classify_static_ip(IpAddr::V4(Ipv4Addr::new(47, 74, 15, 22)));
        assert_eq!(sg.region, GenshinRegion::Asia);
        assert_eq!(sg.city.as_deref(), Some("Singapore"));
        assert_eq!(sg.source, "static-prefix");

        let eu = classify_static_ip(IpAddr::V4(Ipv4Addr::new(47, 254, 10, 1)));
        assert_eq!(eu.region, GenshinRegion::Europe);
        assert_eq!(eu.country_code.as_deref(), Some("DE"));
    }

    #[test]
    fn classifies_kcp_gameplay_vs_tcp_dispatch()
    {
        assert_eq!(
            classify_endpoint_role(TransportProtocol::Udp, 22101, 1, 0),
            EndpointRole::GameplayKcp
        );
        assert_eq!(
            classify_endpoint_role(TransportProtocol::Udp, 50123, 20, 20),
            EndpointRole::GameplayKcp
        );
        assert_eq!(
            classify_endpoint_role(TransportProtocol::Tcp, 443, 0, 0),
            EndpointRole::DispatchOrGate
        );
    }

    #[test]
    fn infers_region_from_country_codes()
    {
        assert_eq!(infer_genshin_region_from_country("JP"), GenshinRegion::Asia);
        assert_eq!(
            infer_genshin_region_from_country("HK"),
            GenshinRegion::TwHkMo
        );
        assert_eq!(
            infer_genshin_region_from_country("DE"),
            GenshinRegion::Europe
        );
        assert_eq!(
            infer_genshin_region_from_country("US"),
            GenshinRegion::America
        );
    }

    #[test]
    fn unwraps_rfc6052_nat64_ipv6_to_ipv4()
    {
        let nat64: IpAddr = "64:ff9b::12a1:f621".parse().expect("valid nat64");
        assert_eq!(
            unwrap_nat64_ipv4(nat64),
            IpAddr::V4(Ipv4Addr::new(18, 161, 246, 33))
        );
        let regular_v6: IpAddr = "2001:4860:4860::8888".parse().expect("valid v6");
        assert_eq!(unwrap_nat64_ipv4(regular_v6), regular_v6);
    }
}
