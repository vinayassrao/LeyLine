use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use leyline_shared::{CaptureModeStatus, UdpCaptureStatus};

use crate::tcp_inspector::is_routable_remote_endpoint;
use crate::traits::{RawUdpFlow, UdpFlowTracker};

/// Maximum age before an inactive UDP flow is pruned from the live flow table.
pub const FLOW_TTL_MS: u64 = 25_000;

/// Direction of an observed UDP datagram relative to the local game client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketDirection
{
    Outbound,
    Inbound,
}

/// Decoded UDP packet metadata extracted from an ETW kernel network event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacketSample
{
    pub pid: u32,
    pub direction: PacketDirection,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub byte_len: u64,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct FlowKey
{
    pid: u32,
    local_addr: IpAddr,
    local_port: u16,
    remote_addr: IpAddr,
    remote_port: u16,
}

#[derive(Debug, Clone)]
struct FlowAccumulator
{
    packets_tx: u64,
    packets_rx: u64,
    bytes_tx: u64,
    bytes_rx: u64,
    last_seen_unix_ms: u64,
}

/// Thread-safe sliding-window aggregator that turns raw UDP packet samples into per-PID flows.
#[derive(Debug, Default)]
pub struct UdpFlowAggregator
{
    flows: Mutex<HashMap<FlowKey, FlowAccumulator>>,
}

impl UdpFlowAggregator
{
    pub fn new() -> Self
    {
        Self::default()
    }

    /// Records a single UDP packet observation into the sliding window table.
    pub fn record(&self, sample: UdpPacketSample, now_unix_ms: u64)
    {
        if !is_routable_remote_endpoint(sample.remote_addr, sample.remote_port)
        {
            return;
        }

        let key = FlowKey
        {
            pid: sample.pid,
            local_addr: sample.local_addr,
            local_port: sample.local_port,
            remote_addr: sample.remote_addr,
            remote_port: sample.remote_port,
        };

        let Ok(mut guard) = self.flows.lock() else
        {
            return;
        };

        let entry = guard.entry(key).or_insert(FlowAccumulator
        {
            packets_tx: 0,
            packets_rx: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            last_seen_unix_ms: now_unix_ms,
        });

        match sample.direction
        {
            PacketDirection::Outbound =>
            {
                entry.packets_tx = entry.packets_tx.saturating_add(1);
                entry.bytes_tx = entry.bytes_tx.saturating_add(sample.byte_len);
            }
            PacketDirection::Inbound =>
            {
                entry.packets_rx = entry.packets_rx.saturating_add(1);
                entry.bytes_rx = entry.bytes_rx.saturating_add(sample.byte_len);
            }
        }
        entry.last_seen_unix_ms = now_unix_ms;
    }

    /// Returns active UDP flows for `pid`, pruning expired entries and ranking gameplay candidates first.
    pub fn flows_for_pid(&self, pid: u32, now_unix_ms: u64) -> Vec<RawUdpFlow>
    {
        let Ok(mut guard) = self.flows.lock() else
        {
            return Vec::new();
        };

        guard.retain(|_, acc| now_unix_ms.saturating_sub(acc.last_seen_unix_ms) <= FLOW_TTL_MS);

        let mut flows: Vec<RawUdpFlow> = guard
            .iter()
            .filter(|(k, _)| k.pid == pid)
            .map(|(k, acc)| RawUdpFlow
            {
                pid: k.pid,
                local_addr: k.local_addr,
                local_port: k.local_port,
                remote_addr: k.remote_addr,
                remote_port: k.remote_port,
                packets_tx: acc.packets_tx,
                packets_rx: acc.packets_rx,
                bytes_tx: acc.bytes_tx,
                bytes_rx: acc.bytes_rx,
                last_seen_unix_ms: acc.last_seen_unix_ms,
            })
            .collect();

        flows.sort_by(|a, b|
        {
            score_gameplay_flow(b)
                .cmp(&score_gameplay_flow(a))
                .then_with(|| b.last_seen_unix_ms.cmp(&a.last_seen_unix_ms))
        });

        flows
    }
}

/// Scores a UDP flow by how strongly it matches a Genshin Impact KCP gameplay session.
pub fn score_gameplay_flow(flow: &RawUdpFlow) -> u64
{
    let mut score = flow.packets_tx.saturating_add(flow.packets_rx);

    // Bidirectional traffic strongly indicates an active handshake/tick loop rather than a probe.
    if flow.packets_tx > 0 && flow.packets_rx > 0
    {
        score = score.saturating_add(50_000);
    }

    // Genshin Impact's primary KCP/UDP gameplay ports are 22101 and 22102.
    if matches!(flow.remote_port, 22101 | 22102)
    {
        score = score.saturating_add(100_000);
    }
    else if (22100..=22200).contains(&flow.remote_port)
    {
        score = score.saturating_add(25_000);
    }

    score
}

fn build_udp_sample(
    pid: u32,
    byte_len: u64,
    direction: PacketDirection,
    daddr: IpAddr,
    saddr: IpAddr,
    dport: u16,
    sport: u16,
) -> UdpPacketSample
{
    let (local_addr, local_port, remote_addr, remote_port) = match direction
    {
        PacketDirection::Outbound => (saddr, sport, daddr, dport),
        PacketDirection::Inbound => (daddr, dport, saddr, sport),
    };
    UdpPacketSample
    {
        pid,
        direction,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        byte_len,
    }
}

/// Parses `Microsoft-Windows-Kernel-Network` Event IDs 42 (UDP/IPv4 Send) and 43 (UDP/IPv4 Recv).
///
/// Manifest field order: `PID(u32)`, `size(u32)`, `daddr(u32)`, `saddr(u32)`, `dport(u16)`, `sport(u16)`.
pub fn parse_kernel_network_udp_ipv4(event_id: u16, payload: &[u8]) -> Option<UdpPacketSample>
{
    let direction = match event_id
    {
        42 => PacketDirection::Outbound,
        43 => PacketDirection::Inbound,
        _ => return None,
    };

    if payload.len() < 20
    {
        return None;
    }

    let pid = u32::from_le_bytes(payload[0..4].try_into().ok()?);
    let byte_len = u32::from_le_bytes(payload[4..8].try_into().ok()?) as u64;
    let daddr = IpAddr::V4(Ipv4Addr::new(
        payload[8],
        payload[9],
        payload[10],
        payload[11],
    ));
    let saddr = IpAddr::V4(Ipv4Addr::new(
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ));
    let dport = u16::from_be_bytes([payload[16], payload[17]]);
    let sport = u16::from_be_bytes([payload[18], payload[19]]);

    Some(build_udp_sample(
        pid, byte_len, direction, daddr, saddr, dport, sport,
    ))
}

/// Parses `Microsoft-Windows-Kernel-Network` Event IDs 58 (UDP/IPv6 Send) and 59 (UDP/IPv6 Recv).
///
/// Manifest field order: `PID(u32)`, `size(u32)`, `daddr([u8;16])`, `saddr([u8;16])`, `dport(u16)`, `sport(u16)`.
pub fn parse_kernel_network_udp_ipv6(event_id: u16, payload: &[u8]) -> Option<UdpPacketSample>
{
    let direction = match event_id
    {
        58 => PacketDirection::Outbound,
        59 => PacketDirection::Inbound,
        _ => return None,
    };

    if payload.len() < 44
    {
        return None;
    }

    let pid = u32::from_le_bytes(payload[0..4].try_into().ok()?);
    let byte_len = u32::from_le_bytes(payload[4..8].try_into().ok()?) as u64;
    let daddr_bytes: [u8; 16] = payload[8..24].try_into().ok()?;
    let saddr_bytes: [u8; 16] = payload[24..40].try_into().ok()?;
    let dport = u16::from_be_bytes([payload[40], payload[41]]);
    let sport = u16::from_be_bytes([payload[42], payload[43]]);

    Some(build_udp_sample(
        pid,
        byte_len,
        direction,
        IpAddr::V6(Ipv6Addr::from(daddr_bytes)),
        IpAddr::V6(Ipv6Addr::from(saddr_bytes)),
        dport,
        sport,
    ))
}

/// Real-time Windows ETW UDP monitor subscribing to `Microsoft-Windows-Kernel-Network`.
pub struct EtwUdpMonitor
{
    aggregator: Arc<UdpFlowAggregator>,
    status: Arc<Mutex<UdpCaptureStatus>>,
    #[cfg(target_os = "windows")]
    trace_handle: Arc<Mutex<Option<u64>>>,
    #[cfg(target_os = "windows")]
    stop_requested: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    session_name_wide: Vec<u16>,
}

impl Default for EtwUdpMonitor
{
    fn default() -> Self
    {
        Self::start()
    }
}

impl EtwUdpMonitor
{
    /// Starts the background ETW session; gracefully falls back to `ElevationRequired` if not Admin.
    pub fn start() -> Self
    {
        let aggregator = Arc::new(UdpFlowAggregator::new());
        let initial_status = UdpCaptureStatus
        {
            mode: CaptureModeStatus::Unavailable,
            detail: "Initializing ETW UDP flow monitor...".to_string(),
        };
        let status = Arc::new(Mutex::new(initial_status));

        #[cfg(target_os = "windows")]
        {
            let session_name_wide: Vec<u16> =
                "LeylineKernelNetworkTrace\0".encode_utf16().collect();
            let trace_handle = Arc::new(Mutex::new(None));
            let stop_requested = Arc::new(AtomicBool::new(false));

            windows_etw::spawn_etw_session(
                Arc::clone(&aggregator),
                Arc::clone(&status),
                Arc::clone(&trace_handle),
                Arc::clone(&stop_requested),
                session_name_wide.clone(),
            );

            Self
            {
                aggregator,
                status,
                trace_handle,
                stop_requested,
                session_name_wide,
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            if let Ok(mut s) = status.lock()
            {
                *s = UdpCaptureStatus
                {
                    mode: CaptureModeStatus::Unavailable,
                    detail: "ETW UDP capture is only supported on Windows".to_string(),
                };
            }
            Self { aggregator, status }
        }
    }
}

impl UdpFlowTracker for EtwUdpMonitor
{
    fn status(&self) -> UdpCaptureStatus
    {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or(UdpCaptureStatus
            {
                mode: CaptureModeStatus::Unavailable,
                detail: "ETW status lock poisoned".to_string(),
            })
    }

    fn active_flows_for_pid(&self, pid: u32, now_unix_ms: u64) -> Vec<RawUdpFlow>
    {
        self.aggregator.flows_for_pid(pid, now_unix_ms)
    }
}

#[cfg(target_os = "windows")]
impl Drop for EtwUdpMonitor
{
    fn drop(&mut self)
    {
        self.stop_requested.store(true, Ordering::Release);
        let had_active_trace = if let Ok(mut guard) = self.trace_handle.lock()
        {
            if let Some(handle) = guard.take()
            {
                unsafe
                {
                    windows_sys::Win32::System::Diagnostics::Etw::CloseTrace(
                        windows_sys::Win32::System::Diagnostics::Etw::PROCESSTRACE_HANDLE
                        {
                            Value: handle,
                        },
                    );
                }
                true
            }
            else
            {
                false
            }
        }
        else
        {
            false
        };

        if had_active_trace
        {
            windows_etw::stop_existing_trace_session(&self.session_name_wide);
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_etw
{
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use leyline_shared::{CaptureModeStatus, UdpCaptureStatus};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    };

    use super::{parse_kernel_network_udp_ipv4, parse_kernel_network_udp_ipv6, UdpFlowAggregator};

    /// `Microsoft-Windows-Kernel-Network` (`{7DD42A49-5329-4832-8DFD-43D979153A88}`).
    const KERNEL_NETWORK_GUID: GUID = GUID
    {
        data1: 0x7DD4_2A49,
        data2: 0x5329,
        data3: 0x4832,
        data4: [0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88],
    };

    const KEYWORD_IPV4: u64 = 0x10;
    const KEYWORD_IPV6: u64 = 0x20;
    const INVALID_TRACE_HANDLE: u64 = u64::MAX;

    pub fn stop_existing_trace_session(session_name_wide: &[u16])
    {
        let mut buf = allocate_properties_buffer(session_name_wide);
        let props_ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        unsafe
        {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                session_name_wide.as_ptr(),
                props_ptr,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }

    pub fn spawn_etw_session(
        aggregator: Arc<UdpFlowAggregator>,
        status: Arc<Mutex<UdpCaptureStatus>>,
        trace_handle_slot: Arc<Mutex<Option<u64>>>,
        stop_requested: Arc<AtomicBool>,
        session_name_wide: Vec<u16>,
    )
    {
        std::thread::spawn(move ||
        {
            if stop_requested.load(Ordering::Acquire)
            {
                return;
            }

            let mut props_buf = allocate_properties_buffer(&session_name_wide);
            let props_ptr = props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };

            let mut start_err =
                unsafe { StartTraceW(&mut session_handle, session_name_wide.as_ptr(), props_ptr) };

            if start_err == ERROR_ALREADY_EXISTS
            {
                stop_existing_trace_session(&session_name_wide);
                props_buf = allocate_properties_buffer(&session_name_wide);
                let retry_ptr = props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
                start_err = unsafe
                {
                    StartTraceW(&mut session_handle, session_name_wide.as_ptr(), retry_ptr)
                };
            }

            if start_err != ERROR_SUCCESS
            {
                let next_status = if start_err == ERROR_ACCESS_DENIED
                {
                    UdpCaptureStatus
                    {
                        mode: CaptureModeStatus::ElevationRequired,
                        detail: "Run Leyline as Administrator to unlock real-time ETW UDP server detection (TCP sockets remain active).".to_string(),
                    }
                }
                else
                {
                    UdpCaptureStatus
                    {
                        mode: CaptureModeStatus::Unavailable,
                        detail: format!("ETW StartTraceW failed (Win32 error {start_err})"),
                    }
                };
                if let Ok(mut guard) = status.lock()
                {
                    *guard = next_status;
                }
                return;
            }

            if stop_requested.load(Ordering::Acquire)
            {
                stop_existing_trace_session(&session_name_wide);
                return;
            }

            let enable_params = ENABLE_TRACE_PARAMETERS
            {
                Version: 2,
                EnableProperty: 0,
                ControlFlags: 0,
                SourceId: GUID
                {
                    data1: 0,
                    data2: 0,
                    data3: 0,
                    data4: [0; 8],
                },
                EnableFilterDesc: std::ptr::null_mut(),
                FilterDescCount: 0,
            };

            let enable_err = unsafe
            {
                EnableTraceEx2(
                    session_handle,
                    &KERNEL_NETWORK_GUID,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    KEYWORD_IPV4 | KEYWORD_IPV6,
                    0,
                    0,
                    &enable_params,
                )
            };

            if enable_err != ERROR_SUCCESS
            {
                if let Ok(mut guard) = status.lock()
                {
                    *guard = UdpCaptureStatus
                    {
                        mode: if enable_err == ERROR_ACCESS_DENIED
                        {
                            CaptureModeStatus::ElevationRequired
                        }
                        else
                        {
                            CaptureModeStatus::Unavailable
                        },
                        detail: format!("ETW EnableTraceEx2 failed (Win32 error {enable_err})"),
                    };
                }
                stop_existing_trace_session(&session_name_wide);
                return;
            }

            let ctx_ptr = Box::into_raw(Box::new(Arc::clone(&aggregator)));
            let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
            logfile.LoggerName = session_name_wide.as_ptr() as *mut u16;
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);
            logfile.Context = ctx_ptr.cast();

            let consumer_handle = unsafe { OpenTraceW(&mut logfile) };
            if consumer_handle.Value == INVALID_TRACE_HANDLE
            {
                unsafe
                {
                    drop(Box::from_raw(ctx_ptr));
                }
                if let Ok(mut guard) = status.lock()
                {
                    *guard = UdpCaptureStatus
                    {
                        mode: CaptureModeStatus::Unavailable,
                        detail: "ETW OpenTraceW returned invalid handle".to_string(),
                    };
                }
                stop_existing_trace_session(&session_name_wide);
                return;
            }

            if stop_requested.load(Ordering::Acquire)
            {
                unsafe
                {
                    CloseTrace(consumer_handle);
                    drop(Box::from_raw(ctx_ptr));
                }
                stop_existing_trace_session(&session_name_wide);
                return;
            }

            if let Ok(mut guard) = trace_handle_slot.lock()
            {
                *guard = Some(consumer_handle.Value);
            }

            if let Ok(mut guard) = status.lock()
            {
                *guard = UdpCaptureStatus
                {
                    mode: CaptureModeStatus::Active,
                    detail:
                        "Real-time ETW UDP flow capture active (Microsoft-Windows-Kernel-Network)"
                            .to_string(),
                };
            }

            unsafe
            {
                let handles = [consumer_handle];
                ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                if let Ok(mut guard) = trace_handle_slot.lock()
                {
                    if let Some(handle_val) = guard.take()
                    {
                        CloseTrace(PROCESSTRACE_HANDLE { Value: handle_val });
                    }
                }
                drop(Box::from_raw(ctx_ptr));
            }
        });
    }

    /// Allocates an 8-byte aligned buffer (`Vec<u64>`) holding `EVENT_TRACE_PROPERTIES` + session name.
    fn allocate_properties_buffer(session_name_wide: &[u16]) -> Vec<u64>
    {
        let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
        let name_bytes = std::mem::size_of_val(session_name_wide);
        let total_size = props_size + name_bytes;
        let word_count = total_size.div_ceil(size_of::<u64>());

        let mut buffer = vec![0u64; word_count];
        let props = unsafe { &mut *(buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
        props.Wnode.BufferSize = total_size as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC clock resolution
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = props_size as u32;
        props.BufferSize = 64;
        props.MinimumBuffers = 4;
        props.MaximumBuffers = 32;
        props.FlushTimer = 1;

        buffer
    }

    unsafe extern "system" fn event_record_callback(event_record: *mut EVENT_RECORD)
    {
        if event_record.is_null()
        {
            return;
        }
        let record = &*event_record;
        if record.UserContext.is_null() || record.UserData.is_null() || record.UserDataLength == 0
        {
            return;
        }

        let event_id = record.EventHeader.EventDescriptor.Id;
        let payload = std::slice::from_raw_parts(
            record.UserData as *const u8,
            record.UserDataLength as usize,
        );

        let sample = match event_id
        {
            42 | 43 => parse_kernel_network_udp_ipv4(event_id, payload),
            58 | 59 => parse_kernel_network_udp_ipv6(event_id, payload),
            _ => None,
        };

        if let Some(sample) = sample
        {
            let aggregator = &*(record.UserContext as *const Arc<UdpFlowAggregator>);
            aggregator.record(sample, crate::current_unix_ms());
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn build_ipv4_payload(
        pid: u32,
        size: u32,
        daddr: [u8; 4],
        saddr: [u8; 4],
        dport: u16,
        sport: u16,
    ) -> Vec<u8>
    {
        let mut buf = Vec::with_capacity(28);
        buf.extend_from_slice(&pid.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&daddr);
        buf.extend_from_slice(&saddr);
        buf.extend_from_slice(&dport.to_be_bytes());
        buf.extend_from_slice(&sport.to_be_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // seqnum
        buf.extend_from_slice(&0u32.to_le_bytes()); // connid
        buf
    }

    #[test]
    fn parses_kernel_network_udp_ipv4_send_and_recv()
    {
        let tx_payload = build_ipv4_payload(
            8192,
            128,
            [47, 91, 200, 10],
            [192, 168, 1, 50],
            22101,
            54321,
        );
        let tx = parse_kernel_network_udp_ipv4(42, &tx_payload).expect("valid send event");
        assert_eq!(tx.pid, 8192);
        assert_eq!(tx.direction, PacketDirection::Outbound);
        assert_eq!(tx.local_addr, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(tx.local_port, 54321);
        assert_eq!(tx.remote_addr, IpAddr::V4(Ipv4Addr::new(47, 91, 200, 10)));
        assert_eq!(tx.remote_port, 22101);
        assert_eq!(tx.byte_len, 128);

        let rx_payload = build_ipv4_payload(
            8192,
            256,
            [192, 168, 1, 50],
            [47, 91, 200, 10],
            54321,
            22101,
        );
        let rx = parse_kernel_network_udp_ipv4(43, &rx_payload).expect("valid recv event");
        assert_eq!(rx.direction, PacketDirection::Inbound);
        assert_eq!(rx.remote_addr, IpAddr::V4(Ipv4Addr::new(47, 91, 200, 10)));
        assert_eq!(rx.remote_port, 22101);
        assert_eq!(rx.local_port, 54321);
    }

    #[test]
    fn rejects_truncated_or_unknown_etw_events()
    {
        assert!(parse_kernel_network_udp_ipv4(42, &[0u8; 19]).is_none());
        assert!(parse_kernel_network_udp_ipv4(10, &[0u8; 24]).is_none());
        assert!(parse_kernel_network_udp_ipv6(58, &[0u8; 43]).is_none());
    }

    #[test]
    fn parses_kernel_network_udp_ipv6()
    {
        let mut buf = Vec::with_capacity(48);
        buf.extend_from_slice(&4040u32.to_le_bytes());
        buf.extend_from_slice(&96u32.to_le_bytes());
        let remote = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1);
        let local = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        buf.extend_from_slice(&remote.octets());
        buf.extend_from_slice(&local.octets());
        buf.extend_from_slice(&22102u16.to_be_bytes());
        buf.extend_from_slice(&60000u16.to_be_bytes());

        let sample = parse_kernel_network_udp_ipv6(58, &buf).expect("valid ipv6 send");
        assert_eq!(sample.pid, 4040);
        assert_eq!(sample.remote_addr, IpAddr::V6(remote));
        assert_eq!(sample.remote_port, 22102);
        assert_eq!(sample.local_port, 60000);
    }

    #[test]
    fn aggregator_ranks_kcp_gameplay_flow_highest_and_prunes_stale()
    {
        let agg = UdpFlowAggregator::new();
        let now = 100_000;

        // Stray outbound STUN/UDP probe on port 3478
        agg.record(
            UdpPacketSample
            {
                pid: 777,
                direction: PacketDirection::Outbound,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                local_port: 50000,
                remote_addr: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                remote_port: 3478,
                byte_len: 48,
            },
            now - 1_000,
        );

        // Active bidirectional KCP gameplay stream on port 22101
        agg.record(
            UdpPacketSample
            {
                pid: 777,
                direction: PacketDirection::Outbound,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                local_port: 51111,
                remote_addr: IpAddr::V4(Ipv4Addr::new(47, 91, 200, 10)),
                remote_port: 22101,
                byte_len: 120,
            },
            now - 500,
        );
        agg.record(
            UdpPacketSample
            {
                pid: 777,
                direction: PacketDirection::Inbound,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                local_port: 51111,
                remote_addr: IpAddr::V4(Ipv4Addr::new(47, 91, 200, 10)),
                remote_port: 22101,
                byte_len: 300,
            },
            now - 100,
        );

        // Stale flow beyond FLOW_TTL_MS
        agg.record(
            UdpPacketSample
            {
                pid: 777,
                direction: PacketDirection::Outbound,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
                local_port: 52222,
                remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                remote_port: 22102,
                byte_len: 60,
            },
            now - FLOW_TTL_MS - 500,
        );

        let flows = agg.flows_for_pid(777, now);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].remote_port, 22101);
        assert_eq!(flows[0].bytes_tx, 120);
        assert_eq!(flows[0].bytes_rx, 300);
    }
}
