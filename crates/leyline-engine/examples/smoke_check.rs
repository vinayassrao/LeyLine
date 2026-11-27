use std::thread::sleep;
use std::time::Duration;

use leyline_engine::{ServerLocator, TcpSocketInspector, WindowsTcpInspector};

fn main() {
    let tcp = WindowsTcpInspector::new();
    match tcp.list_pid_sockets(std::process::id()) {
        Ok(self_sockets) => println!(
            "[smoke] WindowsTcpInspector ok: {} external sockets on self PID",
            self_sockets.len()
        ),
        Err(err) => println!("[smoke] WindowsTcpInspector returned: {err}"),
    }

    let mut locator = ServerLocator::windows_default();
    // Give the background ETW session thread a moment to settle into Active or ElevationRequired.
    sleep(Duration::from_millis(250));
    let snapshot = locator.locate();
    println!(
        "[smoke] is_elevated={} detected={} launcher={} udp_mode={:?} ({})",
        snapshot.radar.is_elevated,
        snapshot.radar.detected,
        snapshot.radar.launcher_running,
        snapshot.udp_capture.mode,
        snapshot.udp_capture.detail
    );
}
