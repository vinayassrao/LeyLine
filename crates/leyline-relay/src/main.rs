use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use leyline_relay::{run_relay_blocking, RelayConfig};
use leyline_shared::StealthProfile;

fn print_usage()
{
    println!("Leyline Encrypted UDP Relay Server (ChaCha20-Poly1305 + Linux recvmmsg/GSO)");
    println!();
    println!("USAGE:");
    println!("  leyline-relay [OPTIONS]");
    println!();
    println!("OPTIONS:");
    println!("  --bind <IP:PORT>           UDP listen address (default: 0.0.0.0:51820)");
    println!("  --psk <SECRET>             Pre-shared key (or set LEYLINE_RELAY_PSK env var)");
    println!("  --stealth <standard|quic>  Wire profile: standard or quic (QUIC/MASQUE :443)");
    println!("  --no-gso                   Disable Linux UDP GRO/GSO socket offload hints");
    println!("  --session-timeout <SECS>   Idle session expiry in seconds (default: 120)");
    println!("  -h, --help                 Show this help message");
}

fn parse_cli_args() -> Result<Option<RelayConfig>, String>
{
    let mut cfg = RelayConfig::default();
    if let Ok(env_psk) = env::var("LEYLINE_RELAY_PSK")
    {
        let trimmed = env_psk.trim();
        if !trimmed.is_empty()
        {
            cfg.psk = trimmed.to_string();
        }
    }

    let args: Vec<String> = env::args().skip(1).collect();
    let mut idx = 0usize;
    while idx < args.len()
    {
        match args[idx].as_str()
        {
            "-h" | "--help" =>
            {
                print_usage();
                return Ok(None);
            }
            "--bind" =>
            {
                idx += 1;
                let raw = args
                    .get(idx)
                    .ok_or_else(|| "Missing value after --bind".to_string())?;
                cfg.bind_addr = raw
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("Invalid --bind address '{raw}': {e}"))?;
            }
            "--psk" =>
            {
                idx += 1;
                let raw = args
                    .get(idx)
                    .ok_or_else(|| "Missing value after --psk".to_string())?;
                cfg.psk = raw.trim().to_string();
            }
            "--stealth" =>
            {
                idx += 1;
                let raw = args
                    .get(idx)
                    .ok_or_else(|| "Missing value after --stealth".to_string())?;
                cfg.stealth_profile = match raw.to_ascii_lowercase().as_str()
                {
                    "standard" => StealthProfile::Standard,
                    "quic" | "quic443" | "masque" | "quic_masque_443" =>
                    {
                        StealthProfile::QuicMasque443
                    }
                    other =>
                    {
                        return Err(format!(
                            "Unknown --stealth profile '{other}' (use 'standard' or 'quic')"
                        ));
                    }
                };
            }
            "--no-gso" =>
            {
                cfg.enable_gso = false;
            }
            "--session-timeout" =>
            {
                idx += 1;
                let raw = args
                    .get(idx)
                    .ok_or_else(|| "Missing value after --session-timeout".to_string())?;
                let secs: u64 = raw
                    .parse()
                    .map_err(|_| format!("Invalid --session-timeout seconds '{raw}'"))?;
                cfg.session_timeout = Duration::from_secs(secs.max(10));
            }
            unknown =>
            {
                return Err(format!("Unrecognized argument '{unknown}' (try --help)"));
            }
        }
        idx += 1;
    }

    Ok(Some(cfg))
}

fn main() -> ExitCode
{
    let config = match parse_cli_args()
    {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) =>
        {
            eprintln!("[leyline-relay] error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let stop_flag = Arc::new(AtomicBool::new(false));
    if let Err(err) = run_relay_blocking(config, stop_flag)
    {
        eprintln!("[leyline-relay] fatal: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
