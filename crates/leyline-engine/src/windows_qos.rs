use leyline_shared::QosPolicyStatus;
use serde::Deserialize;

use crate::current_unix_ms;
use crate::error::EngineError;
use crate::process_radar::is_process_elevated;
use crate::traits::QosPolicyController;

pub const DEFAULT_GAMING_DSCP: u8 = 46;
const MAX_DSCP_VALUE: u8 = 63;

const POLICY_SPECS: &[(&str, &str)] = &[
    ("Leyline-GenshinImpact", "GenshinImpact.exe"),
    ("Leyline-YuanShen", "YuanShen.exe"),
];

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct RawNetQosPolicy
{
    #[serde(rename = "Name", alias = "name")]
    name: String,
    #[serde(rename = "DSCPAction", alias = "DscpAction", alias = "dscpAction", default)]
    dscp_action: Option<i64>,
}

/// Validates that a DiffServ Code Point fits in the 6-bit IP header field (`0..=63`).
pub fn validate_dscp_value(dscp: u8) -> Result<u8, EngineError>
{
    if dscp > MAX_DSCP_VALUE
    {
        return Err(EngineError::Platform(format!(
            "Invalid DSCP value {dscp}: must be between 0 and {MAX_DSCP_VALUE}"
        )));
    }
    Ok(dscp)
}

/// Human-friendly label for common gaming DiffServ Code Point classes.
pub fn dscp_class_label(dscp: u8) -> &'static str
{
    match dscp
    {
        46 => "EF (Expedited Forwarding)",
        40 => "CS5 (Low-Latency Signaling)",
        34 => "AF41 (Interactive Streaming)",
        26 => "AF31 (Mission Critical)",
        0 => "Default (Best Effort)",
        _ => "Custom DiffServ",
    }
}

/// Parses `Get-NetQosPolicy ... | ConvertTo-Json` stdout whether empty, single object, or array.
fn parse_net_qos_json(raw_stdout: &str) -> Result<Vec<RawNetQosPolicy>, EngineError>
{
    let trimmed = raw_stdout.trim();
    if trimmed.is_empty() || trimmed == "null"
    {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[')
    {
        serde_json::from_str::<Vec<RawNetQosPolicy>>(trimmed)
            .map_err(|e| EngineError::Platform(format!("Failed to parse NetQoS JSON array: {e}")))
    }
    else
    {
        let single = serde_json::from_str::<RawNetQosPolicy>(trimmed)
            .map_err(|e| EngineError::Platform(format!("Failed to parse NetQoS JSON: {e}")))?;
        Ok(vec![single])
    }
}

fn build_apply_script(dscp: u8) -> String
{
    let mut parts = vec![
        "Remove-NetQosPolicy -Name 'Leyline-*' -Confirm:$false -ErrorAction SilentlyContinue"
            .to_string(),
    ];
    for &(policy_name, exe_name) in POLICY_SPECS
    {
        parts.push(format!(
            "New-NetQosPolicy -Name '{policy_name}' -AppPathNameMatchCondition '{exe_name}' \
             -NetworkProfile All -IPProtocolMatchCondition Both -DSCPAction {dscp} -ErrorAction Stop | Out-Null"
        ));
    }
    parts.push(inspect_script().to_string());
    parts.join("; ")
}

const fn inspect_script() -> &'static str
{
    "Get-NetQosPolicy -Name 'Leyline-*' -ErrorAction SilentlyContinue | \
     Select-Object Name, DSCPAction | ConvertTo-Json -Compress"
}

fn build_remove_script() -> String
{
    format!(
        "Remove-NetQosPolicy -Name 'Leyline-*' -Confirm:$false -ErrorAction SilentlyContinue; {}",
        inspect_script()
    )
}

fn status_from_policies(policies: Vec<RawNetQosPolicy>, is_elevated: bool) -> QosPolicyStatus
{
    let now = current_unix_ms();
    if policies.is_empty()
    {
        let detail = if is_elevated
        {
            "Not configured — enable QoS to tag Genshin Impact packets with DSCP 46 (EF)."
                .to_string()
        }
        else
        {
            "Not configured — Administrator privileges required to apply Windows QoS policies."
                .to_string()
        };
        return QosPolicyStatus
        {
            supported: true,
            is_elevated,
            enabled: false,
            dscp_value: 0,
            active_policies: Vec::new(),
            detail,
            last_checked_unix_ms: now,
        };
    }

    let dscp_value = policies
        .iter()
        .find_map(|p| p.dscp_action)
        .and_then(|v| u8::try_from(v).ok())
        .unwrap_or(DEFAULT_GAMING_DSCP);

    let active_policies: Vec<String> = policies.into_iter().map(|p| p.name).collect();
    let class_name = dscp_class_label(dscp_value);
    let detail = format!(
        "OS Packet Scheduler prioritizing Genshin traffic with DSCP {dscp_value} ({class_name}) via {}",
        active_policies.join(", ")
    );

    QosPolicyStatus
    {
        supported: true,
        is_elevated,
        enabled: true,
        dscp_value,
        active_policies,
        detail,
        last_checked_unix_ms: now,
    }
}

/// Manages OS-layer Windows `NetQosPolicy` DSCP rules for `GenshinImpact.exe` and `YuanShen.exe`.
#[derive(Debug, Default)]
pub struct WindowsQosManager;

impl WindowsQosManager
{
    pub fn new() -> Self
    {
        Self
    }

    #[cfg(windows)]
    fn run_powershell(script: &str) -> Result<String, EngineError>
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| EngineError::Platform(format!("Failed to launch powershell.exe: {e}")))?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !output.status.success()
        {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr.is_empty() { stdout } else { stderr };
            return Err(EngineError::Platform(format!(
                "Windows QoS command failed: {detail}"
            )));
        }

        Ok(stdout)
    }

    #[cfg(not(windows))]
    fn run_powershell(_script: &str) -> Result<String, EngineError>
    {
        Err(EngineError::Platform(
            "Windows NetQosPolicy is only available on Windows".to_string(),
        ))
    }

    fn require_elevation() -> Result<(), EngineError>
    {
        if !is_process_elevated()
        {
            return Err(EngineError::Platform(
                "Administrator privileges required to modify Windows QoS policies. Relaunch Leyline as Administrator."
                    .to_string(),
            ));
        }
        Ok(())
    }
}

impl QosPolicyController for WindowsQosManager
{
    fn inspect_status(&self) -> QosPolicyStatus
    {
        let elevated = is_process_elevated();
        #[cfg(not(windows))]
        {
            return QosPolicyStatus
            {
                supported: false,
                is_elevated: elevated,
                enabled: false,
                dscp_value: 0,
                active_policies: Vec::new(),
                detail: "Windows NetQosPolicy is only supported on Windows.".to_string(),
                last_checked_unix_ms: current_unix_ms(),
            };
        }

        #[cfg(windows)]
        match Self::run_powershell(inspect_script()).and_then(|out| parse_net_qos_json(&out))
        {
            Ok(policies) => status_from_policies(policies, elevated),
            Err(err) => QosPolicyStatus
            {
                supported: false,
                is_elevated: elevated,
                enabled: false,
                dscp_value: 0,
                active_policies: Vec::new(),
                detail: format!("QoS policy inspection unavailable: {err}"),
                last_checked_unix_ms: current_unix_ms(),
            },
        }
    }

    fn apply_policy(&self, dscp_value: u8) -> Result<QosPolicyStatus, EngineError>
    {
        let valid_dscp = validate_dscp_value(dscp_value)?;
        Self::require_elevation()?;
        let script = build_apply_script(valid_dscp);
        let stdout = Self::run_powershell(&script)?;
        let policies = parse_net_qos_json(&stdout)?;
        Ok(status_from_policies(policies, true))
    }

    fn remove_policy(&self) -> Result<QosPolicyStatus, EngineError>
    {
        Self::require_elevation()?;
        let script = build_remove_script();
        let stdout = Self::run_powershell(&script)?;
        let policies = parse_net_qos_json(&stdout)?;
        Ok(status_from_policies(policies, true))
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn validates_dscp_range()
    {
        assert_eq!(validate_dscp_value(0), Ok(0));
        assert_eq!(validate_dscp_value(46), Ok(46));
        assert_eq!(validate_dscp_value(63), Ok(63));
        assert!(validate_dscp_value(64).is_err());
        assert!(validate_dscp_value(255).is_err());
    }

    #[test]
    fn parses_empty_single_and_array_net_qos_json()
    {
        assert!(parse_net_qos_json("").unwrap().is_empty());
        assert!(parse_net_qos_json("   ").unwrap().is_empty());
        assert!(parse_net_qos_json("null").unwrap().is_empty());

        let single = r#"{"Name":"Leyline-GenshinImpact","AppPathNameMatchCondition":"GenshinImpact.exe","DSCPAction":46}"#;
        let parsed_single = parse_net_qos_json(single).unwrap();
        assert_eq!(parsed_single.len(), 1);
        assert_eq!(parsed_single[0].name, "Leyline-GenshinImpact");
        assert_eq!(parsed_single[0].dscp_action, Some(46));

        let arr = r#"[{"Name":"Leyline-GenshinImpact","DSCPAction":46},{"Name":"Leyline-YuanShen","DSCPAction":46}]"#;
        let parsed_arr = parse_net_qos_json(arr).unwrap();
        assert_eq!(parsed_arr.len(), 2);
        assert_eq!(parsed_arr[1].name, "Leyline-YuanShen");
    }

    #[test]
    fn builds_expected_status_from_policies()
    {
        let empty = status_from_policies(Vec::new(), false);
        assert!(!empty.enabled);
        assert_eq!(empty.dscp_value, 0);
        assert!(empty.detail.contains("Administrator privileges required"));

        let policies = vec![
            RawNetQosPolicy
            {
                name: "Leyline-GenshinImpact".to_string(),
                dscp_action: Some(46),
            },
            RawNetQosPolicy
            {
                name: "Leyline-YuanShen".to_string(),
                dscp_action: Some(46),
            },
        ];
        let active = status_from_policies(policies, true);
        assert!(active.enabled);
        assert_eq!(active.dscp_value, 46);
        assert_eq!(active.active_policies.len(), 2);
        assert!(active.detail.contains("EF (Expedited Forwarding)"));
    }

    #[test]
    fn apply_script_clears_and_recreates_both_clients()
    {
        let script = build_apply_script(34);
        assert!(script.contains("Remove-NetQosPolicy -Name 'Leyline-*'"));
        assert!(script.contains("GenshinImpact.exe"));
        assert!(script.contains("YuanShen.exe"));
        assert!(script.contains("-DSCPAction 34"));
    }
}
