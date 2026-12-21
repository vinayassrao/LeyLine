# Leyline Release, Installer & Code Signing Guide

## 1. NSIS Windows Installer Build

Leyline ships with an NSIS uninstall hook (`src-tauri/nsis/installer-hooks.nsh`)
wired into `src-tauri/tauri.conf.json` with `"installMode": "perMachine"` so the
installer and uninstaller run elevated. Before removing binaries, the
uninstaller executes:

```powershell
"$INSTDIR\leyline-desktop.exe" --cleanup
```

This removes any persisted `/32` host split-tunnel routes from
`%LOCALAPPDATA%\Leyline\state.json`, sweeps any stale `LeylineTun` adapter,
clears Leyline's `NetQosPolicy` rules, and removes the state journal.

Build the production installer:

```powershell
pnpm tauri build --bundles nsis
```

## 2. Azure Trusted Signing (Authenticode) for Windows SmartScreen

To avoid Windows Defender SmartScreen "Unknown Publisher" warnings on public
releases, sign both `leyline-desktop.exe` and the generated NSIS setup `.exe`
using **Azure Trusted Signing** (formerly Microsoft Trusted Signing).

Prerequisites:
1. An Azure Trusted Signing account and identity-validated Certificate Profile.
2. `SignTool.exe` from the Windows SDK + the Azure Trusted Signing dlib.
3. A `metadata.json` file specifying `Endpoint`, `CodeSigningAccountName`, and
   `CertificateProfileName`.

Example signing command (CI/CD release pipeline):

```powershell
signtool.exe sign /v /debug /fd SHA256 `
  /tr "http://timestamp.acs.microsoft.com" /td SHA256 `
  /dlib "Azure.CodeSigning.Dlib.dll" `
  /dmdf "metadata.json" `
  "src-tauri\target\release\leyline-desktop.exe"
```

Verify signatures before uploading release artifacts:

```powershell
signtool.exe verify /pa /v "src-tauri\target\release\leyline-desktop.exe"
```

## 3. Wintun Binary Compliance

Only redistribute the official unmodified, signed `wintun.dll` (`v0.14.1`) from
WireGuard LLC alongside the verbatim `WINTUN_LICENSE.txt` and
`THIRD_PARTY_NOTICES.txt` files. Leyline interacts with `wintun.dll` strictly
through its Permitted API (`wintun.h`).
