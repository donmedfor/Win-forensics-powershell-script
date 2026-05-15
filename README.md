# Invoke-SecurityInventory

A read-only PowerShell forensic data collector for Windows systems. Designed for incident response, security auditing, and forensic triage — it captures a comprehensive snapshot of system state without modifying anything.

---

## Features

- **System Metadata** — OS version, build, architecture, uptime, BIOS info, hardware specs, timezone, and currently logged-on users
- **Running Processes** — PID, memory/CPU usage, file path, owner, company, version info, and SHA-256 hash of each process executable
- **Network Connections** — All active TCP connections and UDP endpoints with associated process names
- **Installed Software** — Full registry-based software inventory (64-bit, 32-bit, and per-user scopes)
- **Windows Event Logs** — Structured CSV/JSON export of high-value Security, System, and Application events over a configurable lookback window
- **Local Users & Groups** — Account status, last logon, password policy, SID, and expiry info
- **Services** — All Windows services with state, start mode, run-as account, and executable path
- **Scheduled Tasks** — Task name, path, state, author, triggers, actions, last/next run time, and run-as user
- **Startup Items** — Registry Run keys (HKLM/HKCU, 32-bit/64-bit) and startup folder entries
- **Raw EVTX Export** *(optional)* — Exports `.evtx` files for Security, System, and Application logs via `wevtutil`
- **Collection Manifest** — A `00_manifest.json` summarising all artefacts, elapsed time, and collection metadata

All output is written to a timestamped folder — the system is never modified.

---

## Requirements

| Requirement | Details |
|---|---|
| PowerShell | 5.1 or later |
| OS | Windows (tested on Windows 10/11 and Windows Server 2016+) |
| Elevation | Recommended for full data access; required for EVTX export |

---

## Usage

```powershell
# Run with defaults (48-hour event lookback, output to Desktop\scripts)
.\Invoke-SecurityInventory.ps1

# Custom output path with a 72-hour lookback
.\Invoke-SecurityInventory.ps1 -OutputRoot "C:\IR\Collections" -EventLookbackHours 72

# Full collection including raw EVTX files (requires Administrator)
.\Invoke-SecurityInventory.ps1 -OutputRoot "C:\IR\Collections" -EventLookbackHours 72 -ExportEvtx
```

---

## Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-OutputRoot` | `string` | `Desktop\scripts` | Base directory where the timestamped collection folder is created |
| `-EventLookbackHours` | `int` | `48` | Hours of event log history to collect (valid range: 1–720) |
| `-ExportEvtx` | `switch` | *(off)* | Also export raw `.evtx` files for Security, System, and Application logs. Requires elevation. |

---

## Output Structure

Each run creates a folder named `SecurityInventory_<timestamp>` inside `OutputRoot`. Every artefact is exported in both **CSV** and **JSON** formats.

```
SecurityInventory_2025-06-10_14-30-00/
├── 00_manifest.json
├── 01_metadata.json
├── 02_processes.csv / .json
├── 03_network_connections.csv / .json
├── 04_installed_software.csv / .json
├── 05_eventlog_security.csv / .json
├── 05_eventlog_system.csv / .json
├── 05_eventlog_application.csv / .json
├── 06_local_users.csv / .json
├── 07_services.csv / .json
├── 08_scheduled_tasks.csv / .json
├── 09_startup_items.csv / .json
└── evtx_raw/                     ← only when -ExportEvtx is used
    ├── security.evtx
    ├── system.evtx
    └── application.evtx
```

---

## Security Event IDs Collected

The Security log is filtered to the following high-value event IDs to keep output manageable:

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon attempt |
| 4634 | Logoff |
| 4648 | Logon with explicit credentials |
| 4672 | Special privileges assigned to new logon |
| 4688 | New process created |
| 4698 / 4699 / 4700 / 4702 | Scheduled task created / deleted / enabled / updated |
| 4719 | System audit policy changed |
| 4720 / 4722 / 4724 | User account created / enabled / password reset |
| 4728 / 4732 / 4756 | Member added to security group |
| 7034 / 7036 / 7045 | Service crashed / state changed / new service installed |
| 1102 | Audit log cleared |

---

## Notes

- Running **without elevation** will still collect most data, but some process owners, Security log events, and EVTX exports may be incomplete or unavailable.
- `$ErrorActionPreference` is set to `SilentlyContinue` to suppress access-denied noise; check the manifest for artefact counts to verify collection completeness.
- This script is intended for **authorized security auditing and incident response only**. Do not run it on systems you are not permitted to audit.

---

## License

This project is provided as-is for authorized security and incident response use. Review and adapt to your organisation's policies before deployment.
