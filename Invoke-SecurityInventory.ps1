#Requires -Version 5.1
<#
.SYNOPSIS
    System & Security Inventory Script — Read-only forensic data collector.

.DESCRIPTION
    Collects system metadata, running processes, network connections, installed
    software, and Windows Event Log entries into a timestamped output folder.
    Does NOT modify system state or require a reboot.

.PARAMETER OutputRoot
    Base directory where the timestamped collection folder will be created.
    Defaults to the user's Desktop.

.PARAMETER EventLookbackHours
    How many hours back to pull Event Log entries (24–72 recommended).
    Defaults to 48.

.PARAMETER ExportEvtx
    If set, raw .evtx files for Security, System, and Application logs are
    exported in addition to the CSV/JSON artefacts (requires elevation).

.EXAMPLE
    # Run with defaults (48-hour lookback, no raw EVTX export)
    .\Invoke-SecurityInventory.ps1

.EXAMPLE
    # 72-hour lookback + raw EVTX export, custom output path
    .\Invoke-SecurityInventory.ps1 -OutputRoot "C:\IR\Collections" `
        -EventLookbackHours 72 -ExportEvtx

.NOTES
    Intended for AUTHORIZED security auditing and incident response only.
    No system state is altered. Elevation is recommended for full data access.
    Author  : Security Inventory Script
    Version : 1.0.0
#>

[CmdletBinding()]
param (
    [string]$OutputRoot = "$([Environment]::GetFolderPath('Desktop'))\scripts",
    [ValidateRange(1, 720)]
    [int]    $EventLookbackHours = 48,
    [switch] $ExportEvtx
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'   # Prevent noise from access-denied items

# ─────────────────────────────────────────────────────────────────────────────
#  HELPER FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

function Write-Status {
    param([string]$Message, [string]$Level = 'INFO')
    $timestamp = Get-Date -Format 'HH:mm:ss'
    $color = switch ($Level) {
        'OK' { 'Green' }
        'WARN' { 'Yellow' }
        'ERR' { 'Red' }
        default { 'Cyan' }
    }
    Write-Host "[$timestamp][$Level] $Message" -ForegroundColor $color
}

function Export-AsJson {
    param([string]$Path, [object]$Data)
    $Data | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 -Path $Path
}

function Export-AsCsv {
    param([string]$Path, [object]$Data)
    $Data | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $Path
}

# ─────────────────────────────────────────────────────────────────────────────
#  PRE-FLIGHT
# ─────────────────────────────────────────────────────────────────────────────

$RunStart = Get-Date
$Stamp = $RunStart.ToString('yyyy-MM-dd_HH-mm-ss')
$OutputDir = Join-Path $OutputRoot "SecurityInventory_$Stamp"
$null = New-Item -ItemType Directory -Path $OutputDir -Force

# ─────────────────────────────────────────────────────────────────────────────
#  INTRO
# ─────────────────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "========================================================================================================================" -ForegroundColor Cyan
Write-Host "                                       Forensics Tool         " -ForegroundColor Cyan
Write-Host "========================================================================================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "This script will collect system and security information. from the current Windows machine for incident response," -ForegroundColor Yellow
Write-Host "security auditing, and forensic triage purposes." -ForegroundColor Yellow
Write-Host ""
Write-Host "Collected information includes:" -ForegroundColor Green
Write-Host ""
Write-Host "  [+] Execution date and time"
Write-Host "  [+] Machine and user information"
Write-Host "  [+] Running processes and services"
Write-Host "  [+] Active network connections"
Write-Host "  [+] Installed software inventory"
Write-Host "  [+] Windows Event Logs (EVTX export)"
Write-Host ""
Write-Host "Examples:" -ForegroundColor Cyan
Write-Host ""
Write-Host "  # Run with defaults (48-hour lookback, no raw EVTX export)" -ForegroundColor DarkGray
Write-Host "  .\Invoke-SecurityInventory.ps1" -ForegroundColor White
Write-Host ""
Write-Host "  # 72-hour lookback + raw EVTX export, custom output path" -ForegroundColor DarkGray
Write-Host '  .\Invoke-SecurityInventory.ps1 -OutputRoot "C:\IR\Collections" -EventLookbackHours 72 -ExportEvtx' -ForegroundColor White
Write-Host ""
Write-Host "All collected data will be stored in a timestamped folder." -ForegroundColor Green
Write-Host ""
Write-Host "========================================================================================================================" -ForegroundColor Red
Write-Host "           IMPORTANT: Run this script with Administrator privileges to ensure complete artifact collection." -ForegroundColor Red
Write-Host "========================================================================================================================" -ForegroundColor Red
Write-Host ""
Write-Host "========================================================================================================================" -ForegroundColor Cyan
Write-Host ""

# ─────────────────────────────────────────────────────────────────────────────
#  START
# ─────────────────────────────────────────────────────────────────────────────
$IsElevated = ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Status "Output folder : $OutputDir"
Write-Status "Is It An Administrator      : $IsElevated"
Write-Status "Lookback      : $EventLookbackHours hours"
if (-not $IsElevated) {
    Write-Status "Running without elevation, some data may be incomplete." 'WARN'
}

# ─────────────────────────────────────────────────────────────────────────────
#  1. METADATA
# ─────────────────────────────────────────────────────────────────────────────

Write-Status "Collecting metadata..."

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$tz = [TimeZoneInfo]::Local

# Logged-in users (interactive sessions via quser, fallback to WMI)
$loggedOnUsers = @()
try {
    $quserRaw = & quser 2>$null
    if ($quserRaw) {
        $loggedOnUsers = $quserRaw | Select-Object -Skip 1 | ForEach-Object {
            $cols = $_ -split '\s{2,}'
            [PSCustomObject]@{
                UserName    = $cols[0].TrimStart('>')
                SessionName = if ($cols.Count -gt 1) { $cols[1] } else { '' }
                SessionId   = if ($cols.Count -gt 2) { $cols[2] } else { '' }
                State       = if ($cols.Count -gt 3) { $cols[3] } else { '' }
                IdleTime    = if ($cols.Count -gt 4) { $cols[4] } else { '' }
                LogonTime   = if ($cols.Count -gt 5) { $cols[5..($cols.Count - 1)] -join ' ' } else { '' }
            }
        }
    }
}
catch {}

if (-not $loggedOnUsers) {
    $loggedOnUsers = Get-CimInstance Win32_LoggedOnUser |
    Select-Object -ExpandProperty Antecedent |
    ForEach-Object { $_.Name } |
    Sort-Object -Unique |
    ForEach-Object { [PSCustomObject]@{ UserName = $_ } }
}

$metadata = [PSCustomObject]@{
    CollectionTimestamp  = $RunStart.ToString('o')
    Hostname             = $env:COMPUTERNAME
    Domain               = $cs.Domain
    OSCaption            = $os.Caption
    OSVersion            = $os.Version
    OSBuild              = $os.BuildNumber
    OSArchitecture       = $os.OSArchitecture
    LastBootTime         = $os.LastBootUpTime.ToString('o')
    UptimeHours          = [math]::Round(($RunStart - $os.LastBootUpTime).TotalHours, 2)
    TimeZone             = $tz.DisplayName
    BIOSVersion          = $bios.SMBIOSBIOSVersion
    BIOSSerial           = $bios.SerialNumber
    TotalMemoryGB        = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
    NumberOfProcessors   = $cs.NumberOfProcessors
    NumberOfLogicalProcs = $cs.NumberOfLogicalProcessors
    RunAsUser            = "$env:USERDOMAIN\$env:USERNAME"
    Elevated             = $IsElevated
    LoggedOnUsers        = $loggedOnUsers
}

Export-AsJson (Join-Path $OutputDir '01_metadata.json') $metadata
Write-Status "Metadata saved." 'OK'
# ─────────────────────────────────────────────────────────────────────────────
#  2.1 CHECK THE RAM
# ─────────────────────────────────────────────────────────────────────────────



# ─────────────────────────────────────────────────────────────────────────────
#  2. RUNNING PROCESSES
# ─────────────────────────────────────────────────────────────────────────────

Write-Status "Collecting running processes..."

# Build owner map via WMI (best-effort; may miss some processes without elevation)
$ownerMap = @{}
Get-CimInstance Win32_Process | ForEach-Object {
    try {
        $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
        $ownerMap[$_.ProcessId] = "$($owner.Domain)\$($owner.User)"
    }
    catch {}
}

$processes = Get-Process | ForEach-Object {
    $proc = $_
    $procPath = $(try { $proc.MainModule.FileName }                          catch { '' })
    $procDesc = $(try { $proc.MainModule.FileVersionInfo.FileDescription }   catch { '' })
    $procCompany = $(try { $proc.MainModule.FileVersionInfo.CompanyName }       catch { '' })
    $procVer = $(try { $proc.MainModule.FileVersionInfo.ProductVersion }    catch { '' })
    $procHash = $(try {
            if ($procPath -and (Test-Path $procPath)) {
                (Get-FileHash -Algorithm SHA256 -Path $procPath).Hash
            }
            else { '' }
        }
        catch { '' })

    [PSCustomObject]@{
        PID             = $proc.Id
        Name            = $proc.Name
        CPU_Seconds     = [math]::Round(($proc.CPU -as [double]), 2)
        MemoryMB        = [math]::Round($proc.WorkingSet64 / 1MB, 2)
        VirtualMemoryMB = [math]::Round($proc.VirtualMemorySize64 / 1MB, 2)
        Handles         = $proc.HandleCount
        Threads         = $proc.Threads.Count
        StartTime       = if ($proc.StartTime) { $proc.StartTime.ToString('o') } else { '' }
        Path            = $procPath
        Owner           = if ($ownerMap.ContainsKey($proc.Id)) { $ownerMap[$proc.Id] } else { '' }
        Description     = $procDesc
        Company         = $procCompany
        ProductVersion  = $procVer
        Hash_SHA256     = $procHash
    }
} | Sort-Object MemoryMB -Descending

Export-AsCsv  (Join-Path $OutputDir '02_processes.csv')  $processes
Export-AsJson (Join-Path $OutputDir '02_processes.json') $processes
Write-Status "Processes saved ($($processes.Count) entries)." 'OK'

# ─────────────────────────────────────────────────────────────────────────────
#  3. NETWORK CONNECTIONS
# ─────────────────────────────────────────────────────────────────────────────

Write-Status "Collecting network connections..."

# Map PID -> process name for quick lookup
$pidNameMap = @{}
Get-Process | ForEach-Object { $pidNameMap[$_.Id] = $_.Name }

$connections = Get-NetTCPConnection | ForEach-Object {
    [PSCustomObject]@{
        Protocol      = 'TCP'
        LocalAddress  = $_.LocalAddress
        LocalPort     = $_.LocalPort
        RemoteAddress = $_.RemoteAddress
        RemotePort    = $_.RemotePort
        State         = $_.State.ToString()
        PID           = $_.OwningProcess
        ProcessName   = if ($pidNameMap.ContainsKey($_.OwningProcess)) { $pidNameMap[$_.OwningProcess] } else { '' }
        CreationTime  = if ($_.CreationTime) { $_.CreationTime.ToString('o') } else { '' }
    }
}

$udpConnections = Get-NetUDPEndpoint | ForEach-Object {
    [PSCustomObject]@{
        Protocol      = 'UDP'
        LocalAddress  = $_.LocalAddress
        LocalPort     = $_.LocalPort
        RemoteAddress = ''
        RemotePort    = ''
        State         = 'Listen'
        PID           = $_.OwningProcess
        ProcessName   = if ($pidNameMap.ContainsKey($_.OwningProcess)) { $pidNameMap[$_.OwningProcess] } else { '' }
        CreationTime  = if ($_.CreationTime) { $_.CreationTime.ToString('o') } else { '' }
    }
}

$allConnections = @($connections) + @($udpConnections) |
Sort-Object Protocol, State, LocalPort

Export-AsCsv  (Join-Path $OutputDir '03_network_connections.csv')  $allConnections
Export-AsJson (Join-Path $OutputDir '03_network_connections.json') $allConnections
Write-Status "Network connections saved ($($allConnections.Count) entries)." 'OK'

# ─────────────────────────────────────────────────────────────────────────────
#  4. INSTALLED SOFTWARE (REGISTRY)
# ─────────────────────────────────────────────────────────────────────────────

Write-Status "Collecting installed software..."

$regPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)

$software = $regPaths | ForEach-Object {
    Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue
} | Where-Object { $_.DisplayName } | ForEach-Object {
    [PSCustomObject]@{
        Name            = $_.DisplayName
        Version         = $_.DisplayVersion
        Publisher       = $_.Publisher
        InstallDate     = $_.InstallDate
        InstallLocation = $_.InstallLocation
        UninstallString = $_.UninstallString
        RegistryKey     = $_.PSPath -replace 'Microsoft.PowerShell.Core\\Registry::', ''
        Architecture    = if ($_.PSPath -match 'WOW6432Node') { 'x86' } else { 'x64/native' }
        Scope           = if ($_.PSPath -match 'HKCU') { 'CurrentUser' } else { 'LocalMachine' }
    }
} | Sort-Object Publisher, Name

Export-AsCsv  (Join-Path $OutputDir '04_installed_software.csv')  $software
Export-AsJson (Join-Path $OutputDir '04_installed_software.json') $software
Write-Status "Installed software saved ($($software.Count) entries)." 'OK'

# ─────────────────────────────────────────────────────────────────────────────
#  5. WINDOWS EVENT LOGS — STRUCTURED CSV/JSON EXPORT
# ─────────────────────────────────────────────────────────────────────────────

Write-Status "Collecting Event Log entries (last $EventLookbackHours hours)..."

$cutoff = $RunStart.AddHours(-$EventLookbackHours)
$logNames = @('Security', 'System', 'Application')

# Event IDs of high forensic value
$securityEventIds = @(
    4624,  # Successful logon
    4625,  # Failed logon
    4634,  # Logoff
    4648,  # Logon with explicit credentials
    4672,  # Special privileges assigned
    4688,  # New process created
    4698,  # Scheduled task created
    4699,  # Scheduled task deleted
    4700,  # Scheduled task enabled
    4702,  # Scheduled task updated
    4719,  # System audit policy changed
    4720,  # User account created
    4722,  # User account enabled
    4724,  # Password reset attempt
    4728,  # Member added to global group
    4732,  # Member added to local group
    4756,  # Member added to universal group
    7034,  # Service crashed unexpectedly  (System log)
    7036,  # Service state change          (System log)
    7045,  # New service installed         (System log)
    1102   # Audit log cleared
)

foreach ($logName in $logNames) {
    Write-Status "  Processing $logName log..."

    $filterHash = @{
        LogName   = $logName
        StartTime = $cutoff
        EndTime   = $RunStart
    }

    # For Security log, restrict to high-value event IDs to keep output manageable
    if ($logName -eq 'Security') {
        $filterHash['Id'] = $securityEventIds
    }

    $events = Get-WinEvent -FilterHashtable $filterHash -ErrorAction SilentlyContinue |
    ForEach-Object {
        $evt = $_
        [PSCustomObject]@{
            TimeCreated  = $evt.TimeCreated.ToString('o')
            LogName      = $evt.LogName
            EventId      = $evt.Id
            Level        = $evt.LevelDisplayName
            Source       = $evt.ProviderName
            TaskCategory = $evt.TaskDisplayName
            Keywords     = ($evt.KeywordsDisplayNames -join '; ')
            MachineName  = $evt.MachineName
            UserId       = if ($evt.UserId) { $evt.UserId.Value } else { '' }
            Message      = ($evt.Message -replace '\r?\n', ' ') -replace '\s{2,}', ' '
        }
    }

    if ($events) {
        $safeName = $logName -replace '[^\w]', '_'
        Export-AsCsv  (Join-Path $OutputDir "05_eventlog_$($safeName.ToLower()).csv")  $events
        Export-AsJson (Join-Path $OutputDir "05_eventlog_$($safeName.ToLower()).json") $events
        Write-Status "  ${logName}: $($events.Count) events saved." 'OK'
    }
    else {
        Write-Status "  ${logName}: no matching events found." 'WARN'
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  6. RAW EVTX EXPORT (OPTIONAL — requires elevation + wevtutil)
# ─────────────────────────────────────────────────────────────────────────────

if ($ExportEvtx) {
    if (-not $IsElevated) {
        Write-Status "EVTX export skipped, elevation required." 'WARN'
    }
    else {
        Write-Status "Exporting raw EVTX files..."
        $evtxDir = Join-Path $OutputDir 'evtx_raw'
        $null = New-Item -ItemType Directory -Path $evtxDir -Force

        foreach ($logName in $logNames) {
            $outFile = Join-Path $evtxDir "$($logName.ToLower()).evtx"
            & wevtutil epl $logName $outFile /ow:true 2>$null
            if (Test-Path $outFile) {
                Write-Status "  Exported: $outFile" 'OK'
            }
            else {
                Write-Status "  Failed to export $logName EVTX." 'ERR'
            }
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
#  7. ADDITIONAL ARTEFACTS — LOCAL USERS, SERVICES, SCHEDULED TASKS
# ─────────────────────────────────────────────────────────────────────────────

Write-Status "Collecting local users & groups..."
$localUsers = Get-LocalUser | ForEach-Object {
    [PSCustomObject]@{
        Name               = $_.Name
        Enabled            = $_.Enabled
        Description        = $_.Description
        LastLogon          = if ($_.LastLogon) { $_.LastLogon.ToString('o') } else { 'Never' }
        PasswordLastSet    = if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('o') } else { '' }
        PasswordRequired   = $_.PasswordRequired
        PasswordChangeable = $_.PasswordChangeableDate
        AccountExpires     = if ($_.AccountExpires) { $_.AccountExpires.ToString('o') } else { 'Never' }
        SID                = $_.SID.Value
    }
}
Export-AsCsv  (Join-Path $OutputDir '06_local_users.csv')  $localUsers
Export-AsJson (Join-Path $OutputDir '06_local_users.json') $localUsers
Write-Status "Local users saved ($($localUsers.Count) entries)." 'OK'

# ── Services ──────────────────────────────────────────────────────────────────
Write-Status "Collecting services..."
$services = Get-CimInstance Win32_Service | ForEach-Object {
    [PSCustomObject]@{
        Name        = $_.Name
        DisplayName = $_.DisplayName
        State       = $_.State
        StartMode   = $_.StartMode
        StartName   = $_.StartName
        PathName    = $_.PathName
        Description = $_.Description
        PID         = $_.ProcessId
    }
} | Sort-Object State, Name

Export-AsCsv  (Join-Path $OutputDir '07_services.csv')  $services
Export-AsJson (Join-Path $OutputDir '07_services.json') $services
Write-Status "Services saved ($($services.Count) entries)." 'OK'

# ── Scheduled Tasks ───────────────────────────────────────────────────────────
Write-Status "Collecting scheduled tasks..."
$tasks = Get-ScheduledTask | ForEach-Object {
    $task = $_
    $info = $task | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        TaskName       = $task.TaskName
        TaskPath       = $task.TaskPath
        State          = $task.State.ToString()
        Author         = $task.Author
        Description    = $task.Description
        LastRunTime    = if ($info.LastRunTime) { $info.LastRunTime.ToString('o') } else { '' }
        NextRunTime    = if ($info.NextRunTime) { $info.NextRunTime.ToString('o') } else { '' }
        LastTaskResult = $info.LastTaskResult
        Actions        = ($task.Actions | ForEach-Object {
                if ($_.Execute) { "$($_.Execute) $($_.Arguments)" } else { $_.ToString() }
            }) -join ' | '
        Triggers       = ($task.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ' | '
        RunAsUser      = $task.Principal.UserId
        RunLevel       = $task.Principal.RunLevel.ToString()
    }
} | Sort-Object State, TaskPath, TaskName

Export-AsCsv  (Join-Path $OutputDir '08_scheduled_tasks.csv')  $tasks
Export-AsJson (Join-Path $OutputDir '08_scheduled_tasks.json') $tasks
Write-Status "Scheduled tasks saved ($($tasks.Count) entries)." 'OK'

# ── Startup Items (Run keys + Startup folders) ────────────────────────────────
Write-Status "Collecting startup entries..."
$startupRegPaths = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Scope = 'HKLM' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Scope = 'HKLM_RunOnce' },
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Scope = 'HKCU' },
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; Scope = 'HKCU_RunOnce' },
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Scope = 'HKLM_x86' }
)

$startupItems = $startupRegPaths | ForEach-Object {
    $entry = $_
    $props = Get-ItemProperty -Path $entry.Path -ErrorAction SilentlyContinue
    if ($props) {
        $props.PSObject.Properties |
        Where-Object { $_.Name -notmatch '^PS' } |
        ForEach-Object {
            [PSCustomObject]@{
                Source   = 'Registry'
                Scope    = $entry.Scope
                Name     = $_.Name
                Command  = $_.Value
                Location = $entry.Path
            }
        }
    }
}

# Add startup folder items
@(
    [System.Environment]::GetFolderPath('CommonStartup'),
    [System.Environment]::GetFolderPath('Startup')
) | ForEach-Object {
    $folder = $_
    if (Test-Path $folder) {
        Get-ChildItem -Path $folder -File | ForEach-Object {
            $startupItems += [PSCustomObject]@{
                Source   = 'StartupFolder'
                Scope    = if ($folder -match 'All Users|Common') { 'AllUsers' } else { 'CurrentUser' }
                Name     = $_.Name
                Command  = $_.FullName
                Location = $folder
            }
        }
    }
}

Export-AsCsv  (Join-Path $OutputDir '09_startup_items.csv')  $startupItems
Export-AsJson (Join-Path $OutputDir '09_startup_items.json') $startupItems
Write-Status "Startup items saved ($($startupItems.Count) entries)." 'OK'

# ─────────────────────────────────────────────────────────────────────────────
#  8. MANIFEST / SUMMARY
# ─────────────────────────────────────────────────────────────────────────────

$RunEnd = Get-Date
$ElapsedSec = [math]::Round(($RunEnd - $RunStart).TotalSeconds, 1)

$manifest = [PSCustomObject]@{
    CollectionStart    = $RunStart.ToString('o')
    CollectionEnd      = $RunEnd.ToString('o')
    ElapsedSeconds     = $ElapsedSec
    Hostname           = $env:COMPUTERNAME
    CollectedBy        = "$env:USERDOMAIN\$env:USERNAME"
    Elevated           = $IsElevated
    EventLookbackHours = $EventLookbackHours
    OutputDirectory    = $OutputDir
    Artefacts          = (Get-ChildItem $OutputDir -Recurse -File |
        Select-Object Name, Length, LastWriteTime |
        ForEach-Object {
            [PSCustomObject]@{
                File      = $_.Name
                SizeBytes = $_.Length
                Created   = $_.LastWriteTime.ToString('o')
            }
        })
}

Export-AsJson (Join-Path $OutputDir '00_manifest.json') $manifest

# ─────────────────────────────────────────────────────────────────────────────
#  DONE
# ─────────────────────────────────────────────────────────────────────────────

Write-Host ''
Write-Host "========================================================================================================================" -ForegroundColor DarkCyan
Write-Status "Collection complete in ${ElapsedSec}s" 'OK'
Write-Status "Output folder: $OutputDir" 'OK'
Write-Host "========================================================================================================================" -ForegroundColor DarkCyan