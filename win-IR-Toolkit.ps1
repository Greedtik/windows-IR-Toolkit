<#
.SYNOPSIS
    All-in-One Windows Server Incident Response, Multi-Service IP Audit & Action-Logged Remediation Toolkit (v1.3.3)
.DESCRIPTION
    Interactive CLI menu combining:
      [1] Universal Forensics Scan   (Clean UTF-8 report, VirtIO/OSBinary-aware procs, RCE chains, drivers, dynamic IIS webshells)
      [2] Multi-Service Inbound Audit (Clean UTF-8 report + BOM-free vFW Blocklist export across RDP/SMB/IIS/Apache/MSSQL/FTP/SSH)
      [3] Surgical Malware Clean      (Online-safe known malware wipe, decoy-lock, Defender fix + Interactive unknown prompt)
      [4] Post-Remediation Audit      (10-point PASS/WARN check + Clean UTF-8 Client Incident Report Summary)
      [5] Purge Local Report Folder   (Zero-footprint cleanup of C:\Incident_Reports)
    GitHub One-Liner:
      [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm "<RAW_URL>" | iex
#>

$ErrorActionPreference = "SilentlyContinue"
$Version        = "1.3.3"
$ReportDir      = "C:\Incident_Reports"
$SessionStamp   = Get-Date -Format "yyyyMMdd_HHmmss"
$ActionLogFile  = "$ReportDir\Incident_Action_Log_$($env:COMPUTERNAME)_$SessionStamp.txt"
$PrivateIPRegex = "^(127\.|::1|0\.0\.0\.0|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|-)"
$Utf8NoBom      = New-Object System.Text.UTF8Encoding($false)

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[FAIL] Administrator privileges required. Please reopen PowerShell as Administrator." -ForegroundColor Red
    return
}

# Initialize Session Action Log (Clean UTF-8)
if (-not (Test-Path $ReportDir)) { New-Item -Path $ReportDir -ItemType Directory -Force | Out-Null }
$script:FindingsList   = New-Object System.Collections.Generic.List[string]
$script:ActionsList    = New-Object System.Collections.Generic.List[string]
$script:QuarantineList = New-Object System.Collections.Generic.List[string]
$script:AttackerIPList = New-Object System.Collections.Generic.HashSet[string]
$script:ActionLogSb    = New-Object System.Text.StringBuilder

function Save-ActionLogFile {
    [System.IO.File]::WriteAllText($ActionLogFile, $script:ActionLogSb.ToString(), $Utf8NoBom)
}

function Write-ActionLog {
    param([string]$Category, [string]$Message)
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    [void]$script:ActionLogSb.AppendLine("[$ts] [$Category] $Message")
    Save-ActionLogFile
}

# Helper: Format PowerShell objects cleanly into a StringBuilder without wide padding
function Add-FormattedBlock {
    param(
        [System.Text.StringBuilder]$Builder,
        [Parameter(ValueFromPipeline=$true)]$InputObject,
        [switch]$AsTable
    )
    begin { $items = New-Object System.Collections.Generic.List[object] }
    process { if ($null -ne $InputObject) { $items.Add($InputObject) } }
    end {
        if ($items.Count -eq 0) { return }
        $raw = if ($AsTable) {
            ($items | Format-Table -AutoSize | Out-String -Width 180)
        } else {
            ($items | Format-List | Out-String -Width 180)
        }
        foreach ($line in ($raw -split "`r?`n")) {
            $trimmed = $line.TrimEnd()
            if ($trimmed -ne "") { [void]$Builder.AppendLine($trimmed) }
        }
        [void]$Builder.AppendLine("")
    }
}

$osCaption = (Get-CimInstance Win32_OperatingSystem).Caption
[void]$script:ActionLogSb.AppendLine("==============================================================================")
[void]$script:ActionLogSb.AppendLine("INCIDENT RESPONSE & REMEDIATION AUDIT LOG")
[void]$script:ActionLogSb.AppendLine("==============================================================================")
[void]$script:ActionLogSb.AppendLine("Target Host   : $env:COMPUTERNAME")
[void]$script:ActionLogSb.AppendLine("OS Version    : $osCaption")
[void]$script:ActionLogSb.AppendLine("Session Start : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
[void]$script:ActionLogSb.AppendLine("Executed By   : $env:USERDOMAIN\$env:USERNAME (Toolkit v$Version)")
[void]$script:ActionLogSb.AppendLine("==============================================================================")
Save-ActionLogFile

# Helper: Accurate Binary Signature Verification (PE, Windows Catalog .cat, and Proxmox/VirtIO Guest Agent paths)
function Test-IsTrustedBinary {
    param([string]$FilePath)
    if (-not $FilePath -or -not (Test-Path $FilePath)) { return $true }
    if ($FilePath -match "\\Program Files\\(Qemu-ga|Virtio-Win)\\(qemu-ga|blnsvr|vioser)\.exe$") { return $true }
    $sig = Get-AuthenticodeSignature $FilePath
    return ($sig.Status -eq "Valid" -or $sig.IsOSBinary -eq $true)
}

# Helper: Discover all IIS Website Physical Paths dynamically
function Get-AllWebRoots {
    $roots = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
    if (Test-Path "C:\inetpub\wwwroot") { [void]$roots.Add("C:\inetpub\wwwroot") }
    try {
        Import-Module WebAdministration -ErrorAction Stop
        Get-Website | ForEach-Object {
            $expanded = [Environment]::ExpandEnvironmentVariables($_.PhysicalPath)
            if ($expanded -and (Test-Path $expanded)) { [void]$roots.Add($expanded) }
        }
    } catch {}
    return @($roots)
}

# ==============================================================================
# MODULE 1: UNIVERSAL SYSTEM FORENSICS SCANNER (READ-ONLY)
# ==============================================================================
function Invoke-ForensicsScan {
    $Timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
    if (-not (Test-Path $ReportDir)) { New-Item -Path $ReportDir -ItemType Directory -Force | Out-Null }
    $ReportFile = "$ReportDir\Forensics_Report_$Timestamp.txt"
    $sb         = New-Object System.Text.StringBuilder
    Write-ActionLog "SCAN" "Started Mode [1] Universal Forensics Scan."

    function Write-ScanStep {
        param([string]$Step, [string]$Message)
        Write-Host "[$Step] $Message" -ForegroundColor Cyan
        [void]$sb.AppendLine("======================================================================")
        [void]$sb.AppendLine("[$Step] $Message")
        [void]$sb.AppendLine("======================================================================")
    }

    Write-Host "`n=== [MODE 1] STARTING UNIVERSAL FORENSICS SCAN ($Timestamp) ===" -ForegroundColor Green
    [void]$sb.AppendLine("HOST: $env:COMPUTERNAME | OS: $osCaption | DATE: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    [void]$sb.AppendLine("")

    $allProcs = Get-CimInstance Win32_Process
    $procMap  = @{}
    foreach ($ap in $allProcs) { $procMap[$ap.ProcessId] = $ap }

    # [1/9] Global Unsigned Processes & Suspicious CommandLines
    Write-ScanStep "1/9 (11%)" "Scanning All Running Processes (Unsigned Binaries & Obfuscated Commands)..."
    $suspiciousPathRegex = "\\ProgramData\\|\\Temp\\|\\Users\\Public\\|\\PerfLogs\\|\\Windows\\Debug\\|\\Windows\\inf\\|\\Windows\\Fonts\\|\\AppData\\Roaming\\"
    $procSignatures      = "xmrig|mshv|miner|agent\.exe|logon32|nxc\.exe|potato|mimikatz|cobalt|beacon|msedgewebview2|pythonw|conhoz|upsupx3|lsma22"

    $procFindings = foreach ($p in $allProcs) {
        if ($p.ProcessId -eq $PID -or $p.ProcessId -le 4) { continue }
        $isTrusted  = Test-IsTrustedBinary -FilePath $p.ExecutablePath
        $sigStatus  = if ($isTrusted) { "Trusted/OSBinary" } else { "Unsigned/Untrusted" }
        $isBadMatch = ($p.Name -match $procSignatures) -or
                      ($p.ExecutablePath -match $suspiciousPathRegex) -or
                      ($p.CommandLine -match "$suspiciousPathRegex|-enc|-EncodedCommand|FromBase64String|DownloadString|IEX|Invoke-Expression|item\.dat|ok\.dat|watchdog|203\.154\.58\.")

        if ((-not $isTrusted) -or $isBadMatch) {
            $parent = $procMap[$p.ParentProcessId]
            $script:FindingsList.Add("Suspicious Process: $($p.Name) (PID:$($p.ProcessId)) [$sigStatus] Path: $($p.ExecutablePath)")
            Write-ActionLog "FINDING" "Suspicious Process: $($p.Name) (PID:$($p.ProcessId)) Path=$($p.ExecutablePath)"
            [PSCustomObject]@{
                PID            = $p.ProcessId
                Name           = $p.Name
                Signature      = $sigStatus
                ExecutablePath = $p.ExecutablePath
                CommandLine    = $p.CommandLine
                ParentInfo     = if ($parent) { "$($parent.Name) (PID:$($parent.ProcessId)) -> $($parent.CommandLine)" } else { "Exited (PID:$($p.ParentProcessId))" }
            }
        }
    }
    $procFindings | Add-FormattedBlock -Builder $sb

    # [2/9] Suspicious Parent-Child RCE Chains
    Write-ScanStep "2/9 (22%)" "Checking Web/Database RCE Parent-Child Process Chains..."
    $rceParents  = "^(w3wp|sqlservr|mysqld|mariadbd|php-cgi|httpd|nginx|tomcat\d*|java)\.exe$"
    $rceChildren = "^(cmd|powershell|pwsh|rundll32|regsvr32|mshta|certutil|bitsadmin|whoami|net|net1|nltest|curl|wget)\.exe$"

    $rceFindings = foreach ($p in $allProcs) {
        $parent = $procMap[$p.ParentProcessId]
        if ($parent -and $parent.Name -match $rceParents -and $p.Name -match $rceChildren) {
            $script:FindingsList.Add("RCE Spawn Chain: $($parent.Name) -> $($p.Name) (PID:$($p.ProcessId))")
            Write-ActionLog "FINDING" "RCE Spawn Chain: $($parent.Name) spawned $($p.Name) (CMD: $($p.CommandLine))"
            [PSCustomObject]@{
                Alert    = "SUSPICIOUS RCE SPAWN"
                Parent   = "$($parent.Name) (PID:$($parent.ProcessId))"
                Child    = "$($p.Name) (PID:$($p.ProcessId))"
                ChildCmd = $p.CommandLine
            }
        }
    }
    $rceFindings | Add-FormattedBlock -Builder $sb

    # [3/9] Active Outbound Network Connections
    Write-ScanStep "3/9 (33%)" "Scanning Active Outbound External Network Connections..."
    $conns = Get-NetTCPConnection -State Established, SynSent | Where-Object { $_.RemoteAddress -notmatch $PrivateIPRegex }
    $connItems = foreach ($c in $conns) {
        $owner = Get-Process -Id $c.OwningProcess
        Write-ActionLog "NETWORK" "Outbound Connection: $($owner.ProcessName) -> $($c.RemoteAddress):$($c.RemotePort)"
        [PSCustomObject]@{
            LocalAddress  = "$($c.LocalAddress):$($c.LocalPort)"
            RemoteAddress = "$($c.RemoteAddress):$($c.RemotePort)"
            State         = $c.State
            PID           = $c.OwningProcess
            ProcessName   = $owner.ProcessName
            Path          = $owner.Path
        }
    }
    $connItems | Add-FormattedBlock -Builder $sb -AsTable

    # [4/9] Non-Standard Windows Services
    Write-ScanStep "4/9 (44%)" "Scanning Windows Services for Anomalies..."
    $badSvcs = Get-CimInstance Win32_Service | Where-Object {
        $_.PathName -match "$suspiciousPathRegex|powershell|cmd\.exe|mshta|rundll32|msedgewebview2|-enc" -or
        ($_.PathName -and $_.PathName -notmatch "\\Windows\\|\\Program Files")
    } | ForEach-Object {
        $script:FindingsList.Add("Anomalous Service: $($_.Name) -> $($_.PathName)")
        Write-ActionLog "FINDING" "Anomalous Service: $($_.Name) ($($_.PathName))"
        $_ | Select-Object Name, DisplayName, State, StartMode, StartName, PathName
    }
    $badSvcs | Add-FormattedBlock -Builder $sb

    # [5/9] 3rd-Party & Unsigned Kernel Drivers
    Write-ScanStep "5/9 (55%)" "Auditing Running Non-Microsoft / Unsigned Kernel Drivers..."
    $drvItems = Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq "Running" -and $_.PathName } | ForEach-Object {
        $drvPath = $_.PathName -replace "^\\\?\?\\", "" -replace "^\\SystemRoot\\", "$env:SystemRoot\"
        if (Test-Path $drvPath) {
            $dsig = Get-AuthenticodeSignature $drvPath
            $subj = if ($dsig.SignerCertificate) { $dsig.SignerCertificate.Subject } else { "Unsigned" }
            if ((-not (Test-IsTrustedBinary -FilePath $drvPath)) -or $subj -notmatch "Microsoft|Red Hat|QEMU|VMware") {
                [PSCustomObject]@{
                    DriverName = $_.Name
                    Path       = $drvPath
                    SigStatus  = $dsig.Status
                    Signer     = $subj
                }
            }
        }
    }
    $drvItems | Add-FormattedBlock -Builder $sb -AsTable

    # [6/9] Scheduled Tasks (Root & Subfolders)
    Write-ScanStep "6/9 (66%)" "Scanning Scheduled Tasks (Root & Subfolders)..."
    $taskItems = Get-ScheduledTask | ForEach-Object {
        $actions = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " | "
        if ($_.TaskPath -eq "\" -or $actions -match "$suspiciousPathRegex|powershell|cmd\.exe|mshta|rundll32|item\.dat|ok\.dat|-enc|http") {
            [PSCustomObject]@{
                TaskName = $_.TaskName
                TaskPath = $_.TaskPath
                State    = $_.State
                Author   = $_.Author
                Actions  = $actions
            }
        }
    }
    $taskItems | Add-FormattedBlock -Builder $sb

    # [7/9] Registry Startup Keys & WMI Persistence
    Write-ScanStep "7/9 (77%)" "Scanning Registry Startup Keys & WMI Subscriptions..."
    $regPaths = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    foreach ($rp in $regPaths) {
        [void]$sb.AppendLine("--- $rp ---")
        $props = Get-ItemProperty -Path $rp
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
                [void]$sb.AppendLine("$($_.Name) : $($_.Value)")
            }
        }
        [void]$sb.AppendLine("")
    }
    [void]$sb.AppendLine("--- WMI Event Subscriptions ---")
    Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | Select-Object Name, Query | Add-FormattedBlock -Builder $sb
    Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | Select-Object Name, CommandLineTemplate, ExecutablePath | Add-FormattedBlock -Builder $sb

    # [8/9] Windows Defender & Local Admin Users
    Write-ScanStep "8/9 (88%)" "Checking Windows Defender Status, Exclusions & Local Admins..."
    Get-Service -Name WinDefend, WdNisSvc, SecurityHealthService | Select-Object Name, Status, StartType | Add-FormattedBlock -Builder $sb -AsTable
    $mp = Get-MpPreference
    [void]$sb.AppendLine("ExclusionPaths     : $($mp.ExclusionPath -join ', ')")
    [void]$sb.AppendLine("ExclusionProcesses : $($mp.ExclusionProcess -join ', ')")
    [void]$sb.AppendLine("")
    if ($mp.ExclusionPath -or $mp.ExclusionProcess) {
        $script:FindingsList.Add("Tampered Windows Defender Exclusions detected.")
        Write-ActionLog "FINDING" "Defender Exclusions found: Paths=$($mp.ExclusionPath -join ', ') | Procs=$($mp.ExclusionProcess -join ', ')"
    }
    Get-LocalUser | Select-Object Name, Enabled, PasswordLastSet, LastLogon | Add-FormattedBlock -Builder $sb -AsTable
    [void]$sb.AppendLine("--- Local Administrators Group ---")
    (net localgroup Administrators) | ForEach-Object { [void]$sb.AppendLine($_) }
    [void]$sb.AppendLine("")

    # [9/9] Staging Folders & Dynamic IIS Web Roots
    Write-ScanStep "9/9 (100%)" "Scanning Staging Folders & All IIS Web Roots..."
    $daysBack    = (Get-Date).AddDays(-14)
    $stagingDirs = @("C:\ProgramData", "C:\Windows\Temp", "C:\Windows\Debug", "C:\Windows\inf\aspnet", "C:\Windows\Fonts", "C:\Users\Public")
    foreach ($sd in $stagingDirs) {
        if (Test-Path $sd) {
            Get-ChildItem -Path $sd -Include *.exe,*.dll,*.bat,*.cmd,*.ps1,*.vbs,*.dat,*.py -Recurse -Force |
                Where-Object {
                    $_.Length -gt 0 -and ($_.CreationTime -ge $daysBack -or $_.LastWriteTime -ge $daysBack) -and
                    $_.Name -notmatch "^(mpcmdrun|MpSigStub|cleanmgr\.exe)$" -and
                    $_.FullName -notmatch "\\Windows\\Temp\\[0-9a-zA-Z]{8,16}\.ps1$"
                } |
                Select-Object FullName, Length, CreationTime, LastWriteTime | Add-FormattedBlock -Builder $sb
        }
    }

    $webRoots          = Get-AllWebRoots
    $shellContentRegex = "Process\.Start|WScript\.Shell|cmd\.exe|powershell|FromBase64String|eval\s*\(|Request\.Files.*SaveAs"
    foreach ($wr in $webRoots) {
        [void]$sb.AppendLine("--- IIS Web Root: $wr ---")
        $wsItems = Get-ChildItem -Path $wr -Include *.aspx,*.ashx,*.asmx,*.asp,*.php -Recurse | ForEach-Object {
            $isRecent    = ($_.CreationTime -ge $daysBack -or $_.LastWriteTime -ge $daysBack)
            $hasShellSig = ($_.Length -lt 512KB) -and (Select-String -Path $_.FullName -Pattern $shellContentRegex -Quiet)
            if ($isRecent -or $hasShellSig) {
                $reason = if ($isRecent -and $hasShellSig) { "Recent + ShellCode" } elseif ($hasShellSig) { "ShellCodeSignature" } else { "RecentFile" }
                $script:FindingsList.Add("WebShell Suspect ($reason): $($_.FullName)")
                Write-ActionLog "FINDING" "WebShell Suspect ($reason): $($_.FullName)"
                [PSCustomObject]@{
                    FullName      = $_.FullName
                    Reason        = $reason
                    Length        = $_.Length
                    CreationTime  = $_.CreationTime
                    LastWriteTime = $_.LastWriteTime
                }
            }
        }
        $wsItems | Add-FormattedBlock -Builder $sb
    }

    [System.IO.File]::WriteAllText($ReportFile, $sb.ToString(), $Utf8NoBom)
    Write-ActionLog "SCAN" "Completed Mode [1] Scan. Report saved to $ReportFile"
    Write-Host "`n[PASS] Clean Forensics report saved to: $ReportFile" -ForegroundColor Green
    $openChoice = Read-Host "Open report in Notepad now? (Y/N)"
    if ($openChoice -match "^[Yy]$") { Start-Process notepad.exe -ArgumentList $ReportFile }
}

# ==============================================================================
# MODULE 2: MULTI-SERVICE INBOUND IP AUDIT & vFW BLOCKLIST GENERATOR (READ-ONLY)
# ==============================================================================
function Invoke-InboundIPAudit {
    $Timestamp      = Get-Date -Format "yyyyMMdd_HHmmss"
    if (-not (Test-Path $ReportDir)) { New-Item -Path $ReportDir -ItemType Directory -Force | Out-Null }
    $AuditFile      = "$ReportDir\Inbound_IP_Audit_$Timestamp.txt"
    $BlocklistFile  = "$ReportDir\vFW_Blocklist_$Timestamp.txt"
    $DaysBack       = (Get-Date).AddDays(-7)
    $AllServiceHits = New-Object System.Collections.Generic.List[PSObject]
    $UniqueBadIPs   = New-Object System.Collections.Generic.HashSet[string]
    $sb             = New-Object System.Text.StringBuilder

    Write-ActionLog "IP-AUDIT" "Started Mode [2] Multi-Service Inbound IP Audit."
    Write-Host "`n=== [MODE 2] MULTI-SERVICE INBOUND SUSPICIOUS IP AUDIT (READ-ONLY) ===" -ForegroundColor Cyan
    [void]$sb.AppendLine("HOST: $env:COMPUTERNAME | INBOUND IP AUDIT | DATE: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    [void]$sb.AppendLine("")

    # [1/4] Active Inbound Connections
    Write-Host "`n[1/4] Checking Active Inbound External Connections..." -ForegroundColor Cyan
    [void]$sb.AppendLine("======================================================================")
    [void]$sb.AppendLine("[1/4] ACTIVE INBOUND EXTERNAL CONNECTIONS")
    [void]$sb.AppendLine("======================================================================")
    $inboundConns = Get-NetTCPConnection -State Established | Where-Object {
        $_.RemoteAddress -notmatch $PrivateIPRegex -and $_.LocalPort -lt 49152
    }
    if ($inboundConns) {
        $connTable = $inboundConns | ForEach-Object {
            $proc = Get-Process -Id $_.OwningProcess
            [PSCustomObject]@{
                LocalPort   = $_.LocalPort
                RemoteIP    = $_.RemoteAddress
                RemotePort  = $_.RemotePort
                ProcessName = $proc.ProcessName
                PID         = $_.OwningProcess
            }
        } | Sort-Object LocalPort
        $connTable | Format-Table -AutoSize
        $connTable | Add-FormattedBlock -Builder $sb -AsTable
    } else {
        Write-Host "  -> No active external inbound connections on service ports." -ForegroundColor Green
        [void]$sb.AppendLine("No active external inbound connections on service ports.")
        [void]$sb.AppendLine("")
    }

    # [2/4] Windows Security Logs: Failed Logons (Event 4625)
    Write-Host "`n[2/4] Scanning Windows Security Logs: Failed Logons (Event 4625 - Last 7 Days)..." -ForegroundColor Cyan
    [void]$sb.AppendLine("======================================================================")
    [void]$sb.AppendLine("[2/4] WINDOWS SECURITY LOGS: FAILED LOGONS (EVENT 4625)")
    [void]$sb.AppendLine("======================================================================")
    $failedEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$DaysBack} -MaxEvents 2000
    if ($failedEvents) {
        $failedIPs = foreach ($ev in $failedEvents) {
            $xml  = [xml]$ev.ToXml()
            $ip   = ($xml.Event.EventData.Data | Where-Object {$_.Name -eq 'IpAddress'}).'#text'
            $user = ($xml.Event.EventData.Data | Where-Object {$_.Name -eq 'TargetUserName'}).'#text'
            if ($ip -and $ip -notmatch $PrivateIPRegex) {
                [void]$UniqueBadIPs.Add($ip)
                [void]$script:AttackerIPList.Add($ip)
                [PSCustomObject]@{ SourceIP = $ip; TargetUser = $user; Time = $ev.TimeCreated }
            }
        }
        $failSummary = $failedIPs | Group-Object SourceIP | Sort-Object Count -Descending | Select-Object -First 15 |
            Select-Object @{N='AttackerIP';E={$_.Name}}, @{N='FailedAttempts';E={$_.Count}}, @{N='SampleUsers';E={($_.Group.TargetUser | Select-Object -Unique) -join ', '}}
        $failSummary | Format-Table -AutoSize
        $failSummary | Add-FormattedBlock -Builder $sb -AsTable
    } else {
        Write-Host "  -> No external failed logon events found." -ForegroundColor Green
        [void]$sb.AppendLine("No external failed logon events found.")
        [void]$sb.AppendLine("")
    }

    # [3/4] Windows Security Logs: External Successful Logons (Event 4624)
    Write-Host "`n[3/4] Scanning Windows Security Logs: External Successful Logons (Event 4624)..." -ForegroundColor Cyan
    [void]$sb.AppendLine("======================================================================")
    [void]$sb.AppendLine("[3/4] WINDOWS SECURITY LOGS: EXTERNAL SUCCESSFUL LOGONS (EVENT 4624)")
    [void]$sb.AppendLine("======================================================================")
    $successEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$DaysBack} -MaxEvents 2000
    if ($successEvents) {
        $successIPs = foreach ($ev in $successEvents) {
            $xml       = [xml]$ev.ToXml()
            $ip        = ($xml.Event.EventData.Data | Where-Object {$_.Name -eq 'IpAddress'}).'#text'
            $user      = ($xml.Event.EventData.Data | Where-Object {$_.Name -eq 'TargetUserName'}).'#text'
            $logonType = ($xml.Event.EventData.Data | Where-Object {$_.Name -eq 'LogonType'}).'#text'
            if ($ip -and $ip -notmatch $PrivateIPRegex -and $logonType -in @("3","10")) {
                Write-ActionLog "FINDING" "External Successful Logon: IP=$ip User=$user LogonType=$logonType Time=$($ev.TimeCreated)"
                [PSCustomObject]@{ SourceIP = $ip; User = $user; LogonType = $logonType; Time = $ev.TimeCreated }
            }
        }
        if ($successIPs) {
            $succTop = $successIPs | Sort-Object Time -Descending | Select-Object -First 20
            $succTop | Format-Table -AutoSize
            $succTop | Add-FormattedBlock -Builder $sb -AsTable
        } else {
            Write-Host "  -> No external RDP (Type 10) or Network (Type 3) successful logons found." -ForegroundColor Green
            [void]$sb.AppendLine("No external RDP (Type 10) or Network (Type 3) successful logons found.")
            [void]$sb.AppendLine("")
        }
    }

    # [4/4] Multi-Service Log Hunter
    Write-Host "`n[4/4] Scanning Multi-Service Access & Error Logs..." -ForegroundColor Cyan
    [void]$sb.AppendLine("======================================================================")
    [void]$sb.AppendLine("[4/4] MULTI-SERVICE LOGS: SUSPICIOUS ACCESS & BRUTE-FORCE IPs")
    [void]$sb.AppendLine("======================================================================")

    # 4.1 IIS Web & IIS FTP
    $iisLogDir = "C:\inetpub\logs\LogFiles"
    if (Test-Path $iisLogDir) {
        Write-Host "  [*] Scanning IIS Web/FTP Logs..." -ForegroundColor Gray
        $iisFiles = Get-ChildItem -Path $iisLogDir -Filter *.log -Recurse | Where-Object { $_.LastWriteTime -ge $DaysBack } | Sort-Object LastWriteTime -Descending | Select-Object -First 10
        foreach ($lf in $iisFiles) {
            $idxIP = 8; $idxMethod = 3; $idxUri = 4; $idxStatus = 10
            Get-Content $lf.FullName -Tail 5000 | ForEach-Object {
                if ($_ -match "^#Fields:\s+(.+)$") {
                    $fields    = $Matches[1].Trim() -split "\s+"
                    $idxIP     = [array]::IndexOf($fields, "c-ip")
                    $idxMethod = [array]::IndexOf($fields, "cs-method")
                    $idxUri    = [array]::IndexOf($fields, "cs-uri-stem")
                    $idxStatus = [array]::IndexOf($fields, "sc-status")
                } elseif ($_ -notmatch "^#" -and $idxIP -ge 0) {
                    $cols = $_ -split "\s+"
                    if ($cols.Count -gt $idxIP) {
                        $cip    = $cols[$idxIP]
                        $method = if ($idxMethod -ge 0 -and $cols.Count -gt $idxMethod) { $cols[$idxMethod] } else { "-" }
                        $uri    = if ($idxUri -ge 0 -and $cols.Count -gt $idxUri) { $cols[$idxUri] } else { "-" }
                        $status = if ($idxStatus -ge 0 -and $cols.Count -gt $idxStatus) { $cols[$idxStatus] } else { "-" }

                        $isSuspiciousWeb = ($method -eq "POST") -or ($uri -match "\.(aspx|ashx|asmx|asp|php|jsp|war)$" -and $uri -match "(upload|shell|cmd|k[0-9a-f]{4,}|nf9rmmal|bs\.aspx|kx\.aspx|m1\.aspx)")
                        $isFtpFail       = ($method -eq "PASS" -and $status -match "^530")

                        if ($cip -notmatch $PrivateIPRegex -and ($isSuspiciousWeb -or $isFtpFail)) {
                            [void]$UniqueBadIPs.Add($cip)
                            [void]$script:AttackerIPList.Add($cip)
                            $AllServiceHits.Add([PSCustomObject]@{
                                Service   = if ($isFtpFail) { "IIS-FTP" } else { "IIS-Web" }
                                ClientIP  = $cip
                                Timestamp = "$($cols[0]) $($cols[1])"
                                Detail    = "$method $uri (Status: $status)"
                            })
                        }
                    }
                }
            }
        }
    }

    # 4.2 Apache / Nginx / Tomcat
    $webLogRoots  = @("C:\nginx*", "C:\Apache*", "C:\xampp\apache\logs", "C:\wamp*\logs", "C:\Program Files\Apache Software Foundation\Tomcat*\logs")
    $foundWebLogs = foreach ($root in $webLogRoots) {
        if (Test-Path $root) { Get-ChildItem -Path $root -Include *access*.log,*access_log*.txt -Recurse | Where-Object { $_.LastWriteTime -ge $DaysBack } }
    }
    if ($foundWebLogs) {
        Write-Host "  [*] Scanning Apache / Nginx / Tomcat Logs..." -ForegroundColor Gray
        foreach ($wl in ($foundWebLogs | Select-Object -First 8)) {
            Get-Content $wl.FullName -Tail 5000 | ForEach-Object {
                if ($_ -match '^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(POST|PUT|GET)\s+([^"\s]+)[^"]*"\s+(\d{3})') {
                    $cip = $Matches[1]; $ts = $Matches[2]; $method = $Matches[3]; $uri = $Matches[4]; $status = $Matches[5]
                    if ($cip -notmatch $PrivateIPRegex -and ($method -in @("POST","PUT") -or $uri -match "\.(php|jsp|war|cgi|sh)$")) {
                        [void]$UniqueBadIPs.Add($cip)
                        [void]$script:AttackerIPList.Add($cip)
                        $AllServiceHits.Add([PSCustomObject]@{ Service = "Apache/Nginx/Tomcat"; ClientIP = $cip; Timestamp = $ts; Detail = "$method $uri (Status: $status)" })
                    }
                }
            }
        }
    }

    # 4.3 MS SQL Server ERRORLOG
    $sqlLogFiles = Get-ChildItem -Path "C:\Program Files\Microsoft SQL Server\MSSQL*\MSSQL\Log\ERRORLOG*" | Where-Object { $_.LastWriteTime -ge $DaysBack }
    if ($sqlLogFiles) {
        Write-Host "  [*] Scanning MS SQL Server ERRORLOG..." -ForegroundColor Gray
        foreach ($slf in ($sqlLogFiles | Select-Object -First 3)) {
            Get-Content $slf.FullName -Tail 5000 | Where-Object { $_ -match "Login failed for user" } | ForEach-Object {
                if ($_ -match "^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}).*Login failed for user '([^']+)'.*\[CLIENT:\s+([^\]]+)\]") {
                    $ts = $Matches[1]; $sqlUser = $Matches[2]; $cip = $Matches[3]
                    if ($cip -notmatch $PrivateIPRegex) {
                        [void]$UniqueBadIPs.Add($cip)
                        [void]$script:AttackerIPList.Add($cip)
                        $AllServiceHits.Add([PSCustomObject]@{ Service = "MSSQL-1433"; ClientIP = $cip; Timestamp = $ts; Detail = "Failed login user: $sqlUser" })
                    }
                }
            }
        }
    }

    # 4.4 FileZilla Server
    foreach ($fzp in @("C:\Program Files\FileZilla Server\Logs", "C:\Program Files (x86)\FileZilla Server\Logs")) {
        if (Test-Path $fzp) {
            Write-Host "  [*] Scanning FileZilla Server Logs..." -ForegroundColor Gray
            Get-ChildItem -Path $fzp -Filter *.log | Where-Object { $_.LastWriteTime -ge $DaysBack } | Select-Object -First 5 | ForEach-Object {
                Get-Content $_.FullName -Tail 3000 | Where-Object { $_ -match "530 Login or password incorrect" } | ForEach-Object {
                    if ($_ -match "\((\d{1,3}(?:\.\d{1,3}){3})\)") {
                        $cip = $Matches[1]
                        if ($cip -notmatch $PrivateIPRegex) {
                            [void]$UniqueBadIPs.Add($cip)
                            [void]$script:AttackerIPList.Add($cip)
                            $AllServiceHits.Add([PSCustomObject]@{ Service = "FileZilla-FTP"; ClientIP = $cip; Timestamp = "Recent"; Detail = "530 Login incorrect" })
                        }
                    }
                }
            }
        }
    }

    # 4.5 OpenSSH for Windows
    $sshEvents = Get-WinEvent -FilterHashtable @{LogName='OpenSSH/Operational'; StartTime=$DaysBack} -MaxEvents 1000
    if ($sshEvents) {
        Write-Host "  [*] Scanning OpenSSH Event Logs..." -ForegroundColor Gray
        foreach ($sev in $sshEvents) {
            if ($sev.Message -match "Failed password for .* from (\d{1,3}(?:\.\d{1,3}){3})") {
                $cip = $Matches[1]
                if ($cip -notmatch $PrivateIPRegex) {
                    [void]$UniqueBadIPs.Add($cip)
                    [void]$script:AttackerIPList.Add($cip)
                    $AllServiceHits.Add([PSCustomObject]@{ Service = "OpenSSH-22"; ClientIP = $cip; Timestamp = $sev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss"); Detail = "SSH Failed password" })
                }
            }
        }
    }

    if ($AllServiceHits.Count -gt 0) {
        Write-Host "`n--- Summary of Suspicious External IPs Across All Services ---" -ForegroundColor Yellow
        $svcSummary = $AllServiceHits | Group-Object Service, ClientIP | Sort-Object Count -Descending | Select-Object -First 25 |
            Select-Object @{N='Service';E={($_.Name -split ', ')[0]}},
                          @{N='AttackerIP';E={($_.Name -split ', ')[1]}},
                          @{N='Hits';E={$_.Count}},
                          @{N='SampleDetail';E={($_.Group | Select-Object -First 1).Detail}}
        $svcSummary | Format-Table -AutoSize
        [void]$sb.AppendLine("--- Summary of Suspicious External IPs Across All Services ---")
        $svcSummary | Add-FormattedBlock -Builder $sb -AsTable

        Write-Host "--- Latest 15 Suspicious Events Timeline ---" -ForegroundColor Yellow
        $latestEvents = $AllServiceHits | Select-Object -Last 15
        $latestEvents | Format-Table Timestamp, Service, ClientIP, Detail -AutoSize
        [void]$sb.AppendLine("--- Latest 15 Suspicious Events Timeline ---")
        $latestEvents | Select-Object Timestamp, Service, ClientIP, Detail | Add-FormattedBlock -Builder $sb -AsTable
    } else {
        Write-Host "  -> [CLEAN] No suspicious external activity found across Web, SQL, FTP, or SSH logs." -ForegroundColor Green
        [void]$sb.AppendLine("No suspicious external activity found across Web, SQL, FTP, or SSH logs.")
    }

    [System.IO.File]::WriteAllText($AuditFile, $sb.ToString(), $Utf8NoBom)

    if ($UniqueBadIPs.Count -gt 0) {
        $ipText = (($UniqueBadIPs | Sort-Object) -join "`r`n") + "`r`n"
        [System.IO.File]::WriteAllText($BlocklistFile, $ipText, $Utf8NoBom)
        Write-ActionLog "IP-AUDIT" "Exported $($UniqueBadIPs.Count) unique attacker IPs to $BlocklistFile"
        Write-Host "`n[PASS] Exported $($UniqueBadIPs.Count) unique attacker IPs for vFW import: $BlocklistFile" -ForegroundColor Green
    }
    Write-Host "[PASS] Clean Inbound IP Audit report saved to: $AuditFile" -ForegroundColor Green
    $openAudit = Read-Host "Open Inbound IP Audit report in Notepad now? (Y/N)"
    if ($openAudit -match "^[Yy]$") { Start-Process notepad.exe -ArgumentList $AuditFile }
}

# ==============================================================================
# MODULE 3: SURGICAL MALWARE REMEDIATION + ACTION LOGGING
# ==============================================================================
function Invoke-MalwareClean {
    Write-Host "`n=== [MODE 3] STARTING SURGICAL MALWARE REMEDIATION & CLEANUP ===" -ForegroundColor Yellow
    $confirm = Read-Host "Proceed with surgical malware cleanup on $env:COMPUTERNAME? (Y/N)"
    if ($confirm -notmatch "^[Yy]$") {
        Write-Host "[INFO] Cleanup cancelled by user." -ForegroundColor Cyan
        return
    }

    Write-ActionLog "REMEDIATE" "Started Mode [3] Surgical Malware Remediation."
    $QuarantineDir = "C:\Quarantine_IR_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    New-Item -Path $QuarantineDir -ItemType Directory -Force | Out-Null

    # [1/7] Process Tree Kill
    Write-Host "`n[1/7 (14%)] Terminating known malicious process trees..." -ForegroundColor Cyan
    $killNameRegex = "xmrig|mshv|w6b85|w1278|winhost|agent\.exe|logon32\.exe|nxc\.exe|GodPotato|conhoz|upsupx3|lsma22|msedgewebview2"
    $killPathRegex = "\\ProgramData\\\.|\\ProgramData\\MyDaemon|\\ProgramData\\win|\\Windows\\Temp\\svchost\.exe|\\Windows\\Temp\\conhoz\.exe|\\Windows\\inf\\aspnet\\"
    $killCmdRegex  = "203\.154\.58\.|item\.dat|ok\.dat|watchdog\.cmd|msedgewebview\.py|loader\.py|Temp\\up\.ps1|wmia\.bat|-kalive2|-enc|-EncodedCommand"

    for ($pass = 1; $pass -le 2; $pass++) {
        $targets = Get-CimInstance Win32_Process | Where-Object {
            $_.ProcessId -ne $PID -and (
                $_.Name -match $killNameRegex -or
                $_.ExecutablePath -match $killPathRegex -or
                $_.CommandLine -match $killCmdRegex
            )
        }
        foreach ($t in $targets) {
            taskkill.exe /F /T /PID $($t.ProcessId) | Out-Null
            $msg = "Terminated malicious process tree: $($t.Name) (PID: $($t.ProcessId)) Path: $($t.ExecutablePath)"
            $script:ActionsList.Add($msg)
            Write-ActionLog "KILLED" $msg
            Write-Host "  -> [TREE KILLED] $($t.Name) (PID: $($t.ProcessId))" -ForegroundColor Yellow
        }
        Start-Sleep -Milliseconds 600
    }

    # [2/7] Remove Malicious Scheduled Tasks
    Write-Host "`n[2/7 (28%)] Removing malicious Scheduled Tasks (Root & Subfolders)..." -ForegroundColor Cyan
    Get-ScheduledTask | ForEach-Object {
        $actions = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " "
        $isKnownRogueName = ($_.TaskName -match "^(Mysa1|ok|oka|MyTaska|msedgewebview|SqlDataProtection)$") -or ($_.TaskName -match "^MicrosoftEdgeUpdateTask[0-9a-fA-F]{4}$")
        $isRogueAction    = ($actions -match "203\.154\.58\.|ProgramData\\\.|ProgramData\\win|ProgramData\\MyDaemon|item\.dat|ok\.dat|DataWatch\.ps1|conhoz|lsma22|wmia\.bat")
        if ($isKnownRogueName -or $isRogueAction) {
            $fullTask = "$($_.TaskPath)$($_.TaskName)"
            schtasks.exe /delete /tn "$fullTask" /f | Out-Null
            Unregister-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -Confirm:$false
            $msg = "Removed rogue Scheduled Task: $fullTask"
            $script:ActionsList.Add($msg)
            Write-ActionLog "REMOVED-TASK" $msg
            Write-Host "  -> [REMOVED TASK] $fullTask" -ForegroundColor Yellow
        }
    }

    # [3/7] Remove Malicious Services
    Write-Host "`n[3/7 (42%)] Removing malicious Windows Services..." -ForegroundColor Cyan
    $badServices = Get-CimInstance Win32_Service | Where-Object {
        $_.Name -eq "MicrosoftEdgeWebView2Broker" -or
        $_.PathName -match "203\.154\.58\.|ProgramData\\\.|ProgramData\\win|ProgramData\\MyDaemon|msedgewebview2|conhoz|lsma22|upsupx3|wmia\.bat"
    }
    foreach ($svc in $badServices) {
        Stop-Service -Name $svc.Name -Force
        sc.exe delete "$($svc.Name)" | Out-Null
        $msg = "Deleted rogue Windows Service: $($svc.Name) ($($svc.PathName))"
        $script:ActionsList.Add($msg)
        Write-ActionLog "REMOVED-SVC" $msg
        Write-Host "  -> [DELETED SERVICE] $($svc.Name)" -ForegroundColor Yellow
    }

    # [4/7] Quarantine Recent / Signature-Matched IIS Web Shells
    Write-Host "`n[4/7 (57%)] Quarantining malicious IIS Web Scripts across all websites..." -ForegroundColor Cyan
    $daysBack          = (Get-Date).AddDays(-14)
    $shellContentRegex = "Process\.Start|WScript\.Shell|cmd\.exe|powershell|FromBase64String|eval\s*\(|Request\.Files.*SaveAs"
    foreach ($wr in (Get-AllWebRoots)) {
        Get-ChildItem -Path $wr -Include *.aspx,*.ashx,*.asmx,*.asp,*.php -Recurse | ForEach-Object {
            $isRecent    = ($_.CreationTime -ge $daysBack -or $_.LastWriteTime -ge $daysBack)
            $hasShellSig = ($_.Length -lt 512KB) -and (Select-String -Path $_.FullName -Pattern $shellContentRegex -Quiet)
            if ($isRecent -or $hasShellSig) {
                $dest = "$QuarantineDir\$($_.Name)_$(Get-Random).quarantine"
                Move-Item -Path $_.FullName -Destination $dest -Force
                $msg = "Quarantined WebShell: $($_.FullName) -> $dest"
                $script:QuarantineList.Add($msg)
                $script:ActionsList.Add($msg)
                Write-ActionLog "QUARANTINE" $msg
                Write-Host "  -> [QUARANTINED WEBSHELL] $($_.FullName)" -ForegroundColor Yellow
            }
        }
    }

    # [5/7] Wipe Staging Folders, Payloads & Apply Decoy File Locks
    Write-Host "`n[5/7 (71%)] Removing staging folders/files & locking decoy paths..." -ForegroundColor Cyan
    $malwareDirs = @(
        "C:\ProgramData\.com.microsoft",
        "C:\ProgramData\.ycvqj.com.microsoft",
        "C:\ProgramData\.k-203.154.58.34_80",
        "C:\ProgramData\.k-203.154.58.48_80",
        "C:\ProgramData\cee46b",
        "C:\ProgramData\MyDaemon",
        "C:\ProgramData\win",
        "C:\ProgramData\win32",
        "C:\Windows\Temp\lp",
        "C:\Users\Public\Documents\Temp"
    )
    foreach ($dir in $malwareDirs) {
        if (Test-Path $dir) {
            attrib -R -S -H $dir /S /D
            Remove-Item -Path $dir -Recurse -Force
            $msg = "Deleted malware staging directory: $dir"
            $script:ActionsList.Add($msg)
            Write-ActionLog "DELETED-DIR" $msg
            Write-Host "  -> [DELETED DIR] $dir" -ForegroundColor Yellow
        }
    }

    $decoyTargets = @("C:\Windows\Temp\svchost.exe", "C:\Windows\Temp\wmia.bat", "C:\ProgramData\MyDaemon")
    foreach ($dt in $decoyTargets) {
        if (Test-Path $dt) {
            attrib -R -S -H $dt
            Remove-Item -Path $dt -Recurse -Force
        }
        New-Item -Path $dt -ItemType File -Force | Out-Null
        attrib +R +S +H $dt
    }
    Write-ActionLog "HARDEN" "Placed Read-Only/System/Hidden decoy locks on Temp\svchost.exe, Temp\wmia.bat, ProgramData\MyDaemon"

    $looseFiles = Get-ChildItem -Path "C:\Windows\Temp","C:\Windows\Debug","C:\Windows\inf\aspnet","C:\Windows\Fonts","C:\Users\Public\Documents" `
        -Include conhoz.exe,upsupx3.exe,lsma22.exe,m17M2.dll,item.dat,ok.dat,DataWatch.ps1,up.ps1,aa.ps1,ka24kz.ps1,cl_cee46b.bat,xm_boot_cee46b.ps1,xm_cee46b.ps1,xm_fix_32bfd4.bat,u79a52d.ps1 -Recurse -Force

    $rebootRequired = $false
    foreach ($lf in $looseFiles) {
        attrib -R -S -H $lf.FullName
        Remove-Item -Path $lf.FullName -Force
        if (Test-Path $lf.FullName) {
            $deadFull = "$($lf.FullName).dead"
            Rename-Item -Path $lf.FullName -NewName "$($lf.Name).dead" -Force
            $regKey  = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager"
            $pending = (Get-ItemProperty -Path $regKey -Name "PendingFileRenameOperations").PendingFileRenameOperations
            Set-ItemProperty -Path $regKey -Name "PendingFileRenameOperations" -Value (@($pending) + @("\??\$deadFull", ""))
            Write-ActionLog "SCHEDULE-DEL" "Scheduled locked file for reboot deletion: $deadFull"
            Write-Host "  -> [LOCKED FILE SCHEDULED FOR REBOOT DELETE] $deadFull" -ForegroundColor Magenta
            $rebootRequired = $true
        } else {
            $msg = "Deleted malware payload file: $($lf.FullName)"
            $script:ActionsList.Add($msg)
            Write-ActionLog "DELETED-FILE" $msg
            Write-Host "  -> [DELETED FILE] $($lf.FullName)" -ForegroundColor Yellow
        }
    }

    # [6/7] Wipe Defender Exclusions & Restore Service
    Write-Host "`n[6/7 (85%)] Clearing Defender Exclusions & Restoring WinDefend..." -ForegroundColor Cyan
    $mp = Get-MpPreference
    foreach ($ep in $mp.ExclusionPath) {
        Remove-MpPreference -ExclusionPath $ep
        $msg = "Removed tampered Defender ExclusionPath: $ep"
        $script:ActionsList.Add($msg)
        Write-ActionLog "DEFENDER-FIX" $msg
        Write-Host "  -> [REMOVED EXCLUSION PATH] $ep" -ForegroundColor Yellow
    }
    foreach ($eproc in $mp.ExclusionProcess) {
        Remove-MpPreference -ExclusionProcess $eproc
        $msg = "Removed tampered Defender ExclusionProcess: $eproc"
        $script:ActionsList.Add($msg)
        Write-ActionLog "DEFENDER-FIX" $msg
        Write-Host "  -> [REMOVED EXCLUSION PROCESS] $eproc" -ForegroundColor Yellow
    }

    foreach ($s in @("WinDefend", "WdNisSvc", "SecurityHealthService")) {
        if (Get-Service -Name $s) {
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$s" -Name "Start" -Value 2
        }
    }
    Start-Service -Name WinDefend
    Start-Service -Name WdNisSvc
    $wd = Get-Service -Name WinDefend
    if ($wd.Status -ne "Running") {
        Write-Host "  -> [INFO] WinDefend is '$($wd.Status)'. Reboot required to reload ELAM drivers." -ForegroundColor Yellow
        $rebootRequired = $true
    } else {
        Write-ActionLog "DEFENDER-FIX" "Verified WinDefend service is Running."
        Write-Host "  -> [PASS] WinDefend is Running!" -ForegroundColor Green
    }

    # [7/7] Interactive Prompt for Any Remaining Untrusted Processes
    Write-Host "`n[7/7 (100%)] Checking for remaining unknown untrusted processes..." -ForegroundColor Cyan
    $unknownProcs = Get-CimInstance Win32_Process | Where-Object {
        $_.ProcessId -ne $PID -and $_.ProcessId -gt 4 -and $_.ExecutablePath -and (Test-Path $_.ExecutablePath) -and
        (-not (Test-IsTrustedBinary -FilePath $_.ExecutablePath))
    }
    if ($unknownProcs) {
        foreach ($up in $unknownProcs) {
            Write-Host "  [!] Untrusted Process Found: $($up.Name) (PID: $($up.ProcessId))" -ForegroundColor Magenta
            Write-Host "      Path: $($up.ExecutablePath)" -ForegroundColor Gray
            $act = Read-Host "      Kill process & quarantine binary? (Y/N)"
            if ($act -match "^[Yy]$") {
                taskkill.exe /F /T /PID $($up.ProcessId) | Out-Null
                $dest = "$QuarantineDir\$($up.Name)_$(Get-Random).quarantine"
                Move-Item -Path $up.ExecutablePath -Destination $dest -Force
                $msg = "Killed & Quarantined untrusted binary: $($up.ExecutablePath) -> $dest"
                $script:QuarantineList.Add($msg)
                $script:ActionsList.Add($msg)
                Write-ActionLog "QUARANTINE" $msg
                Write-Host "      -> [QUARANTINED] $($up.ExecutablePath)" -ForegroundColor Green
            }
        }
    } else {
        Write-Host "  -> No remaining untrusted running processes detected." -ForegroundColor Green
    }

    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host "Quarantine Folder: $QuarantineDir" -ForegroundColor White
    if ($rebootRequired) {
        Write-Host "[ACTION REQUIRED] Reboot the server to complete locked file deletion." -ForegroundColor Yellow
    } else {
        Write-Host "[DONE] Cleanup finished. Run Option [4] Post-Remediation Audit to verify & generate Customer Summary." -ForegroundColor Green
    }
    Write-Host "============================================================" -ForegroundColor Cyan
}

# ==============================================================================
# MODULE 4: POST-REMEDIATION SECURITY AUDIT + CLIENT REPORT SUMMARY GENERATOR
# ==============================================================================
function Invoke-PostCheckAudit {
    $script:AuditWarnCount = 0
    Write-ActionLog "VERIFY" "Started Mode [4] 10-Point Post-Remediation Security Audit."

    function Assert-Clean {
        param([string]$CheckName, [bool]$Condition, [string]$Details = "")
        if ($Condition) {
            Write-Host "[PASS] $CheckName" -ForegroundColor Green
            Write-ActionLog "VERIFY-PASS" $CheckName
        } else {
            Write-Host "[WARN] $CheckName" -ForegroundColor Red
            if ($Details) { Write-Host "       -> $Details" -ForegroundColor Yellow }
            Write-ActionLog "VERIFY-WARN" "$CheckName | Details: $Details"
            $script:AuditWarnCount++
        }
    }

    Write-Host "`n=== [MODE 4] POST-REMEDIATION SECURITY AUDIT ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) ===`n" -ForegroundColor Cyan

    # 1. Known Malware & Untrusted Processes (Whitelists Proxmox/VirtIO Guest Agent)
    $badProcs = @(Get-CimInstance Win32_Process | Where-Object {
        $_.ProcessId -ne $PID -and $_.ProcessId -gt 4 -and (
            $_.Name -match "xmrig|mshv|w6b85|w1278|winhost|agent\.exe|logon32\.exe|nxc\.exe|GodPotato|conhoz|upsupx3|lsma22|msedgewebview2" -or
            $_.ExecutablePath -match "\\ProgramData\\\.|\\ProgramData\\MyDaemon|\\Windows\\Temp\\svchost\.exe" -or
            $_.CommandLine -match "203\.154\.58\.|item\.dat|ok\.dat|watchdog\.cmd|-kalive2|-enc|-EncodedCommand" -or
            (-not (Test-IsTrustedBinary -FilePath $_.ExecutablePath))
        )
    })
    Assert-Clean "1. Running Processes (No malware, fake svchost, or untrusted binaries)" ($badProcs.Count -eq 0) (($badProcs | ForEach-Object { "$($_.Name) (PID:$($_.ProcessId))" }) -join ", ")

    # 2. Outbound Connections
    $badConns = @(Get-NetTCPConnection -State Established, SynSent | Where-Object {
        $_.RemoteAddress -in @("203.154.58.34", "203.154.58.48", "108.165.140.152") -or $_.RemotePort -in @(3333, 4444, 5555, 6666, 7777, 14444, 33333)
    })
    Assert-Clean "2. Network Connections (No C2 or mining pool traffic)" ($badConns.Count -eq 0) (($badConns | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" }) -join ", ")

    # 3. Scheduled Tasks
    $badTasks = @(Get-ScheduledTask | Where-Object {
        $actions = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join " "
        $isKnownRogue = ($_.TaskName -match "^(Mysa1|ok|oka|MyTaska|msedgewebview|SqlDataProtection)$") -or ($_.TaskName -match "^MicrosoftEdgeUpdateTask[0-9a-fA-F]{4}$")
        $isBadAction  = ($actions -match "203\.154\.58\.|ProgramData\\\.|ProgramData\\win|ProgramData\\MyDaemon|item\.dat|ok\.dat|DataWatch\.ps1|conhoz|lsma22|wmia\.bat")
        $isKnownRogue -or $isBadAction
    })
    Assert-Clean "3. Scheduled Tasks (No rogue root or UPnP tasks)" ($badTasks.Count -eq 0) (($badTasks | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" }) -join ", ")

    # 4. Windows Services
    $badSvcs = @(Get-CimInstance Win32_Service | Where-Object {
        $_.Name -eq "MicrosoftEdgeWebView2Broker" -or
        $_.PathName -match "203\.154\.58\.|ProgramData\\\.|ProgramData\\win|ProgramData\\MyDaemon|Temp\\|conhoz|lsma22|upsupx3"
    })
    Assert-Clean "4. Windows Services (No suspicious service binaries)" ($badSvcs.Count -eq 0) (($badSvcs | ForEach-Object { "$($_.Name) -> $($_.PathName)" }) -join ", ")

    # 5. Unsigned / Untrusted Kernel Drivers
    $badDrivers = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq "Running" -and $_.PathName } | ForEach-Object {
        $drvPath = $_.PathName -replace "^\\\?\?\\", "" -replace "^\\SystemRoot\\", "$env:SystemRoot\"
        if ((Test-Path $drvPath) -and (-not (Test-IsTrustedBinary -FilePath $drvPath))) {
            "$($_.Name) ($drvPath)"
        }
    })
    Assert-Clean "5. Kernel Drivers (All running drivers validly signed)" ($badDrivers.Count -eq 0) ($badDrivers -join ", ")

    # 6. Registry Run Keys
    $badReg = @()
    foreach ($rp in @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce")) {
        $props = Get-ItemProperty -Path $rp
        if ($props) {
            $props.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } | ForEach-Object {
                if ($_.Value -match "ProgramData|Temp|powershell|cmd|203\.154|w6b85|winhost|agent") {
                    $badReg += "$($_.Name)=$($_.Value)"
                }
            }
        }
    }
    Assert-Clean "6. Registry Run Keys (No suspicious autoruns)" ($badReg.Count -eq 0) ($badReg -join "; ")

    # 7. Windows Defender
    $wdSvc      = Get-Service -Name WinDefend
    $mpPref     = Get-MpPreference
    $sigOk      = Test-IsTrustedBinary -FilePath "C:\Program Files\Windows Defender\MsMpEng.exe"
    $badExPath  = @($mpPref.ExclusionPath | Where-Object { $_ -match "Windows\\Debug|Windows\\Temp|ProgramData|aspnet|conhoz|upsupx3" })
    $badExProc  = @($mpPref.ExclusionProcess | Where-Object { $_ -match "powershell|conhoz|upsupx3|cmd" })
    $defenderOk = ($wdSvc.Status -eq "Running") -and $sigOk -and ($badExPath.Count -eq 0) -and ($badExProc.Count -eq 0)
    Assert-Clean "7. Windows Defender (Running, Valid Signature, Clean Exclusions)" $defenderOk ("Status=$($wdSvc.Status), Trusted=$sigOk, BadPaths=$($badExPath.Count), BadProcs=$($badExProc.Count)")

    # 8. Dynamic IIS Web Roots
    $daysBack          = (Get-Date).AddDays(-14)
    $shellContentRegex = "Process\.Start|WScript\.Shell|cmd\.exe|powershell|FromBase64String|eval\s*\(|Request\.Files.*SaveAs"
    $webScripts        = @()
    foreach ($wr in (Get-AllWebRoots)) {
        $webScripts += @(Get-ChildItem -Path $wr -Include *.aspx,*.ashx,*.asmx,*.asp,*.php -Recurse | Where-Object {
            ($_.CreationTime -ge $daysBack -or $_.LastWriteTime -ge $daysBack) -or
            (($_.Length -lt 512KB) -and (Select-String -Path $_.FullName -Pattern $shellContentRegex -Quiet))
        })
    }
    Assert-Clean "8. All IIS Web Roots (No recent or signature-matched web shells)" ($webScripts.Count -eq 0) (($webScripts | Select-Object -ExpandProperty FullName) -join ", ")

    # 9. Temp & Staging Folders (Excludes cleanmgr temp & PowerShell transient scripts)
    $leftPayloads = @(Get-ChildItem -Path "C:\Windows\Debug","C:\Windows\inf\aspnet","C:\Windows\Temp","C:\Windows\Fonts" -Include *.exe,*.dll,*.bat,*.cmd,*.ps1,*.dat -Recurse -Force |
        Where-Object {
            $_.CreationTime -ge $daysBack -and $_.Length -gt 0 -and
            $_.Name -notmatch "^(mpcmdrun|MpSigStub|cleanmgr\.exe)$" -and
            $_.FullName -notmatch "\\Windows\\Temp\\[0-9a-zA-Z]{8,16}\.ps1$"
        })
    Assert-Clean "9. System/Temp Folders (No active malware payloads or .dead DLLs)" ($leftPayloads.Count -eq 0) (($leftPayloads | Select-Object -ExpandProperty FullName) -join ", ")

    # 10. CPU Load
    $cpuLoad = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    Assert-Clean "10. CPU Utilization (Current load: $cpuLoad%)" ($cpuLoad -lt 85) "High CPU ($cpuLoad%), check active processes."

    # Append Executive Customer Incident Summary to Action Log (Clean UTF-8)
    $finalStatus    = if ($script:AuditWarnCount -eq 0) { "CLEAN (10/10 PASS)" } else { "ACTION NEEDED ($($script:AuditWarnCount) WARN)" }
    $findingsText   = if ($script:FindingsList.Count -gt 0) { ($script:FindingsList | Select-Object -Unique | ForEach-Object { "  - $_" }) -join "`r`n" } else { "  - (See full scan report for detailed telemetry)" }
    $actionsText    = if ($script:ActionsList.Count -gt 0)  { ($script:ActionsList  | Select-Object -Unique | ForEach-Object { "  - $_" }) -join "`r`n" } else { "  - Read-only audit performed; no system files modified." }
    $attackerIPText = if ($script:AttackerIPList.Count -gt 0) { ($script:AttackerIPList | Sort-Object) -join ", " } else { "None detected in recent logs" }

    [void]$script:ActionLogSb.AppendLine("")
    [void]$script:ActionLogSb.AppendLine("==============================================================================")
    [void]$script:ActionLogSb.AppendLine("EXECUTIVE SUMMARY FOR CUSTOMER INCIDENT REPORT (RCA)")
    [void]$script:ActionLogSb.AppendLine("==============================================================================")
    [void]$script:ActionLogSb.AppendLine("1. Host / System       : $env:COMPUTERNAME ($osCaption)")
    [void]$script:ActionLogSb.AppendLine("2. Verification Time   : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    [void]$script:ActionLogSb.AppendLine("3. Post-Fix Status     : $finalStatus")
    [void]$script:ActionLogSb.AppendLine("4. Suspicious Source IPs (Recommended for vFW Blocklist):")
    [void]$script:ActionLogSb.AppendLine("   $attackerIPText")
    [void]$script:ActionLogSb.AppendLine("")
    [void]$script:ActionLogSb.AppendLine("5. Root Cause / Threat Artifacts Identified:")
    [void]$script:ActionLogSb.AppendLine($findingsText)
    [void]$script:ActionLogSb.AppendLine("")
    [void]$script:ActionLogSb.AppendLine("6. Remediation & Containment Actions Taken (Business Data Preserved):")
    [void]$script:ActionLogSb.AppendLine($actionsText)
    [void]$script:ActionLogSb.AppendLine("")
    [void]$script:ActionLogSb.AppendLine("7. Recommended Follow-Up Hardening:")
    [void]$script:ActionLogSb.AppendLine("  - Block listed external attacker IPs on perimeter vFW.")
    [void]$script:ActionLogSb.AppendLine("  - Rotate local Administrator, application service, and database credentials.")
    [void]$script:ActionLogSb.AppendLine("  - Disable script execution permissions (web.config accessPolicy=`"Read`") on web upload directories.")
    [void]$script:ActionLogSb.AppendLine("==============================================================================")
    Save-ActionLogFile

    Write-Host "`n============================================================" -ForegroundColor Cyan
    if ($script:AuditWarnCount -eq 0) {
        Write-Host "[SUMMARY: CLEAN (10/10 PASS)] System verified clean." -ForegroundColor Green
    } else {
        Write-Host "[SUMMARY: ACTION NEEDED] $($script:AuditWarnCount) check(s) flagged [WARN]. Review details above." -ForegroundColor Red
    }
    Write-Host "[PASS] Clean Client Incident Report & Action Log saved to: $ActionLogFile" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Cyan

    $openLog = Read-Host "Open Incident Action Log (with Customer RCA Summary) in Notepad now? (Y/N)"
    if ($openLog -match "^[Yy]$") { Start-Process notepad.exe -ArgumentList $ActionLogFile }
}

# ==============================================================================
# INTERACTIVE MAIN MENU LOOP
# ==============================================================================
while ($true) {
    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host "   Windows Server Incident Response Toolkit (v$Version)" -ForegroundColor White
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  [1] Universal Forensics Scan   (Clean UTF-8 Report - Read-Only)" -ForegroundColor Green
    Write-Host "  [2] Multi-Service Inbound Audit (Clean Report + vFW List - RO)" -ForegroundColor Magenta
    Write-Host "  [3] Surgical Malware Clean      (Online-Safe Wipe & Defender)" -ForegroundColor Yellow
    Write-Host "  [4] Post-Remediation Audit      (10-Point Check + RCA Summary)" -ForegroundColor Cyan
    Write-Host "  [5] Purge Local Report Folder   ($ReportDir)" -ForegroundColor DarkGray
    Write-Host "  [0] Exit" -ForegroundColor White
    Write-Host "============================================================" -ForegroundColor Cyan

    $choice = Read-Host "Select an option [0-5]"
    switch ($choice) {
        "1" { Invoke-ForensicsScan }
        "2" { Invoke-InboundIPAudit }
        "3" { Invoke-MalwareClean }
        "4" { Invoke-PostCheckAudit }
        "5" {
            if (Test-Path $ReportDir) {
                Remove-Item -Path $ReportDir -Recurse -Force
                Write-Host "[PASS] Removed $ReportDir (Zero-Footprint cleanup complete)." -ForegroundColor Green
            } else {
                Write-Host "[INFO] $ReportDir does not exist." -ForegroundColor Cyan
            }
        }
        "0" {
            Write-Host "Exiting toolkit..." -ForegroundColor Cyan
            break
        }
        default { Write-Host "[WARN] Invalid selection. Please choose 0-5." -ForegroundColor Red }
    }
    if ($choice -eq "0") { break }
}
