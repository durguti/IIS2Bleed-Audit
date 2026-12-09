# requires -RunAsAdministrator
# Test-IIS2Bleed.ps1
# # Revision: December 2026, edited by Armend Durguti
# DISCLAIMER: Provided as is, without warranty of any kind. The author takes no responsibility
# for results, misreporting, or any effect on the systems where it is run. Test it first on a
# non-production (test) server before running it anywhere else.
# Defensive, read-only local audit for CVE-2026-145705 (iis2bleed).
# Changes no server configuration. Does not read secret values (machineKey, connection strings).
# Sends no exploit traffic. The only network activity is the optional HTTP/2 probe
# against URLs passed in -ProbeUrls.
#
# Baselines and mitigations are taken from https://iis2bleed.com/ (retrieved 2026-12-08).
# Confirm them against Microsoft's December 2026 security update guidance before relying on results.

[CmdletBinding()]
param(
    [string]$OutputDirectory = ".\IIS2Bleed-Reports",
    [string[]]$ProbeUrls = @(),
    [int]$LogDays = 30
)

$ErrorActionPreference = "Continue"
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"

New-Item -ItemType Directory -Path $OutputDirectory -Force |
    Out-Null

$Findings = [System.Collections.Generic.List[object]]::new()
$LogRoots = [System.Collections.Generic.List[string]]::new()

function Add-Finding {
    param(
        [string]$Scope,
        [string]$Check,
        [string]$Status,
        [string]$Details
    )

    $Findings.Add([PSCustomObject]@{
        Computer = $env:COMPUTERNAME
        Scope    = $Scope
        Check    = $Check
        Status   = $Status
        Details  = $Details
    })
}

function Get-RegistryDWORD {
    param(
        [string]$Path,
        [string]$Name
    )

    try {
        $Value = Get-ItemPropertyValue `
            -Path $Path `
            -Name $Name `
            -ErrorAction Stop

        return [int]$Value
    }
    catch {
        return $null
    }
}

function Get-ShortNameLogEvidence {
    # Scans W3C IIS logs for the request pattern described on iis2bleed.com:
    # 404s on 8.3 short-name paths (for example WEB~1.CON), followed by 206 responses
    # from the same client. Reads log files line by line; nothing is written.
    param(
        [string[]]$Roots,
        [int]$Days
    )

    $Cutoff     = (Get-Date).AddDays(-$Days)
    $Short404   = @{}
    $Partial206 = @{}
    $Samples    = [System.Collections.Generic.List[string]]::new()
    $FileCount  = 0
    $Skipped    = 0

    foreach ($Root in $Roots) {
        if (!(Test-Path -LiteralPath $Root)) { continue }

        $LogFiles = @(
            Get-ChildItem -LiteralPath $Root -Filter "u_ex*.log" `
                -File -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Cutoff }
        )

        foreach ($File in $LogFiles) {
            $FileCount++
            $Idx = $null

            $Fs = $null
            $Reader = $null
            try {
            # Open with shared access: IIS keeps the current day's log locked for writing.
            $Fs = [System.IO.File]::Open($File.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
            $Reader = New-Object System.IO.StreamReader($Fs)
            while ($null -ne ($Line = $Reader.ReadLine())) {

                if ($Line.StartsWith("#Fields:")) {
                    $Names = @($Line.Substring(8).Trim() -split ' ')
                    $Idx = @{
                        IP     = [array]::IndexOf($Names, "c-ip")
                        Stem   = [array]::IndexOf($Names, "cs-uri-stem")
                        Status = [array]::IndexOf($Names, "sc-status")
                    }
                    if ($Idx.IP -lt 0 -or $Idx.Stem -lt 0 -or $Idx.Status -lt 0) {
                        $Idx = $null
                    }
                    continue
                }

                if ($Line.StartsWith("#") -or $null -eq $Idx) { continue }

                $Parts = $Line -split ' '
                $Need = [Math]::Max($Idx.IP, [Math]::Max($Idx.Stem, $Idx.Status))
                if ($Parts.Count -le $Need) { continue }

                $Ip     = $Parts[$Idx.IP]
                $Stem   = $Parts[$Idx.Stem]
                $Status = $Parts[$Idx.Status]

                if ($Status -eq "404" -and $Stem -match '~\d') {
                    $Short404[$Ip] = 1 + [int]$Short404[$Ip]
                    if ($Samples.Count -lt 5) {
                        $Samples.Add("$Ip 404 $Stem")
                    }
                }
                elseif ($Status -eq "206") {
                    $Partial206[$Ip] = 1 + [int]$Partial206[$Ip]
                }
            }
            }
            catch {
                $Skipped++
            }
            finally {
                if ($Reader) { $Reader.Dispose() }
                if ($Fs) { $Fs.Dispose() }
            }
        }
    }

    [pscustomobject]@{
        Files      = $FileCount
        Skipped    = $Skipped
        Short404Ip = @($Short404.Keys)
        Partial206 = @($Partial206.Keys)
        Overlap    = @($Short404.Keys | Where-Object { $Partial206.ContainsKey($_) })
        Samples    = @($Samples)
    }
}

Write-Host "`n=== IIS2BLEED DEFENSIVE AUDIT (revised) ===" -ForegroundColor Cyan
Write-Host "Computer: $env:COMPUTERNAME"
Write-Host "Date: $(Get-Date)"

# --------------------------------------------------
# 1. Windows version and patch status
# --------------------------------------------------

$OS = Get-CimInstance Win32_OperatingSystem
$Version = Get-ItemProperty `
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

$Build = [int]$Version.CurrentBuildNumber
$UBR = [int]$Version.UBR
$FullBuild = "$Build.$UBR"

# ProductType 1 = workstation (Windows 10/11); 2 or 3 = server.
# Build 26100 is shared by Windows Server 2025 and Windows 11 24H2,
# so the edition must be part of the baseline match.
$IsServer = ($OS.ProductType -ne 1)
$EditionText = "Client"
if ($IsServer) { $EditionText = "Server" }

# Fixed builds and KBs as listed on iis2bleed.com.
# HotpatchKBs count as patched when installed.
$Baselines = @(
    [pscustomobject]@{
        Name = "Windows Server 2025"
        Builds = @(26100); Edition = "Server"; FixedRevision = 34029
        KBs = @("KB5134635"); HotpatchKBs = @("KB5134633")
    }
    [pscustomobject]@{
        Name = "Windows 11 24H2/25H2/26H2"
        Builds = @(26100, 26200, 26300); Edition = "Client"; FixedRevision = 10248
        KBs = @("KB5135566"); HotpatchKBs = @("KB5135659")
    }
    [pscustomobject]@{
        Name = "Windows 11 26H1"
        Builds = @(28000); Edition = "Client"; FixedRevision = 3779
        KBs = @("KB5135564"); HotpatchKBs = @("KB5135659")
    }
    [pscustomobject]@{
        Name = "Windows Server 2022"
        Builds = @(20348); Edition = "Server"; FixedRevision = 6016
        KBs = @("KB5133464"); HotpatchKBs = @()
    }
    [pscustomobject]@{
        Name = "Windows Server 2019 / Windows 10 1809"
        Builds = @(17763); Edition = "Any"; FixedRevision = 9623
        KBs = @("KB5134640"); HotpatchKBs = @()
    }
    [pscustomobject]@{
        Name = "Windows 10 21H2/22H2"
        Builds = @(19044, 19045); Edition = "Client"; FixedRevision = 7940
        KBs = @("KB5134642"); HotpatchKBs = @()
    }
)

$Baseline = $Baselines | Where-Object {
    $Build -in $_.Builds -and (
        $_.Edition -eq "Any" -or
        ($_.Edition -eq "Server" -and $IsServer) -or
        ($_.Edition -eq "Client" -and -not $IsServer)
    )
} | Select-Object -First 1

$AllKBs = @($Baselines | ForEach-Object { $_.KBs + $_.HotpatchKBs } | Sort-Object -Unique)
$InstalledKBs = @(
    Get-HotFix |
    Where-Object { $_.HotFixID -in $AllKBs } |
    Select-Object -ExpandProperty HotFixID
)

if ($null -eq $Baseline) {
    $PatchStatus = "UNKNOWN"
    $PatchDetails = "No validated baseline for build $FullBuild ($EditionText). Verify OS support and Microsoft update guidance."
}
else {
    $BaselineKBs = @($Baseline.KBs + $Baseline.HotpatchKBs)
    $Matched = @($InstalledKBs | Where-Object { $_ -in $BaselineKBs })

    if ($Matched.Count -gt 0) {
        $PatchStatus = "PATCHED"
        $PatchDetails = "$($Baseline.Name): matching update found: $($Matched -join ', ')"
    }
    elseif ($UBR -ge $Baseline.FixedRevision) {
        $PatchStatus = "PATCHED"
        $PatchDetails = "$($Baseline.Name): build $FullBuild meets fixed build $Build.$($Baseline.FixedRevision)."
    }
    else {
        $PatchStatus = "NOT PATCHED"
        $PatchDetails = "$($Baseline.Name): build $FullBuild is below fixed build $Build.$($Baseline.FixedRevision). Expected KB: $($Baseline.KBs -join ', ')."
    }
}

Add-Finding "SERVER" "Windows security update" $PatchStatus $PatchDetails

Add-Finding "SERVER" "Operating system" "INFO" `
    "$($OS.Caption), version $($OS.Version), build $FullBuild, $EditionText"

# --------------------------------------------------
# 2. HTTP.sys protocol configuration
# --------------------------------------------------

$RegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters"
$ProtocolValues = @{}

foreach ($Protocol in @(
    "EnableHttp2Tls",
    "EnableHttp2Cleartext",
    "EnableHttp3"
)) {
    $Value = Get-RegistryDWORD -Path $RegPath -Name $Protocol
    $ProtocolValues[$Protocol] = $Value

    if ($Value -eq 0) {
        $Status = "MITIGATED"
        $Details = "Explicitly disabled in registry."
    }
    elseif ($Value -eq 1) {
        $Status = "ENABLED"
        $Details = "Explicitly enabled in registry."
    }
    elseif ($null -eq $Value) {
        $Status = "REVIEW"
        $Details = "Registry value absent. Effective Windows default is not established by this check."
    }
    else {
        $Status = "REVIEW"
        $Details = "Unexpected registry value: $Value"
    }

    Add-Finding "SERVER" $Protocol $Status $Details
}

# Aggregate: the page says disabling all three HTTP/2 and HTTP/3 settings is the only
# interim mitigation that stops both the over-read and the crash.
$DisabledCount = @($ProtocolValues.Values | Where-Object { $_ -eq 0 }).Count
$EnabledCount  = @($ProtocolValues.Values | Where-Object { $_ -eq 1 }).Count

if ($DisabledCount -eq 3) {
    $H2Status = "MITIGATED"
    $H2Details = "All three HTTP/2 and HTTP/3 settings are 0. Requires a reboot to take effect. HTTP/2-only clients (for example gRPC) will fail."
}
elseif ($EnabledCount -gt 0) {
    $H2Status = "ENABLED"
    $H2Details = "$EnabledCount protocol setting(s) enabled. No interim mitigation in place."
}
else {
    $H2Status = "REVIEW"
    $H2Details = "Not all settings are explicitly disabled. Absent values use Windows defaults, which this check does not establish."
}

Add-Finding "SERVER" "HTTP/2 and HTTP/3 interim mitigation" $H2Status $H2Details

# --------------------------------------------------
# 3. NTFS 8.3 filename configuration (per volume)
# --------------------------------------------------

$Volumes = Get-CimInstance Win32_LogicalDisk |
    Where-Object { $_.DriveType -eq 3 }

foreach ($Volume in $Volumes) {
    $Output = & fsutil 8dot3name query "$($Volume.DeviceID)" 2>&1
    $Text = $Output -join " "

    if ($Text -match "state is:\s*(\d)") {
        $State = [int]$Matches[1]
    }
    else {
        $State = $null
    }

    if ($State -eq 1) {
        Add-Finding "VOLUME $($Volume.DeviceID)" "8.3 name creation" "INFO" `
            "Disabled for new names on this volume. Existing short names are not removed. The page says short-name removal does not close the over-read."
    }
    elseif ($null -eq $State) {
        Add-Finding "VOLUME $($Volume.DeviceID)" "8.3 name creation" "REVIEW" `
            "Could not parse fsutil output: $Text"
    }
    else {
        Add-Finding "VOLUME $($Volume.DeviceID)" "8.3 name creation" "REVIEW" `
            "fsutil state ${State}: short-name creation may still be enabled on this volume."
    }
}

# --------------------------------------------------
# 4. IIS discovery
# --------------------------------------------------

# Default IIS log location, always scanned. Site-specific log directories are added below.
$LogRoots.Add("$env:SystemDrive\inetpub\logs\LogFiles")

try {
    Import-Module WebAdministration -ErrorAction Stop

    $Sites = @(Get-Website -ErrorAction Stop)

    Add-Finding "IIS" "Website discovery" "INFO" `
        "Discovered $($Sites.Count) IIS websites."
}
catch {
    Add-Finding "IIS" "Website discovery" "ERROR" `
        "Unable to enumerate IIS websites: $($_.Exception.Message)"

    $Sites = @()
}

# --------------------------------------------------
# 5. Inspect website configuration
# --------------------------------------------------

foreach ($Site in $Sites) {

    $SiteName = $Site.Name
    $RootPath = [Environment]::ExpandEnvironmentVariables(
        $Site.PhysicalPath
    )

    Add-Finding $SiteName "Website state" "INFO" `
        "State=$($Site.State); PhysicalPath=$RootPath"

    try {
        $LogDir = [Environment]::ExpandEnvironmentVariables(
            [string]$Site.logFile.directory
        )
        if ($LogDir) { $LogRoots.Add($LogDir) }
    }
    catch { }

    if (!(Test-Path -LiteralPath $RootPath)) {
        Add-Finding $SiteName "Physical path" "ERROR" `
            "Directory unavailable: $RootPath"
        continue
    }

    $Configs = @()

    try {
        $Configs = @(
            Get-ChildItem -LiteralPath $RootPath `
                -Filter "web.config" `
                -File -Recurse -Force `
                -ErrorAction SilentlyContinue
        )
    }
    catch {
        Add-Finding $SiteName "Configuration discovery" "ERROR" `
            $_.Exception.Message
    }

    if ($Configs.Count -eq 0) {
        Add-Finding $SiteName "web.config discovery" "REVIEW" `
            "No web.config files discovered under the site root."
    }

    foreach ($Config in $Configs) {

        $ConfigPath = $Config.FullName
        $ConfigScope = "$SiteName : $ConfigPath"

        try {
            [xml]$XML = Get-Content -LiteralPath $ConfigPath -Raw `
                -ErrorAction Stop

            # machineKey: presence only. Values are never read or displayed.
            $MachineKey = $XML.SelectSingleNode(
                "//*[local-name()='machineKey']"
            )

            if ($MachineKey) {
                Add-Finding $ConfigScope "Explicit machineKey" `
                    "WARNING" `
                    "machineKey element exists in this file. Secret values were not read. Rotate the key if exposure is suspected."
            }
            else {
                Add-Finding $ConfigScope "Explicit machineKey" `
                    "NOT FOUND" `
                    "No explicit machineKey element in this file. Inherited configuration (machine.config) was not evaluated."
            }

            # runAllManagedModulesForAllRequests: recorded only. The vendor summary does not
            # establish whether either value affects the over-read, so no status is assigned.
            $Modules = $XML.SelectSingleNode(
                "//*[local-name()='modules']"
            )

            if ($null -eq $Modules) {
                Add-Finding $ConfigScope "Managed modules setting" `
                    "REVIEW" `
                    "No local modules element. Effective inherited setting is unknown."
            }
            else {
                $RunAll = $Modules.GetAttribute(
                    "runAllManagedModulesForAllRequests"
                )

                if ($RunAll -eq "true" -or $RunAll -eq "false") {
                    Add-Finding $ConfigScope "Managed modules setting" `
                        "INFO" `
                        "runAllManagedModulesForAllRequests=$RunAll. Relevance to the over-read is not established; review against the full write-up."
                }
                else {
                    Add-Finding $ConfigScope "Managed modules setting" `
                        "REVIEW" `
                        "Attribute absent. Effective inherited setting is unknown."
                }
            }

            # requestFiltering: deny "~" in URLs (interim mitigation 2 on the vendor page).
            $DenyTilde = $XML.SelectSingleNode(
                "//*[local-name()='denyUrlSequences']/*[local-name()='add' and @sequence='~']"
            )

            if ($DenyTilde) {
                Add-Finding $ConfigScope "denyUrlSequences '~' rule" `
                    "PARTIAL" `
                    "Rule present. Closes the short-name route to web.config and source files, but not the over-read. Check that alwaysAllowedUrls does not exempt sensitive paths."
            }
            else {
                Add-Finding $ConfigScope "denyUrlSequences '~' rule" `
                    "NOT FOUND" `
                    "No denyUrlSequences entry for '~' in this file. Inherited configuration was not evaluated."
            }
        }
        catch {
            Add-Finding $ConfigScope "Configuration parsing" `
                "ERROR" $_.Exception.Message
        }

        # Short-name alias check for this web.config.
        $ShortOutput = & fsutil file queryshortname "$ConfigPath" 2>&1
        $ShortExit = $LASTEXITCODE
        $ShortText = $ShortOutput -join " "

        if ($ShortExit -eq 0 -and $ShortText -match "~") {
            Add-Finding $ConfigScope "8.3 short-name alias" `
                "WARNING" `
                "Short-name alias appears to exist. Alias itself is not recorded."
        }
        elseif ($ShortExit -eq 0) {
            Add-Finding $ConfigScope "8.3 short-name alias" `
                "REVIEW" `
                "No recognizable alias found in fsutil output: $ShortText"
        }
        else {
            Add-Finding $ConfigScope "8.3 short-name alias" `
                "REVIEW" `
                "Could not verify alias: $ShortText"
        }
    }
}

# --------------------------------------------------
# 6. IIS log evidence (read-only)
# --------------------------------------------------

$UniqueLogRoots = @($LogRoots | Sort-Object -Unique)
$Evidence = Get-ShortNameLogEvidence -Roots $UniqueLogRoots -Days $LogDays

if ($Evidence.Files -eq 0) {
    Add-Finding "IIS LOGS" "Short-name request pattern" "REVIEW" `
        "No W3C logs from the last $LogDays day(s) found in: $($UniqueLogRoots -join '; '). Confirm logging is enabled."
}
elseif ($Evidence.Overlap.Count -gt 0) {
    Add-Finding "IIS LOGS" "Short-name request pattern" "WARNING" `
        "$($Evidence.Overlap.Count) client IP(s) received 404 on short-name paths and 206 responses. Examples: $($Evidence.Samples -join ' | '). Treat as a lead to investigate, not proof; 206 alone is normal for range requests."
}
elseif ($Evidence.Short404Ip.Count -gt 0) {
    Add-Finding "IIS LOGS" "Short-name request pattern" "REVIEW" `
        "404 on short-name paths from $($Evidence.Short404Ip.Count) IP(s), no matching 206. The vendor page says these alone are inconclusive; enumeration scanners produce them."
}
else {
    Add-Finding "IIS LOGS" "Short-name request pattern" "NOT FOUND" `
        "No short-name 404s or matching 206 responses in $($Evidence.Files) log file(s) from the last $LogDays day(s)."
}

# --------------------------------------------------
# 7. Optional live HTTP/2 probe (opt-in via -ProbeUrls)

if ($Evidence.Skipped -gt 0) {
    Add-Finding "IIS LOGS" "Unreadable log files" "REVIEW" `
        "$($Evidence.Skipped) log file(s) could not be read (locked or access denied). Those days were not checked."
}
# --------------------------------------------------

foreach ($Url in $ProbeUrls) {
    if ($Url -notmatch '^https?://') {
        Add-Finding "LIVE PROBE" $Url "ERROR" "Not an http(s) URL. Skipped."
        continue
    }

    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
        Add-Finding "LIVE PROBE" $Url "ERROR" "curl.exe not found. Skipped."
        continue
    }

    $Ver = & curl.exe --http2 -s -o NUL -w "%{http_version}" --max-time 15 $Url 2>&1
    $VerText = ($Ver -join "").Trim()

    if ($VerText -eq "2") {
        Add-Finding "LIVE PROBE" $Url "ENABLED" `
            "Negotiated HTTP/2. If a CDN answered, this reflects the CDN, not the origin. HTTP/3 is not tested."
    }
    elseif ($VerText -match '^\d') {
        Add-Finding "LIVE PROBE" $Url "NOT NEGOTIATED" `
            "Server did not negotiate HTTP/2 (reported version $VerText). Consistent with the mitigation, but CDN and origin may differ. HTTP/3 is not tested."
    }
    else {
        Add-Finding "LIVE PROBE" $Url "ERROR" "Probe failed: $VerText"
    }
}

# --------------------------------------------------
# 8. Summary, verdict and reports
# --------------------------------------------------

Write-Host "`n=== AUDIT RESULTS ===" -ForegroundColor Cyan

$Findings |
    Format-Table Scope, Check, Status, Details -Wrap -AutoSize

Write-Host "`n=== SUMMARY ===" -ForegroundColor Cyan

$Findings |
    Group-Object Status |
    Sort-Object Name |
    ForEach-Object {
        Write-Host ("{0,-18} {1}" -f $_.Name, $_.Count)
    }

Write-Host "`n=== VERDICT ===" -ForegroundColor Cyan

if ($PatchStatus -eq "PATCHED") {
    Write-Host "Patched: the fixed update is installed on this host." -ForegroundColor Green
}
elseif ($PatchStatus -eq "NOT PATCHED" -and $H2Status -eq "MITIGATED") {
    Write-Host "Not patched, but HTTP/2 and HTTP/3 are disabled (interim mitigation)." -ForegroundColor Yellow
}
elseif ($PatchStatus -eq "NOT PATCHED") {
    Write-Host "VULNERABLE: not patched and no interim mitigation found." -ForegroundColor Red
}
else {
    Write-Host "Patch status unknown: verify this OS build against Microsoft guidance." -ForegroundColor Yellow
}

if (@($Findings | Where-Object { $_.Status -eq "WARNING" }).Count -gt 0) {
    Write-Host "WARNING items need investigation. If there is evidence of exploitation, rotate the machineKey, change connection-string passwords, and check for web shells and suspicious worker processes (see the vendor page's post-exposure steps)." -ForegroundColor Yellow
}

Write-Host "`n=== CONNECTION CHECK ===" -ForegroundColor Cyan

if ($Evidence.Files -eq 0) {
    Write-Host "NOT CLEAR: no IIS logs found in the last $LogDays day(s), so connections could not be checked." -ForegroundColor Yellow
}
elseif ($Evidence.Overlap.Count -gt 0) {
    Write-Host "SUSPICIOUS: $($Evidence.Overlap.Count) client IP(s) match the iis2bleed request pattern (404 on short-name paths, then 206 responses)." -ForegroundColor Red
    foreach ($Ip in $Evidence.Overlap) {
        Write-Host "  - $Ip" -ForegroundColor Red
    }
    Write-Host "  Investigate these IPs now. If exploitation is confirmed, rotate the machineKey and connection-string passwords." -ForegroundColor Red
}
elseif ($Evidence.Short404Ip.Count -gt 0) {
    Write-Host "REVIEW: 404s on short-name paths from $($Evidence.Short404Ip.Count) IP(s), with no matching 206s. Often scanner noise, but check these IPs:" -ForegroundColor Yellow
    foreach ($Ip in $Evidence.Short404Ip) {
        Write-Host "  - $Ip" -ForegroundColor Yellow
    }
}
else {
    Write-Host "CLEAR: no connections matching the iis2bleed pattern in $($Evidence.Files) log file(s) from the last $LogDays day(s)." -ForegroundColor Green
}

Write-Host "Connection result covers IIS log evidence only. It does not check the wire or the live server; see the results table above." -ForegroundColor DarkGray

$CsvPath = Join-Path $OutputDirectory "IIS2Bleed-$Timestamp.csv"
$JsonPath = Join-Path $OutputDirectory "IIS2Bleed-$Timestamp.json"

$Findings | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
$Findings | ConvertTo-Json -Depth 5 |
    Set-Content -Path $JsonPath -Encoding UTF8

Write-Host "`nReports generated:" -ForegroundColor Green
Write-Host $CsvPath
Write-Host $JsonPath

Write-Host "`nAudit completed. No server configuration was modified."
