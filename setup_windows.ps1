<#
.SYNOPSIS
    Prepares a Windows 11 (or Server) machine as the NemesIIS / CVE-2026-142748 lab target.

.DESCRIPTION
    - Installs IIS + ASP.NET Framework 4.x (required features)
    - Brings up the Default Web Site and opens port 80 in the firewall
    - Creates the lab .aspx carrier at C:\poc\carrier.aspx
    - Shows the VM IP
    - Enumerates the real WinSxS directory (aspnet_webadmin)
    - Shows the System.Web.dll version and whether the 2026-12-08 patch is installed
    - Shows the exact commands to run the PoC

    Run in a PowerShell OPENED AS ADMINISTRATOR, inside the Windows VM.
    Use only in an isolated lab environment.

.NOTES
    CVE-2026-142748 / NemesIIS. Patch: .NET Framework updates from 2026-12-08.
#>

#Requires -RunAsAdministrator

$ErrorActionPreference = "Stop"

function Write-Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }
function Write-Ok($text)   { Write-Host "[+] $text" -ForegroundColor Green }
function Write-Warn($text) { Write-Host "[!] $text" -ForegroundColor Yellow }
function Write-Bad($text)  { Write-Host "[-] $text" -ForegroundColor Red }

Write-Host @"
============================================================
 NemesIIS / CVE-2026-142748 - Windows target setup
 Authorized lab. Do not expose this VM to the Internet.
============================================================
"@ -ForegroundColor Magenta

# ---------------------------------------------------------------------------
# 1. Install IIS + ASP.NET Framework 4.x
# ---------------------------------------------------------------------------
Write-Step "Installing IIS + ASP.NET 4.x"

$productType = (Get-CimInstance Win32_OperatingSystem).ProductType  # 1 = client, >1 = server

if ($productType -eq 1) {
    # Windows 10/11 (client)
    $features = @(
        "IIS-WebServerRole",
        "IIS-WebServer",
        "IIS-CommonHttpFeatures",
        "IIS-StaticContent",
        "IIS-DefaultDocument",
        "IIS-HttpErrors",
        "IIS-HttpLogging",
        "IIS-RequestFiltering",
        "IIS-HttpCompressionStatic",
        "IIS-ApplicationDevelopment",
        "IIS-ASPNET45",
        "IIS-NetFxExtensibility45",
        "IIS-ISAPIExtensions",
        "IIS-ISAPIFilter",
        "IIS-ManagementConsole",
        "IIS-WebServerManagementTools"
    )
    foreach ($f in $features) {
        $state = (Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction SilentlyContinue).State
        if ($state -ne "Enabled") {
            Write-Host "    enabling $f ..."
            Enable-WindowsOptionalFeature -Online -FeatureName $f -All -NoRestart | Out-Null
        }
    }
} else {
    # Windows Server
    $features = @(
        "Web-Server",
        "Web-Common-Http",
        "Web-Default-Doc",
        "Web-Http-Errors",
        "Web-Static-Content",
        "Web-Http-Logging",
        "Web-Filtering",
        "Web-Asp-Net45",
        "Web-Net-Ext45",
        "Web-ISAPI-Ext",
        "Web-ISAPI-Filter",
        "Web-Mgmt-Console"
    )
    Install-WindowsFeature -Name $features -IncludeManagementTools | Out-Null
}
Write-Ok "IIS/ASP.NET features installed (a reboot may be needed at the end)."

# ---------------------------------------------------------------------------
# 2. Service, site and firewall
# ---------------------------------------------------------------------------
Write-Step "Bringing up W3SVC and Default Web Site"
try {
    Set-Service -Name W3SVC -StartupType Automatic -ErrorAction Stop
    Start-Service -Name W3SVC -ErrorAction Stop
    Write-Ok "W3SVC service started"
} catch {
    Write-Warn "Could not start W3SVC now: $($_.Exception.Message)"
    Write-Warn "If Windows asked for a reboot, reboot and run the script again."
}

Import-Module WebAdministration -ErrorAction SilentlyContinue

try {
    $site = Get-Website -Name "Default Web Site" -ErrorAction Stop
    if ($site.State -ne "Started") { Start-Website -Name "Default Web Site" }
    Write-Ok "Default Web Site: $((Get-Website -Name 'Default Web Site').State)"
} catch {
    Write-Warn "Could not query the site via the WebAdministration module: $($_.Exception.Message)"
    $appcmd = Join-Path $env:WINDIR "system32\inetsrv\appcmd.exe"
    if (Test-Path $appcmd) {
        & $appcmd start site "Default Web Site" | Out-Null
        Write-Ok "Tried to start the site via appcmd."
    }
}

$ruleName = "NemesIIS Lab - HTTP 80"
if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP `
        -LocalPort 80 -Action Allow -Profile Any | Out-Null
    Write-Ok "Firewall rule created: TCP 80"
} else {
    Write-Ok "Firewall rule TCP 80 already exists"
}

# ---------------------------------------------------------------------------
# 3. Teste local
# ---------------------------------------------------------------------------
Write-Step "Local site test"
try {
    $r = Invoke-WebRequest -Uri "http://localhost/" -UseBasicParsing -TimeoutSec 10
    Write-Ok "http://localhost/ answered HTTP $($r.StatusCode)"
} catch {
    Write-Warn "http://localhost/ failed: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 3.1 Carrier .aspx do lab (C:\poc\carrier.aspx)
# ---------------------------------------------------------------------------
Write-Step "Creating the lab .aspx carrier (C:\poc\carrier.aspx)"
# On Windows 11 25H2 the WinSxS default.aspx is a text file that depends on
# master pages and global resources, so it does not compile on its own. A
# minimal .aspx outside the webroot reproduces the core of the CVE: ASP.NET
# compiles a file reached by the "..." traversal and uses the path injected
# into #ExternalSource.
$carrierDir = Join-Path $env:SystemDrive "poc"
New-Item -ItemType Directory -Path $carrierDir -Force | Out-Null
$carrier = Join-Path $carrierDir "carrier.aspx"
$carrierText = @(
    '<%@ Page Language="VB" %>',
    '<!DOCTYPE html>',
    '<html><body>NemesIIS carrier</body></html>'
) -join "`r`n"
Set-Content -Path $carrier -Value $carrierText -Encoding ASCII
Write-Ok "Carrier created: $carrier"
Get-Content $carrier | ForEach-Object { Write-Host "      $_" }

# ---------------------------------------------------------------------------
# 3.2 Configuration that must stay at the default (vulnerable)
# ---------------------------------------------------------------------------
Write-Step "Default site configuration"
$rootConfig = Join-Path $env:SystemDrive "inetpub\wwwroot\web.config"
if (Test-Path $rootConfig) {
    Write-Warn "$rootConfig exists; the default site usually has no such file."
    $content = Get-Content $rootConfig -Raw
    if ($content -match 'targetFramework\s*=\s*"([^"]+)"') {
        $tf = $Matches[1]
        if ([version]$tf -ge [version]"4.6.2") {
            Write-Bad "targetFramework=$tf turns off legacy path handling -> target NOT vulnerable."
        } else {
            Write-Ok "targetFramework=$tf (< 4.6.2) -> legacy path handling active."
        }
    }
    if ($content -match 'defaultLanguage\s*=\s*"c#"') {
        Write-Bad "defaultLanguage=c#: the WinSxS carrier would compile as C# -> the VB PoC will not run."
    }
} else {
    Write-Ok "No C:\inetpub\wwwroot\web.config -> default configuration (legacy path handling)."
}

# ---------------------------------------------------------------------------
# 4. IP da VM (use este IP no Kali)
# ---------------------------------------------------------------------------
Write-Step "This VM IP"
$ips = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
    Sort-Object InterfaceAlias
$ips | Format-Table InterfaceAlias, IPAddress -AutoSize
Write-Host "    On Kali, test with:  curl -I http://<VM-IP>/" -ForegroundColor Yellow

# ---------------------------------------------------------------------------
# 5. WinSxS: stock writeup variant (--stock)
# ---------------------------------------------------------------------------
Write-Step "Enumerating WinSxS (aspnet_webadmin)"
$winsxsRoot = Join-Path $env:WINDIR "WinSxS"
$allDirs = Get-ChildItem -Path $winsxsRoot -Directory -Filter "*aspnet_webadmin*" -ErrorAction SilentlyContinue

# Only the BASE directories (amd64/x86/arm64_netfx4-aspnet_webadmin_b03f5...)
# contain default.aspx. The others (appcfg_res, code, help, images...) are
# subcomponents.
$baseDirs = $allDirs | Where-Object {
    $_.Name -match '^(amd64|x86|arm64)_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_' -and
    (Test-Path (Join-Path $_.FullName "default.aspx"))
}

if (-not $baseDirs) {
    Write-Bad "No BASE *aspnet_webadmin* directory with default.aspx found."
    Write-Host "    Install the ASP.NET 4.x feature and confirm .NET Framework 4.8/4.8.1 is present."
} else {
    Write-Ok "Found $($baseDirs.Count) base directory(ies) with default.aspx:"
    $baseDirs.Name | ForEach-Object { Write-Host "    $_" }

    $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
        "AMD64" { "amd64" }
        "ARM64" { "arm64" }
        default  { "x86" }
    }
    $preferred = $baseDirs | Where-Object { $_.Name -like "${arch}_*" } |
        Sort-Object Name -Descending | Select-Object -First 1
    if (-not $preferred) {
        $preferred = $baseDirs | Sort-Object Name -Descending | Select-Object -First 1
    }

    $vmIp = ($ips | Select-Object -First 1).IPAddress
    if (-not $vmIp) { $vmIp = "<VM-IP>" }
    Write-Host "`n    Use on Kali:" -ForegroundColor Yellow
    Write-Host "    python3 nemesiis.py --target http://$vmIp --check" -ForegroundColor Yellow
    Write-Host "    python3 nemesiis.py --target http://$vmIp --cmd whoami" -ForegroundColor Yellow
    Write-Host "    (stock variant: --stock --winsxs $($preferred.Name))" -ForegroundColor DarkGray
}

# ---------------------------------------------------------------------------
# 6. System.Web.dll version vs the 2026-12-08 patch
# ---------------------------------------------------------------------------
Write-Step ".NET Framework / System.Web.dll version"
$dllPaths = @(
    (Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"),
    (Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\System.Web.dll")
)
$foundVersion = $null
foreach ($p in $dllPaths) {
    if (Test-Path $p) {
        $vi = (Get-Item $p).VersionInfo
        Write-Host ("    {0}`n      FileVersion   : {1}`n      ProductVersion: {2}" -f $p, $vi.FileVersion, $vi.ProductVersion)
        if (-not $foundVersion) { $foundVersion = $vi.FileVersion }
    }
}

if ($foundVersion) {
    try {
        # FileVersion may come as "4.8.9344.0 built by: NET481REL1LAST_25H2_B"
        $cleanVersion = ($foundVersion -split '\s+')[0]
        $v = [version]$cleanVersion
        # Fixed builds: 4.8.1 -> 4.8.9366.0 | 4.8 -> 4.8.4813.0 | 4.7 -> 4.7.4152.0
        if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { $fixed = [version]"4.8.9366.0"; $line = "4.8.1" }
        elseif ($v.Major -eq 4 -and $v.Minor -eq 8)             { $fixed = [version]"4.8.4813.0"; $line = "4.8" }
        elseif ($v.Major -eq 4 -and $v.Minor -eq 7)             { $fixed = [version]"4.7.4152.0"; $line = "4.7" }
        else                                                    { $fixed = $null; $line = "unknown" }

        if ($fixed) {
            if ($v -ge $fixed) {
                Write-Bad "System.Web.dll $cleanVersion >= $fixed ($line): 2026-12-08 patch INSTALLED."
                Write-Host "    Use a pre-patch snapshot to reproduce the vulnerable state." -ForegroundColor Yellow
            } else {
                Write-Ok "System.Web.dll $cleanVersion < $fixed ($line): BEFORE the patch -> target vulnerable."
            }
        }
    } catch {
        Write-Warn "Could not compare the version '$foundVersion'."
    }
}

Write-Step "Recent updates (check that the December 2026 one is present)"
Get-HotFix | ForEach-Object {
    $installed = $null
    try { $installed = [datetime]$_.InstalledOn } catch { }
    [pscustomobject]@{
        HotFixID    = $_.HotFixID
        InstalledOn = $installed
        Description = $_.Description
    }
} | Sort-Object InstalledOn -Descending | Select-Object -First 6 |
    Format-Table -AutoSize

Write-Host "`nSetup complete." -ForegroundColor Magenta
Write-Host "If Windows asks for a reboot, reboot and run this script again to see the summary." -ForegroundColor Magenta
