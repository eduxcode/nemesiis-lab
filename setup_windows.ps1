<#
.SYNOPSIS
    Prepara um Windows 11 (ou Server) como alvo do lab NemesIIS / CVE-2026-142748.

.DESCRIPTION
    - Instala IIS + ASP.NET Framework 4.x (recursos necessarios)
    - Sobe o Default Web Site e libera a porta 80 no firewall
    - Cria o carrier .aspx do lab em C:\poc\carrier.aspx
    - Mostra o IP da VM
    - Enumera o diretorio WinSxS real (aspnet_webadmin)
    - Mostra a versao de System.Web.dll e diz se o patch de 2026-12-08 esta instalado
    - Mostra os comandos exatos para rodar o PoC

    Execute em um PowerShell ABERTO COMO ADMINISTRADOR, dentro da VM Windows.
    Use somente em ambiente de laboratorio isolado.

.NOTES
    CVE-2026-142748 / NemesIIS. Patch: atualizacoes .NET Framework de 2026-12-08.
#>

#Requires -RunAsAdministrator

$ErrorActionPreference = "Stop"

function Write-Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }
function Write-Ok($text)   { Write-Host "[+] $text" -ForegroundColor Green }
function Write-Warn($text) { Write-Host "[!] $text" -ForegroundColor Yellow }
function Write-Bad($text)  { Write-Host "[-] $text" -ForegroundColor Red }

Write-Host @"
============================================================
 NemesIIS / CVE-2026-142748 - setup do alvo Windows
 Laboratorio autorizado. Nao exponha esta VM na Internet.
============================================================
"@ -ForegroundColor Magenta

# ---------------------------------------------------------------------------
# 1. Instalar IIS + ASP.NET Framework 4.x
# ---------------------------------------------------------------------------
Write-Step "Instalando IIS + ASP.NET 4.x"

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
            Write-Host "    habilitando $f ..."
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
Write-Ok "Recursos de IIS/ASP.NET instalados (pode ser necessario reiniciar no fim)."

# ---------------------------------------------------------------------------
# 2. Servico, site e firewall
# ---------------------------------------------------------------------------
Write-Step "Subindo W3SVC e Default Web Site"
try {
    Set-Service -Name W3SVC -StartupType Automatic -ErrorAction Stop
    Start-Service -Name W3SVC -ErrorAction Stop
    Write-Ok "Servico W3SVC iniciado"
} catch {
    Write-Warn "Nao consegui iniciar o W3SVC agora: $($_.Exception.Message)"
    Write-Warn "Se o Windows pediu reinicio, reinicie e rode o script de novo."
}

Import-Module WebAdministration -ErrorAction SilentlyContinue

try {
    $site = Get-Website -Name "Default Web Site" -ErrorAction Stop
    if ($site.State -ne "Started") { Start-Website -Name "Default Web Site" }
    Write-Ok "Default Web Site: $((Get-Website -Name 'Default Web Site').State)"
} catch {
    Write-Warn "Nao consegui consultar o site pelo modulo WebAdministration: $($_.Exception.Message)"
    $appcmd = Join-Path $env:WINDIR "system32\inetsrv\appcmd.exe"
    if (Test-Path $appcmd) {
        & $appcmd start site "Default Web Site" | Out-Null
        Write-Ok "Tentei iniciar o site via appcmd."
    }
}

$ruleName = "NemesIIS Lab - HTTP 80"
if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP `
        -LocalPort 80 -Action Allow -Profile Any | Out-Null
    Write-Ok "Regra de firewall criada: TCP 80"
} else {
    Write-Ok "Regra de firewall TCP 80 ja existe"
}

# ---------------------------------------------------------------------------
# 3. Teste local
# ---------------------------------------------------------------------------
Write-Step "Teste local do site"
try {
    $r = Invoke-WebRequest -Uri "http://localhost/" -UseBasicParsing -TimeoutSec 10
    Write-Ok "http://localhost/ respondeu HTTP $($r.StatusCode)"
} catch {
    Write-Warn "http://localhost/ falhou: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 3.1 Carrier .aspx do lab (C:\poc\carrier.aspx)
# ---------------------------------------------------------------------------
Write-Step "Criando carrier .aspx do lab (C:\poc\carrier.aspx)"
# No Windows 11 25H2 o default.aspx do WinSxS e um arquivo de texto que depende
# de master pages e recursos globais, entao ele nao compila sozinho. Um .aspx
# minimo fora do webroot reproduz o ponto central da CVE: o ASP.NET compila um
# arquivo alcancado pelo traversal com "..." e usa o caminho injetado no
# #ExternalSource.
$carrierDir = Join-Path $env:SystemDrive "poc"
New-Item -ItemType Directory -Path $carrierDir -Force | Out-Null
$carrier = Join-Path $carrierDir "carrier.aspx"
$carrierText = @(
    '<%@ Page Language="VB" %>',
    '<!DOCTYPE html>',
    '<html><body>NemesIIS carrier</body></html>'
) -join "`r`n"
Set-Content -Path $carrier -Value $carrierText -Encoding ASCII
Write-Ok "Carrier criado: $carrier"
Get-Content $carrier | ForEach-Object { Write-Host "      $_" }

# ---------------------------------------------------------------------------
# 3.2 Configuracao que precisa estar no padrao (vulneravel)
# ---------------------------------------------------------------------------
Write-Step "Configuracao do site padrao"
$rootConfig = Join-Path $env:SystemDrive "inetpub\wwwroot\web.config"
if (Test-Path $rootConfig) {
    Write-Warn "Existe $rootConfig; o site padrao normalmente nao tem esse arquivo."
    $content = Get-Content $rootConfig -Raw
    if ($content -match 'targetFramework\s*=\s*"([^"]+)"') {
        $tf = $Matches[1]
        if ([version]$tf -ge [version]"4.6.2") {
            Write-Bad "targetFramework=$tf desliga o path handling legado -> alvo NAO vulneravel."
        } else {
            Write-Ok "targetFramework=$tf (< 4.6.2) -> path handling legado ativo."
        }
    }
    if ($content -match 'defaultLanguage\s*=\s*"c#"') {
        Write-Bad "defaultLanguage=c#: o carrier WinSxS seria compilado como C# -> o PoC VB nao roda."
    }
} else {
    Write-Ok "Sem C:\inetpub\wwwroot\web.config -> configuracao padrao (path handling legado)."
}

# ---------------------------------------------------------------------------
# 4. IP da VM (use este IP no Kali)
# ---------------------------------------------------------------------------
Write-Step "IP desta VM"
$ips = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
    Sort-Object InterfaceAlias
$ips | Format-Table InterfaceAlias, IPAddress -AutoSize
Write-Host "    No Kali, teste com:  curl -I http://<IP-da-VM>/" -ForegroundColor Yellow

# ---------------------------------------------------------------------------
# 5. WinSxS: variante stock do writeup (--stock)
# ---------------------------------------------------------------------------
Write-Step "Enumerando WinSxS (aspnet_webadmin)"
$winsxsRoot = Join-Path $env:WINDIR "WinSxS"
$allDirs = Get-ChildItem -Path $winsxsRoot -Directory -Filter "*aspnet_webadmin*" -ErrorAction SilentlyContinue

# So os diretorios BASE (amd64/x86/arm64_netfx4-aspnet_webadmin_b03f5...) contem
# o default.aspx. Os outros (appcfg_res, code, help, images...) sao subcomponentes.
$baseDirs = $allDirs | Where-Object {
    $_.Name -match '^(amd64|x86|arm64)_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_' -and
    (Test-Path (Join-Path $_.FullName "default.aspx"))
}

if (-not $baseDirs) {
    Write-Bad "Nenhum diretorio BASE *aspnet_webadmin* com default.aspx encontrado."
    Write-Host "    Instale o recurso ASP.NET 4.x e confirme que o .NET Framework 4.8/4.8.1 esta presente."
} else {
    Write-Ok "Encontrados $($baseDirs.Count) diretorio(s) base com default.aspx:"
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
    if (-not $vmIp) { $vmIp = "<IP-da-VM>" }
    Write-Host "`n    Use no Kali:" -ForegroundColor Yellow
    Write-Host "    python3 nemesiis.py --target http://$vmIp --check" -ForegroundColor Yellow
    Write-Host "    python3 nemesiis.py --target http://$vmIp --cmd whoami" -ForegroundColor Yellow
    Write-Host "    (variante stock: --stock --winsxs $($preferred.Name))" -ForegroundColor DarkGray
}

# ---------------------------------------------------------------------------
# 6. Versao de System.Web.dll x patch de 2026-12-08
# ---------------------------------------------------------------------------
Write-Step "Versao do .NET Framework / System.Web.dll"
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
        # FileVersion pode vir como "4.8.9344.0 built by: NET481REL1LAST_25H2_B"
        $cleanVersion = ($foundVersion -split '\s+')[0]
        $v = [version]$cleanVersion
        # Builds corrigidas: 4.8.1 -> 4.8.9366.0 | 4.8 -> 4.8.4813.0 | 4.7 -> 4.7.4152.0
        if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { $fixed = [version]"4.8.9366.0"; $line = "4.8.1" }
        elseif ($v.Major -eq 4 -and $v.Minor -eq 8)             { $fixed = [version]"4.8.4813.0"; $line = "4.8" }
        elseif ($v.Major -eq 4 -and $v.Minor -eq 7)             { $fixed = [version]"4.7.4152.0"; $line = "4.7" }
        else                                                    { $fixed = $null; $line = "desconhecida" }

        if ($fixed) {
            if ($v -ge $fixed) {
                Write-Bad "System.Web.dll $cleanVersion >= $fixed ($line): patch de 2026-12-08 INSTALADO."
                Write-Host "    Use um snapshot anterior ao patch para reproduzir o estado vulneravel." -ForegroundColor Yellow
            } else {
                Write-Ok "System.Web.dll $cleanVersion < $fixed ($line): ANTES do patch -> alvo vulneravel."
            }
        }
    } catch {
        Write-Warn "Nao consegui comparar a versao '$foundVersion'."
    }
}

Write-Step "Atualizacoes recentes (confira se a de dezembro/2026 entrou)"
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

Write-Host "`nSetup concluido." -ForegroundColor Magenta
Write-Host "Se o Windows pedir reinicio, reinicie e rode este script de novo para ver o resumo." -ForegroundColor Magenta
