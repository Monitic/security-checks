<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) ve iis2bleed (CVE-2026-145705) hizli kontrol betigi. Monitic.

.DESCRIPTION
  SADECE OKUR. Hicbir dosyayi, servisi veya ayari degistirmez. machineKey degerlerini
  yazdirmaz; yalnizca sabit (elle yazilmis) olup olmadigini raporlar.

  Kontroller:
   1. IIS (W3SVC) var mi
   2. .NET Framework System.Web.dll surumu, Aralik 2026 duzeltmeli surumle karsilastirma
   3. IIS loglarinda yayinlanmis istismar desenleri
   4. Bilinen dosya izleri (Windows\Temp, ProgramData)
   5. Site klasorlerinde tarihten sonra degismis .aspx/.ashx/.asmx/.config/.dll dosyalari
   6. Olay gunlukleri: 4663 (tasiyici dosya okuma), 4688 / Sysmon 1 (w3wp alt surecleri),
      7045 (yeni servis), 4720 (yeni hesap)
   7. Bilinen alan adi / IP izleri (DNS onbellegi, acik baglantilar)
   8. web.config / machine.config icinde sabit machineKey var mi

  Kaynak: Huntress, Tenable, Unit42, Searchlight Cyber yayinlari (8-10 Aralik 2026).
  Temiz sonuc garanti degildir: bellekte calisan implant diske iz birakmaz.

.PARAMETER Since
  Bu tarihten sonraki iz ve degisikliklere bakilir. Varsayilan: 2026-12-01.

.PARAMETER OutFile
  Istege bagli. Bulgulari JSON olarak bu dosyaya yazar.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\NemesIIS-Kontrol.ps1
  powershell -ExecutionPolicy Bypass -File .\NemesIIS-Kontrol.ps1 -Since 2026-11-25 -OutFile C:\temp\nemesiis.json
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-01',
    [string]$OutFile
)

$ErrorActionPreference = 'Continue'
$Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding([string]$Level, [string]$Area, [string]$Text) {
    # Level: KRITIK | UYARI | BILGI | TAMAM
    $Findings.Add([pscustomobject]@{ Level = $Level; Area = $Area; Text = $Text })
    $color = @{ KRITIK = 'Red'; UYARI = 'Yellow'; BILGI = 'Gray'; TAMAM = 'Green' }[$Level]
    Write-Host ("[{0,-6}] {1,-12} {2}" -f $Level, $Area, $Text) -ForegroundColor $color
}

function Get-NumVersion([string]$s) {
    if ($s -match '(\d+)\.(\d+)\.(\d+)\.(\d+)') { return [version]$Matches[0] }
    return $null
}

# Tenable'in yayinladigi duzeltmeli surumler. Donus: TAMAM | EKSIK | DOGRULA
function Test-NetFxPatched([version]$v) {
    if ($v.Major -eq 2) {
        # 3.5: isletim sistemine gore .8990 / .9077 / .9192
        if ($v.Revision -lt 8990) { return 'EKSIK' }
        if ($v.Revision -lt 9192) { return 'DOGRULA' }
        return 'TAMAM'
    }
    if ($v.Major -eq 4 -and $v.Minor -eq 7) {
        if ($v -lt [version]'4.7.4152.0') { return 'EKSIK' } else { return 'TAMAM' }
    }
    if ($v.Major -eq 4 -and $v.Minor -eq 8) {
        if ($v.Build -lt 9000) {          # 4.8
            if ($v -lt [version]'4.8.4813.0') { return 'EKSIK' } else { return 'TAMAM' }
        }
        if ($v.Build -lt 10000) {         # 4.8.1
            if ($v -lt [version]'4.8.9366.0') { return 'EKSIK' } else { return 'TAMAM' }
        }
        if ($v -lt [version]'4.8.10011.0') { return 'EKSIK' } else { return 'TAMAM' }  # 4.8.1, Win11 26H2
    }
    return 'DOGRULA'
}

# Surum karsilastirmasinin kendi testi
foreach ($t in @(
    @('4.8.4700.0','EKSIK'), @('4.8.4813.0','TAMAM'), @('4.8.9300.0','EKSIK'),
    @('4.8.9366.0','TAMAM'), @('4.8.10000.0','EKSIK'), @('4.8.10011.0','TAMAM'),
    @('4.7.4100.0','EKSIK'), @('2.0.50727.8800','EKSIK'), @('2.0.50727.9192','TAMAM'))) {
    if ((Test-NetFxPatched ([version]$t[0])) -ne $t[1]) { throw "Ic test hatasi: $($t[0])" }
}

Write-Host ""
Write-Host "NemesIIS kontrol (CVE-2026-142748 / CVE-2026-145705) - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -ForegroundColor Cyan
Write-Host "Inceleme baslangici: $($Since.ToString('yyyy-MM-dd'))   (salt okuma, hicbir sey degistirilmez)" -ForegroundColor Cyan
Write-Host ""

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Add-Finding 'UYARI' 'Yetki' 'Yonetici olarak calistirilmadi; log ve olay kontrolleri eksik kalabilir.' }

# 1. IIS -----------------------------------------------------------------------------------
$w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$ahc = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
if (-not $w3svc) {
    Add-Finding 'TAMAM' 'IIS' 'IIS (W3SVC) kurulu degil. Bu sunucu NemesIIS icin hedef degil.'
} else {
    Add-Finding 'BILGI' 'IIS' "W3SVC durumu: $($w3svc.Status), baslangic: $($w3svc.StartType)"
}

# 2. .NET Framework surumu -------------------------------------------------------------------
$netfxPaths = @(
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll",
    "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
)
$seen = @{}
foreach ($p in $netfxPaths) {
    if (-not (Test-Path $p)) { continue }
    $v = Get-NumVersion (Get-Item $p).VersionInfo.FileVersion
    if (-not $v -or $seen[$v.ToString()]) { continue }
    $seen[$v.ToString()] = $true
    $sev = if ($w3svc) { 'KRITIK' } else { 'UYARI' }
    switch (Test-NetFxPatched $v) {
        'EKSIK'   { Add-Finding $sev    '.NET yama' "System.Web $v : Aralik 2026 .NET Framework guvenlik guncellemesi eksik gorunuyor." }
        'TAMAM'   { Add-Finding 'TAMAM' '.NET yama' "System.Web $v : duzeltmeli surum veya daha yenisi." }
        'DOGRULA' { Add-Finding 'UYARI' '.NET yama' "System.Web $v : surum isletim sistemine gore degisiyor, MSRC sayfasindan dogrulayin." }
    }
}
$recentKb = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge [datetime]'2026-12-08' }
if ($recentKb) {
    Add-Finding 'BILGI' 'Guncelleme' ("8 Aralik sonrasi kurulan guncellemeler: " + (($recentKb | ForEach-Object { $_.HotFixID }) -join ', '))
} else {
    Add-Finding 'UYARI' 'Guncelleme' '8 Aralik 2026 sonrasi kurulmus guncelleme gorunmuyor (iis2bleed icin aylik toplu guncelleme de gerekli).'
}
if ($w3svc) {
    $lastBoot = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).LastBootUpTime
    if ($lastBoot -and $lastBoot -lt [datetime]'2026-12-08') {
        Add-Finding 'UYARI' 'Yeniden bas.' "Son acilis $($lastBoot.ToString('yyyy-MM-dd')). Guncellemeler yeniden baslatmadan etkin olmaz."
    }
}

# IIS yapilandirmasi: log klasorleri ve site fiziksel yollari ---------------------------------
$logDirs = New-Object System.Collections.Generic.List[string]
$webRoots = New-Object System.Collections.Generic.List[string]
if (Test-Path $ahc) {
    try {
        [xml]$cfg = Get-Content $ahc -Raw
        foreach ($n in $cfg.SelectNodes('//logFile[@directory]')) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($n.directory)) }
        foreach ($n in $cfg.SelectNodes('//virtualDirectory[@physicalPath]')) { $webRoots.Add([Environment]::ExpandEnvironmentVariables($n.physicalPath)) }
    } catch { Add-Finding 'UYARI' 'IIS config' "applicationHost.config okunamadi: $($_.Exception.Message)" }
}
$logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
$logDirs = @($logDirs | Where-Object { Test-Path $_ } | Sort-Object -Unique)
$webRoots = @($webRoots | Where-Object { Test-Path $_ } | Sort-Object -Unique)

# 3. IIS loglari --------------------------------------------------------------------------------
$logPatterns = @(
    'aspnet_webadmin_b03f5f7f11d50a3a',
    '(/\.\.\.){7,8}/Windows/WinSxS/',
    '/:",1\)',
    'Shared[+\s]Sub[+\s]New'
)
$logHits = 0
foreach ($d in $logDirs) {
    $files = Get-ChildItem -Path $d -Recurse -File -Include *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since }
    foreach ($f in $files) {
        $m = Select-String -Path $f.FullName -Pattern $logPatterns -ErrorAction SilentlyContinue | Select-Object -First 5
        foreach ($hit in $m) {
            $logHits++
            $line = $hit.Line; if ($line.Length -gt 220) { $line = $line.Substring(0,220) + '...' }
            Add-Finding 'KRITIK' 'IIS log' "$($f.FullName):$($hit.LineNumber)  $line"
        }
    }
}
if ($w3svc) {
    if ($logDirs.Count -eq 0) { Add-Finding 'UYARI' 'IIS log' 'IIS log klasoru yok veya bos; IIS log kaydi kapali olabilir. Loglarda iz aranamadi.' }
    elseif ($logHits -eq 0) { Add-Finding 'TAMAM' 'IIS log' "Bilinen istismar deseni bulunmadi ($($logDirs -join '; '))." }
}

# 4. Dosya izleri -----------------------------------------------------------------------------------
$tmp = Join-Path $env:windir 'Temp'
$fileIocs = @()
$fileIocs += Get-ChildItem $tmp -File -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -match '^o_[a-z0-9]{6}\.txt$' -or
    $_.Name -match '^KB\d+\.tmp$' -or
    @('svchost.exe','gp.exe','netsvc.exe') -contains $_.Name.ToLower()
}
$fileIocs += Get-ChildItem "$env:ProgramData" -Filter 'netsvc*' -Force -ErrorAction SilentlyContinue
$fileIocs = @($fileIocs | Where-Object { $_ })
foreach ($f in $fileIocs) {
    Add-Finding 'KRITIK' 'Dosya izi' "$($f.FullName)  (degisim: $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))"
}
if ($fileIocs.Count -eq 0) { Add-Finding 'TAMAM' 'Dosya izi' 'Windows\Temp ve ProgramData altinda bilinen iz yok.' }

# 5. Site klasoru degisiklikleri -------------------------------------------------------------------
$webExt = @('.aspx','.ashx','.asmx','.asp','.config','.dll')
foreach ($r in $webRoots) {
    $changed = @(Get-ChildItem $r -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $webExt -contains $_.Extension.ToLower() -and ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since) })
    foreach ($f in ($changed | Select-Object -First 25)) {
        Add-Finding 'UYARI' 'Site dosya' "$($f.FullName)  (olusturma $($f.CreationTime.ToString('yyyy-MM-dd')), degisim $($f.LastWriteTime.ToString('yyyy-MM-dd')))"
    }
    if ($changed.Count -gt 25) { Add-Finding 'UYARI' 'Site dosya' "$r : $($changed.Count) degisen dosya var, ilk 25'i listelendi." }
}
if ($w3svc -and $webRoots.Count) { Add-Finding 'BILGI' 'Site dosya' "Taranan site klasorleri: $($webRoots -join '; ')" }

# 6. Olay gunlukleri ---------------------------------------------------------------------------------
$ms = [int64]((Get-Date) - $Since).TotalMilliseconds
function Get-Ev([string]$log, [string]$ids) {
    $xp = "*[System[($ids) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
    try { @(Get-WinEvent -LogName $log -FilterXPath $xp -ErrorAction Stop) } catch { @() }
}
function Get-EvData($e, [string]$name) {
    (([xml]$e.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq $name }).'#text'
}
if ($w3svc) {
    $children = 'vbc\.exe|cmd\.exe|powershell\.exe|pwsh\.exe|csc\.exe|whoami\.exe|certutil\.exe'
    $e4663 = @(Get-Ev 'Security' 'EventID=4663' | Where-Object { $_.Message -match 'aspnet_webadmin' -and $_.Message -match 'w3wp' })
    foreach ($e in ($e4663 | Select-Object -First 10)) { Add-Finding 'KRITIK' 'Olay 4663' "$($e.TimeCreated): w3wp.exe WinSxS aspnet_webadmin tasiyici dosyasini okudu." }

    $e4688 = @(Get-Ev 'Security' 'EventID=4688' | Where-Object { (Get-EvData $_ 'ParentProcessName') -match 'w3wp\.exe' -and (Get-EvData $_ 'NewProcessName') -match $children })
    foreach ($e in ($e4688 | Select-Object -First 10)) { Add-Finding 'KRITIK' 'Olay 4688' "$($e.TimeCreated): w3wp.exe alt sureci $(Get-EvData $e 'NewProcessName')" }

    $sys1 = @(Get-Ev 'Microsoft-Windows-Sysmon/Operational' 'EventID=1' | Where-Object { (Get-EvData $_ 'ParentImage') -match 'w3wp\.exe' -and (Get-EvData $_ 'Image') -match $children })
    foreach ($e in ($sys1 | Select-Object -First 10)) { Add-Finding 'KRITIK' 'Sysmon 1' "$($e.TimeCreated): w3wp.exe alt sureci $(Get-EvData $e 'Image')" }

    if (($e4663.Count + $e4688.Count + $sys1.Count) -eq 0) {
        Add-Finding 'BILGI' 'Olaylar' 'w3wp kaynakli supheli olay yok. Not: 4663/4688 denetimi varsayilan olarak kapalidir; bos sonuc tek basina temiz demek degildir.'
    }
}
if ($w3svc) {
    # WindowsApps altindaki imzali magaza uygulamalari gurultu yapar, disarida birakilir
    foreach ($e in (Get-Ev 'System' 'EventID=7045' | Where-Object { (Get-EvData $_ 'ImagePath') -notmatch '\\WindowsApps\\' } | Select-Object -First 15)) {
        Add-Finding 'BILGI' 'Yeni servis' "$($e.TimeCreated): $(Get-EvData $e 'ServiceName') -> $(Get-EvData $e 'ImagePath')"
    }
    foreach ($e in (Get-Ev 'Security' 'EventID=4720' | Select-Object -First 15)) {
        Add-Finding 'UYARI' 'Yeni hesap' "$($e.TimeCreated): $(Get-EvData $e 'TargetUserName')"
    }
}

# 7. Ag izleri ------------------------------------------------------------------------------------------
$badDomains = 'kaquanhao\.oss-cn-hongkong\.aliyuncs\.com|45-39-198-18\.sslip\.io|f1push-eino\.workers\.dev'
$dns = @(); $conn = @()
try { $dns = @(Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Entry -match $badDomains }) }
catch { Add-Finding 'UYARI' 'DNS izi' "DNS onbellegi okunamadi: $($_.Exception.Message)" }
foreach ($d in $dns) { Add-Finding 'KRITIK' 'DNS izi' "DNS onbelleginde: $($d.Entry)" }
try { $conn = @(Get-NetTCPConnection -RemoteAddress '104.243.43.115' -ErrorAction Stop) } catch { }  # baglanti yoksa hata verir
foreach ($c in $conn) { Add-Finding 'KRITIK' 'Baglanti' "104.243.43.115:$($c.RemotePort) ile acik baglanti (PID $($c.OwningProcess))" }
if (($dns.Count + $conn.Count) -eq 0) { Add-Finding 'TAMAM' 'Ag izi' 'Bilinen alan adi ve IP izine rastlanmadi.' }

# 8. machineKey -------------------------------------------------------------------------------------------
$cfgFiles = @()
foreach ($r in $webRoots) { $cfgFiles += Get-ChildItem $r -Recurse -Filter web.config -File -ErrorAction SilentlyContinue }
$cfgFiles += Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v*\Config\*.config" -ErrorAction SilentlyContinue | Where-Object { @('machine.config','web.config') -contains $_.Name }
foreach ($f in ($cfgFiles | Where-Object { $_ })) {
    $raw = Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue
    if ($raw -match '<machineKey[^>]*validationKey\s*=\s*"(?!AutoGenerate)[0-9A-Fa-f]{16,}') {
        Add-Finding 'UYARI' 'machineKey' "$($f.FullName): sabit machineKey tanimli. Iz bulunduysa veya yama gecikti ise yenileyin."
    }
}
if ($w3svc) { Add-Finding 'BILGI' 'machineKey' 'Otomatik uretilen anahtarlar da bellekten calinabilir. Supheli sunucuda anahtarlari ve uygulama havuzu kimlik bilgilerini yenileyin.' }

# Ozet ----------------------------------------------------------------------------------------------------
Write-Host ""
$k = @($Findings | Where-Object { $_.Level -eq 'KRITIK' }).Count
$u = @($Findings | Where-Object { $_.Level -eq 'UYARI' }).Count
$iz = @($Findings | Where-Object { $_.Level -eq 'KRITIK' -and $_.Area -ne '.NET yama' }).Count
if ($iz) { Write-Host "SONUC: $iz saldiri izi, $k kritik, $u uyari. Sunucuyu agdan ayirmayi, loglari saklamayi ve machineKey yenilemeyi degerlendirin." -ForegroundColor Red }
elseif ($k) { Write-Host "SONUC: saldiri izi bulunmadi ama yama eksik ($u uyari). Aralik .NET Framework ve aylik toplu guncellemeyi kurup sunucuyu yeniden baslatin." -ForegroundColor Red }
elseif ($u) { Write-Host "SONUC: kritik bulgu yok, $u uyari. Uyarilari inceleyin." -ForegroundColor Yellow }
else { Write-Host "SONUC: bilinen iz bulunmadi." -ForegroundColor Green }

if ($OutFile) {
    [pscustomobject]@{ Computer = $env:COMPUTERNAME; Time = (Get-Date).ToString('s'); Since = $Since.ToString('yyyy-MM-dd'); Findings = $Findings } |
        ConvertTo-Json -Depth 4 | Out-File -FilePath $OutFile -Encoding utf8
    Write-Host "Bulgular yazildi: $OutFile"
}
