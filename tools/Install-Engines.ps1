<#
  Installe les moteurs officiels à côté de VadMull, à lancer en administrateur (l'installateur VadMull le lance lui-même).
  -Telecharger : chaque fichier est téléchargé depuis la publication officielle (GitHub, Sysinternals, registre Ollama)
                 et vérifié par l'empreinte SHA-256 écrite plus bas, avant d'être décompressé.
  Sans -Telecharger : tout vient du dossier Staging (empreintes dans Staging\manifest.txt).
  Chaque programme installé est noté avec son empreinte dans engines.json : VadMull refuse de lancer un programme dont l'empreinte a changé.
  -Modele : modèle de VadMull AI (qwen3.5:9b, 4b, 2b ou 0.8b). -SansIA : pas d'Ollama.
  -AccepteSysmonEula : seulement si l'utilisateur a accepté la licence Sysinternals.
#>
param([switch]$AccepteSysmonEula, [string[]]$Seulement, [string]$Staging = $(if (Test-Path 'D:\VadMull') { 'D:\VadMull\Staging' } else { "$env:ProgramData\VadMull\Staging" }), [string]$Root = $(if (Test-Path 'D:\VadMull') { 'D:\VadMull\Engines' } else { "$env:ProgramData\VadMull\Engines" }), [string]$Models = $(if (Test-Path 'D:\VadMull') { 'D:\VadMull\Models' } else { "$env:ProgramData\VadMull\Models" }), [switch]$SansFreshclam, [switch]$Telecharger, [ValidateSet('qwen3.5:9b', 'qwen3.5:4b', 'qwen3.5:2b', 'qwen3.5:0.8b')][string]$Modele = 'qwen3.5:9b', [switch]$SansIA, [switch]$TelechargerSeulement)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if ($TelechargerSeulement) { $Telecharger = $true }; if ($Seulement) { $Seulement = @($Seulement | ForEach-Object { $_ -split ',' } | Where-Object { $_ }) }
try { if ([Console]::IsOutputRedirected) { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } } catch { }
if (-not $TelechargerSeulement -and -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'À lancer en administrateur.' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'Les moteurs demandent un Windows 64 bits.' }
if ($TelechargerSeulement) { New-Item -ItemType Directory -Force $Staging | Out-Null; $log = Join-Path $Staging 'download.log' } else { New-Item -ItemType Directory -Force $Root, $Models | Out-Null; $log = Join-Path $Root 'install.log' }
function Say($m) { $l = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $m; Write-Host $l; Add-Content -Path $log -Value $l -Encoding UTF8 }
function Sha($p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }
function Now { [long]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) }
$man = [ordered]@{}; $mf = Join-Path $Root 'engines.json'
if (Test-Path $mf) { try { $old = Get-Content $mf -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($p in $old.PSObject.Properties) { $man[$p.Name] = $p.Value } } catch { Say "engines.json illisible, refait" } }
function Note($id, $dir, $version, $rels, $extra) {
  $files = [ordered]@{}; foreach ($r in $rels) { $p = Join-Path $dir $r; if (-not (Test-Path -LiteralPath $p)) { throw "$id : fichier absent après installation : $p" }; $files[$r] = Sha $p }
  $o = [ordered]@{ dir = $dir; version = $version; installed = (Now); files = $files }; if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }
  $script:man[$id] = $o; Save; Say "$id $version noté ($($rels.Count) fichier(s) avec empreinte)"
}
function Save { $j = $script:man | ConvertTo-Json -Depth 6; [IO.File]::WriteAllText($script:mf + '.tmp', $j, (New-Object Text.UTF8Encoding $false)); Move-Item -Force ($script:mf + '.tmp') $script:mf }
function Sig($p, $who) { $s = Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch $who) { throw "Signature invalide pour $p : $($s.Status) $($s.SignerCertificate.Subject)" }; Say "Signature valide : $(Split-Path $p -Leaf) ($($s.SignerCertificate.GetNameInfo('SimpleName', $false)))" }
function Fresh($d) { $t = Join-Path $Root ('_x_' + [IO.Path]::GetRandomFileName()); New-Item -ItemType Directory $t | Out-Null; return $t }
function Unzip($zip, $dest) { & tar.exe -m -xf $zip -C $dest; if ($LASTEXITCODE -ne 0) { throw "Décompression ratée : $zip" } }
function Mirror($from, $to) { & robocopy.exe $from $to /E /NFL /NDL /NJH /NJS /NP /R:2 /W:2 | Out-Null; if ($LASTEXITCODE -ge 8) { throw "Copie ratée : $from -> $to" } }
function Step($name, [scriptblock]$b) { if ($Seulement -and -not ($Seulement | Where-Object { $name -like "$_*" })) { return }; Say "== $name"; try { & $b; $script:ok += $name } catch { Say "ÉCHEC $name : $($_.Exception.Message)"; $script:bad += "$name : $($_.Exception.Message)" } }
$ok = @(); $bad = @()

# ---------------------------------------------------------------- 1. empreintes des téléchargements
# dépôt | version | fichier | SHA-256 | taille. « src-<commit>.zip » = code source du dépôt à ce commit précis.
$Official = @'
Cisco-Talos/clamav|clamav-1.5.5|clamav-1.5.5.win.x64.zip|90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4|225800047
VirusTotal/yara|v4.6.0|yara-4.6.0-2443-win64.zip|5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc|2238893
Yara-Rules/rules|0f93570194a80d2f2032869055808b0ddcdfb360|src-0f93570194a80d2f2032869055808b0ddcdfb360.zip|e8f856b3914044bd07b6053fe7c1976353df038894d2e35a8c965e42affa1f4d|1717904
Neo23x0/signature-base|a09dc48ba4078e10d725169e860ef6a7fa598d79|src-a09dc48ba4078e10d725169e860ef6a7fa598d79.zip|46ec409a4306b7f1ab142d315ac4bd3a0dcbe42b76f116e73c3a1f0e5948dff2|2284553
openprx/prx-sd|v0.2.3|sd-windows-x86_64.exe|0baac7e2a50b5d7809f4a3fbbd5041f66ee50b49d23d9ce79762e115f6e9d130|32921600
rabbitstack/fibratus|v3.1.1|fibratus-3.1.1-amd64.msi|d30003c8b7631d204e5b293965d3bf8e0f0f80f99ca0141f90782e39279b48f2|18190336
olafhartong/sysmon-modular|configs-a45dedb13a43|sysmonconfig.xml|64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e|360048
osquery/osquery|5.24.1|osquery-5.24.1.windows_x86_64.zip|a71d6d3f57b9fb051988c341fd5186c548fcf83bc94f73cc2cc0a83d702391e9|19799491
Velocidex/velociraptor|v0.77.4|velociraptor-v0.77.4-windows-amd64.exe.gz|e90820fc0a129bb76e9990560d8620d4a3b7759a902e473c9887e8bcbe128512|28846714
mandiant/capa|v10.0.0|capa-v10.0.0-windows.zip|8712991044321dbb2a5b0d60f7a5327a50c9c30a295e7ddb5c1088cb17fb59df|36108928
volatilityfoundation/volatility3|v2.28.2|volatility3-win-exes-2.28.2.zip|7ccd2394589bf15d88fb20b242157b93771bce26c0b3aafbba8f2c168a337fa5|43727508
Velocidex/WinPmem|v4.0.rc1|go-winpmem_amd64_1.0-rc2_signed.exe|86691bb4af2c17dd9ec4834c04a99ad51e04f780a07d1b05bc382a5d1892e0c4|5257728
Yamato-Security/hayabusa|v4.5.1|hayabusa-4.5.1-win-x64.zip|fb93b5c3c5b723d51ed1f8893354a1a8df627ced185e86d6c75e644fc9229eac|16443666
ollama/ollama|v0.40.21|ollama-windows-amd64.zip|fa72024c5efea1161a595d09838e045f2a100feb8ab0c01f4d5b3c9d92c64130|1742541101
'@
$pins = @{}; $lines = if ($Telecharger) { $Official -split "`r?`n" } else { Get-Content (Join-Path $Staging 'manifest.txt') }
foreach ($l in $lines) { $a = $l.Split('|'); if ($a.Count -ge 5) { $pins[$a[2]] = @{ repo = $a[0]; tag = $a[1]; sha = $a[3].ToLower(); size = [long]$a[4] } } }
function Url($name) { $p = $pins[$name]; if ($name -like 'src-*.zip') { "https://codeload.github.com/$($p.repo)/zip/$($p.tag)" } else { "https://github.com/$($p.repo)/releases/download/$($p.tag)/$name" } }
function Get-File($url, $out) {
  $part = "$out.part"; & curl.exe -sSL --fail --retry 4 --retry-delay 5 --connect-timeout 30 -C - -A 'VadMull-Setup' -o $part $url
  if ($LASTEXITCODE -ne 0) { & curl.exe -sSL --fail --retry 4 --retry-delay 5 --connect-timeout 30 -A 'VadMull-Setup' -o $part $url }
  if ($LASTEXITCODE -ne 0) { Remove-Item -Force $part -ErrorAction SilentlyContinue; throw "Téléchargement impossible : $url (curl $LASTEXITCODE)" }
  Move-Item -Force $part $out
}
function Fetch($name) {
  $p = $pins[$name]; if (-not $p) { throw "Aucune empreinte notée pour $name" }
  $d = Join-Path $Staging 'dl'; New-Item -ItemType Directory -Force $d | Out-Null; $o = Join-Path $d $name
  if ((Test-Path -LiteralPath $o) -and (Sha $o) -eq $p.sha) { return }
  if (Get-ChildItem -LiteralPath $Staging -Recurse -File -Filter $name | Where-Object { $_.FullName -notmatch '\\_x_' -and (Sha $_.FullName) -eq $p.sha }) { return }
  Say ("Téléchargement : {0} ({1:N0} Mo, {2})" -f $name, ($p.size / 1MB), $p.repo); Get-File (Url $name) $o
  $h = Sha $o; if ($h -ne $p.sha) { Remove-Item -Force $o; throw "Empreinte différente pour $name : $h (attendu $($p.sha)). Fichier effacé, rien n'est installé." }
}
function Pinned($name) {
  if ($Telecharger) { Fetch $name }
  $p = $pins[$name]; if (-not $p) { throw "Aucune empreinte notée pour $name" }
  $f = Get-ChildItem -LiteralPath $Staging -Recurse -File -Filter $name | Where-Object { $_.FullName -notmatch '\\_x_' -and $_.FullName -notmatch '\.part$' } | Where-Object { (Sha $_.FullName) -eq $p.sha } | Sort-Object { $_.FullName.Length } | Select-Object -First 1
  if (-not $f) { throw "Téléchargement absent ou modifié : $name (attendu $($p.sha))" }
  Say "Empreinte vérifiée : $name ($($p.repo) $($p.tag))"; return $f.FullName
}
function Tmp { $t = Join-Path $Staging ('_x_' + [IO.Path]::GetRandomFileName()); New-Item -ItemType Directory $t | Out-Null; return $t }

# Règles YARA : sources des deux dépôts à un commit fixe, compilées ici. Un fichier que YARA refuse est retiré, puis on recommence.
function Build-Yara($yaraZip) {
  $out = Join-Path $Staging 'yara'; New-Item -ItemType Directory -Force $out | Out-Null
  $t = Tmp; Unzip $yaraZip $t; $yc = (Get-ChildItem $t -Recurse -Filter yarac64.exe | Select-Object -First 1).FullName
  $src = @(); foreach ($z in 'src-0f93570194a80d2f2032869055808b0ddcdfb360.zip', 'src-a09dc48ba4078e10d725169e860ef6a7fa598d79.zip') { $s = Tmp; Unzip (Pinned $z) $s; $src += $s }
  $skip = 'inverse|anomal|cloaking|thor_|generic_|_index\.yar$|\\index\.yar|deprecated|mobile|\\utils\\|packers|antidebug|capabilit|crypto|yara_mixed|expl_|vuln_drivers|gen_susp|configured_|keyword|\\cve_rules\\|\\vendor\\'
  $w = Tmp; $n = 0; $orig = @{}
  foreach ($s in $src) { Get-ChildItem $s -Recurse -Include *.yar, *.yara | Where-Object { $_.FullName.Substring($s.Length) -notmatch $skip } | ForEach-Object { $n++; Copy-Item $_.FullName "$w\$n.yar"; $orig["$n"] = $_.FullName.Substring($s.Length + 1) } }
  $files = @(1..$n | ForEach-Object { "$_" }); $ext = @('-d', 'filename=', '-d', 'filepath=', '-d', 'extension=', '-d', 'filetype=', '-d', 'owner=', '-w'); $rc = Join-Path $out 'rules.yarc'
  Push-Location $w; $ErrorActionPreference = 'Continue'
  try { for ($round = 0; $round -lt 40; $round++) {
      $list = foreach ($f in $files) { "n$f`:$f.yar" }; $err = & $yc @ext @list $rc 2>&1 | ForEach-Object { "$_" }; if ($LASTEXITCODE -eq 0) { break }
      $bad = @($err | ForEach-Object { if ($_ -match '(?:^|in )(\d+)\.yar\(\d+\)') { $matches[1] } } | Sort-Object -Unique); if ($bad.Count -eq 0) { throw "yarac a échoué (code $LASTEXITCODE) $($err | Select-Object -First 3)" }
      $files = @($files | Where-Object { $bad -notcontains $_ }) } } finally { $ErrorActionPreference = 'Stop'; Pop-Location }
  if (-not (Test-Path $rc)) { throw 'Règles YARA non compilées' }
  $files | ForEach-Object { "n$_`t" + $orig[$_] } | Set-Content (Join-Path $out 'rules.yarc.files.txt') -Encoding UTF8
  # Règles qui sonnent sur des programmes sains : gardées, mais jamais comptées seules.
  'CAP_HookExKeylogger', 'Cerberus', 'GenerateTLSClientHelloPacket_Test', 'maldoc_find_kernel32_base_method_1', 'maldoc_getEIP_method_1', 'maldoc_indirect_function_call_3', 'PlugX', 'PoetRat_Python', 'powershell', 'ppaction', 'Rooter', 'RooterStrings', 'SharedStrings', 'spyeye', 'Wimmie', 'WimmieStrings', 'with_sqlite' | Set-Content (Join-Path $out 'noisy.txt') -Encoding ASCII
  Say "Règles YARA compilées : $($files.Count) fichiers gardés sur $n"
  foreach ($d in @($t, $w) + $src) { Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue }
}
# PRX-SD : son dossier de données d'origine (règles intégrées), créé par le programme lui-même.
function Init-PrxSd($sd) {
  $data = Join-Path $Staging 'prxsd\data'; if (Test-Path (Join-Path $data 'config.json')) { return }; New-Item -ItemType Directory -Force $data | Out-Null
  $empty = Join-Path $Staging 'vide.txt'; [IO.File]::WriteAllText($empty, '')
  $p = Start-Process -FilePath $sd -ArgumentList "--data-dir `"$data`" info" -NoNewWindow -PassThru -RedirectStandardInput $empty -RedirectStandardOutput (Join-Path $Staging 'prxsd-info.txt')
  for ($i = 0; $i -lt 90 -and -not $p.HasExited; $i++) { Start-Sleep 1; if (Test-Path (Join-Path $data 'config.json')) { Start-Sleep 3; break } }; if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
  if (-not (Test-Path (Join-Path $data 'config.json'))) { throw 'PRX-SD n''a pas créé son dossier de données' }
}
# Sysmon : publié par Microsoft (Sysinternals), vérifié par sa signature Microsoft à l'installation.
function Fetch-Sysmon { $x = Join-Path $Staging 'sysmon\x'; if (Test-Path (Join-Path $x 'Sysmon64.exe')) { return }; New-Item -ItemType Directory -Force $x | Out-Null; $z = Join-Path $Staging 'sysmon\Sysmon.zip'; Say 'Téléchargement : Sysmon (Microsoft Sysinternals)'; Get-File 'https://download.sysinternals.com/files/Sysmon.zip' $z; Unzip $z $x }

if ($TelechargerSeulement) {
  foreach ($k in @($pins.Keys | Sort-Object)) { if ($SansIA -and $k -like 'ollama-*') { continue }; Fetch $k }
  if (-not (Test-Path (Join-Path $Staging 'yara\rules.yarc'))) { Build-Yara (Pinned 'yara-4.6.0-2443-win64.zip') }
  Say 'Téléchargements terminés et vérifiés.'; exit 0
}

# Les dossiers du moteur : seuls SYSTEM et les administrateurs écrivent, les utilisateurs lisent et lancent.
foreach ($d in $Root, $Models) { & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null }
if ($Root -ne 'D:\VadMull\Engines') { try { if (-not (Test-Path 'HKLM:\SOFTWARE\VadMull')) { New-Item -Path 'HKLM:\SOFTWARE\VadMull' | Out-Null }; Set-ItemProperty 'HKLM:\SOFTWARE\VadMull' -Name EnginesDir -Value $Root } catch { Say "Registre protégé par VadMull : EnginesDir non écrit ($($_.Exception.Message))" } }

# ---------------------------------------------------------------- Microsoft Visual C++ (YARA, PRX-SD, capa en ont besoin ; absent d'un Windows neuf)
if (-not (Test-Path (Join-Path $env:windir 'System32\vcruntime140_1.dll'))) { Step 'Microsoft Visual C++' {
  if (-not $Telecharger) { throw 'Microsoft Visual C++ Redistributable absent : installe-le depuis https://aka.ms/vs/17/release/vc_redist.x64.exe' }
  $x = Join-Path $Staging 'dl\vc_redist.x64.exe'; New-Item -ItemType Directory -Force (Split-Path $x) | Out-Null; Say 'Téléchargement : Microsoft Visual C++ Redistributable (Microsoft)'; Get-File 'https://aka.ms/vs/17/release/vc_redist.x64.exe' $x
  Sig $x 'Microsoft Corporation'; $p = Start-Process $x -ArgumentList '/install /quiet /norestart' -Wait -PassThru; if ($p.ExitCode -notin 0, 1638, 3010) { throw "vc_redist code $($p.ExitCode)" }
  if (-not (Test-Path (Join-Path $env:windir 'System32\vcruntime140_1.dll'))) { throw 'Visual C++ toujours absent après installation' }; Say "Visual C++ installé (code $($p.ExitCode))"
} }
# ---------------------------------------------------------------- ClamAV
Step 'ClamAV' {
  $z = Pinned 'clamav-1.5.5.win.x64.zip'; $t = Fresh; Unzip $z $t; $src = Get-ChildItem $t -Directory | Select-Object -First 1
  $d = Join-Path $Root 'clamav'; foreach ($s in 'ClamD', 'FreshClam') { if (Get-Service $s -ErrorAction SilentlyContinue) { Stop-Service $s -Force -ErrorAction SilentlyContinue } }
  Mirror $src.FullName $d; Remove-Item -Recurse -Force $t; New-Item -ItemType Directory -Force (Join-Path $d 'db'), (Join-Path $d 'log') | Out-Null
  $db = Join-Path $d 'db'; $lg = Join-Path $d 'log'
  @"
# VadMull : clamd n'écoute que sur cette machine. VadMull lui envoie le contenu des fichiers (INSTREAM).
TCPSocket 3310
TCPAddr 127.0.0.1
DatabaseDirectory $db
LogFile $lg\clamd.log
LogFileMaxSize 10M
LogRotate yes
LogTime yes
StreamMaxLength 100M
MaxFileSize 100M
MaxScanSize 200M
MaxThreads 4
ConcurrentDatabaseReload no
SelfCheck 3600
DetectPUA yes
HeuristicAlerts yes
AlertBrokenExecutables no
"@ | Set-Content -Encoding ASCII (Join-Path $d 'clamd.conf')
  @"
DatabaseDirectory $db
UpdateLogFile $lg\freshclam.log
LogFileMaxSize 10M
LogRotate yes
LogTime yes
DatabaseMirror database.clamav.net
Checks 12
NotifyClamd $d\clamd.conf
"@ | Set-Content -Encoding ASCII (Join-Path $d 'freshclam.conf')
  if (-not $SansFreshclam) { Say 'freshclam : téléchargement des signatures (quelques minutes)…'
    # Windows neuf : le certificat racine du serveur des signatures n'est téléchargé par Windows qu'au premier accès en HTTPS natif. ClamAV lit le magasin de certificats sans déclencher ce téléchargement.
    & curl.exe -sS -o NUL -I --connect-timeout 30 https://database.clamav.net/main.cvd 2>$null | Out-Null
    for ($try = 1; $try -le 3; $try++) { Push-Location $d; & .\freshclam.exe "--config-file=$d\freshclam.conf" --stdout | Select-Object -Last 6 | ForEach-Object { Say "   $_" }; $c = $LASTEXITCODE; Pop-Location; if ($c -le 1) { break }; Say "freshclam : code $c, nouvel essai dans 30 s"; Start-Sleep 30 }
    if ($c -gt 1) { throw "freshclam a échoué (code $c), voir $lg\freshclam.log" } }
  if (-not (Get-ChildItem $db -Filter '*.c?d')) { throw 'Aucune base de signatures dans db' }
  Push-Location $d
  if (-not (Get-Service ClamD -ErrorAction SilentlyContinue)) { & .\clamd.exe --install-service | Out-Null }
  if (-not (Get-Service FreshClam -ErrorAction SilentlyContinue)) { & .\freshclam.exe --install-service | Out-Null }
  Pop-Location
  foreach ($s in 'ClamD', 'FreshClam') { if (-not (Get-Service $s -ErrorAction SilentlyContinue)) { throw "Service $s non créé" }; & sc.exe config $s start= delayed-auto | Out-Null; & sc.exe failure $s reset= 86400 actions= restart/60000/restart/60000/restart/300000 | Out-Null; Start-Service $s }
  $v = (& (Join-Path $d 'clamd.exe') --version) -join ' '
  Note 'clamav' $d ($v -replace '^ClamAV\s+([\d\.]+).*', '$1') @('clamd.exe', 'freshclam.exe', 'libclamav.dll') @{}
}

# ---------------------------------------------------------------- YARA + règles
Step 'YARA' {
  $z = Pinned 'yara-4.6.0-2443-win64.zip'; if (-not (Test-Path (Join-Path $Staging 'yara\rules.yarc'))) { Build-Yara $z }
  $d = Join-Path $Root 'yara'; New-Item -ItemType Directory -Force $d | Out-Null; $t = Fresh; Unzip $z $t
  foreach ($e in 'yara64.exe', 'yarac64.exe') { $f = Get-ChildItem $t -Recurse -Filter $e | Select-Object -First 1; Copy-Item -Force $f.FullName (Join-Path $d $e) }; Remove-Item -Recurse -Force $t
  foreach ($e in 'rules.yarc', 'noisy.txt') { Copy-Item -Force (Join-Path $Staging "yara\$e") (Join-Path $d $e) }
  $n = (Get-Content (Join-Path $Staging 'yara\rules.yarc.files.txt')).Count
  @{ version = 'Yara-Rules@0f93570 + signature-base@a09dc48'; t = (Now); files = $n; sources = @('Yara-Rules/rules@0f93570194a80d2f2032869055808b0ddcdfb360', 'Neo23x0/signature-base@a09dc48ba4078e10d725169e860ef6a7fa598d79') } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $d 'rules.json')
  $r = & (Join-Path $d 'yara64.exe') -C (Join-Path $d 'rules.yarc') -w -p 1 (Join-Path $env:windir 'System32\notepad.exe'); Say "Essai des règles sur notepad.exe : $(@($r).Count) règle(s) (bruyantes comprises)"
  Note 'yara' $d (((& (Join-Path $d 'yara64.exe') -v) -join '').Trim()) @('yara64.exe', 'yarac64.exe', 'rules.yarc') @{}
}

# ---------------------------------------------------------------- PRX-SD
Step 'PRX-SD' {
  $x = Pinned 'sd-windows-x86_64.exe'; Init-PrxSd $x; $d = Join-Path $Root 'prxsd'; New-Item -ItemType Directory -Force $d | Out-Null; Copy-Item -Force $x (Join-Path $d 'sd.exe')
  $empty = Join-Path $Root 'vide.txt'; [IO.File]::WriteAllText($empty, ''); $data = Join-Path $d 'data'; Mirror (Join-Path $Staging 'prxsd\data') $data
  foreach ($junk in 'yara\packer', 'yara\test', 'quarantine') { $p = Join-Path $data $junk; if (Test-Path $p) { Remove-Item -Recurse -Force $p } }   # règles de compresseurs : trop de fausses alertes ; jamais de quarantaine par PRX-SD
  $cfg = Get-Content (Join-Path $data 'config.json') -Raw | ConvertFrom-Json; $cfg.signatures_dir = "$data\signatures"; $cfg.yara_rules_dir = "$data\yara"; $cfg.quarantine_dir = "$d\inutilise"; $cfg.scan_threads = 2
  $cfg | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $data 'config.json')
  $p = Start-Process -FilePath (Join-Path $d 'sd.exe') -ArgumentList "--data-dir `"$data`" update" -NoNewWindow -Wait -PassThru -RedirectStandardInput $empty -RedirectStandardOutput (Join-Path $Root 'prxsd-update.txt'); Say "sd update : code $($p.ExitCode)"
  Note 'prxsd' $d '0.2.3' @('sd.exe') @{}
}

# ---------------------------------------------------------------- Fibratus (service, règles sans action « kill »)
Step 'Fibratus' {
  $msi = Pinned 'fibratus-3.1.1-amd64.msi'; Sig $msi 'SignPath Foundation'
  if (-not (Get-Service Fibratus -ErrorAction SilentlyContinue)) { $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart /l*v `"$Root\fibratus-msi.log`"" -Wait -PassThru; if ($p.ExitCode -notin 0, 3010) { throw "msiexec code $($p.ExitCode)" } }
  $d = Join-Path ${env:ProgramFiles} 'Fibratus'; $cf = Join-Path $d 'Config\fibratus.yml'; if (-not (Test-Path $cf)) { throw "Configuration absente : $cf" }
  $y = [IO.File]::ReadAllText($cf)
  $y = $y.Replace('     # - C:\Program Files\Fibratus\Rules\*.yml', '      - C:\Program Files\Fibratus\Rules\*.yml').Replace('      #- C:\Program Files\Fibratus\Rules\Macros\*.yml', '      - C:\Program Files\Fibratus\Rules\Macros\*.yml')
  $i = $y.IndexOf('format: pretty'); if ($i -ge 0) { $y = $y.Substring(0, $i) + 'format: json' + $y.Substring($i + 14) }
  if ($y -notmatch '(?m)^\s+- C:\\Program Files\\Fibratus\\Rules\\\*\.yml') { throw 'Chemin des règles non activé dans fibratus.yml' }
  [IO.File]::WriteAllText($cf, $y, (New-Object Text.UTF8Encoding $false))
  # VadMull décide seul de bloquer : on retire les actions « kill » des règles (jeux et anti-triche protégés).
  $n = 0; foreach ($f in Get-ChildItem (Join-Path $d 'Rules') -Recurse -Filter *.yml) { $out = New-Object Collections.Generic.List[string]; $skip = $false; $hit = $false
    foreach ($l in [IO.File]::ReadAllLines($f.FullName)) { if ($l -match '^action:') { $skip = $true; $hit = $true; continue }; if ($skip -and ($l -match '^\s' -or $l -eq '')) { continue }; $skip = $false; $out.Add($l) }
    if ($hit) { [IO.File]::WriteAllLines($f.FullName, $out, (New-Object Text.UTF8Encoding $false)); $n++ } }
  Say "Fibratus : action « kill » retirée de $n règle(s)"
  # Fausse alerte vue sur ce PC des centaines de fois par heure : ouvrir le dossier racine « C: » n'est pas un accès brut au disque.
  $dr = Join-Path $d 'Rules\defense_evasion_direct_disk_device_access.yml'
  if ((Test-Path $dr) -and -not (Select-String -LiteralPath $dr -SimpleMatch "file.type != 'Directory'" -Quiet)) {
    $orig = [IO.File]::ReadAllText($dr); $re = New-Object Text.RegularExpressions.Regex('evt\.pid != 4 and'); $new = $re.Replace($orig, "evt.pid != 4 and file.type != 'Directory' and", 1)
    [IO.File]::WriteAllText($dr, $new, (New-Object Text.UTF8Encoding $false))
    $ErrorActionPreference = 'Continue'; $val = (& (Join-Path $d 'Bin\fibratus.exe') rules validate 2>&1 | Out-String); $ErrorActionPreference = 'Stop'
    if ($val -match 'Validation successful') { Say 'Fibratus : règle « Direct disk device access » corrigée (dossiers exclus), règles validées' } else { [IO.File]::WriteAllText($dr, $orig, (New-Object Text.UTF8Encoding $false)); Say 'Fibratus : correction refusée par la validation, règle d''origine remise' }
  }
  & sc.exe config Fibratus start= delayed-auto | Out-Null; Restart-Service Fibratus -Force; Start-Sleep 5; if ((Get-Service Fibratus).Status -ne 'Running') { throw 'Le service Fibratus ne démarre pas' }
  $exe = Get-ChildItem (Join-Path $d 'Bin') -Filter fibratus.exe | Select-Object -First 1
  Note 'fibratus' $d '3.1.1' @("Bin\$($exe.Name)") @{}
}

# ---------------------------------------------------------------- Sysmon + sysmon-modular
if ($AccepteSysmonEula) { Step 'Sysmon' {
  if ($Telecharger) { Fetch-Sysmon }; $ErrorActionPreference = 'Continue'; $cfg = Pinned 'sysmonconfig.xml'; $exe = Join-Path $Staging 'sysmon\x\Sysmon64.exe'; Sig $exe 'Microsoft'
  $dst = Join-Path $Root 'sysmon'; New-Item -ItemType Directory -Force $dst | Out-Null; Copy-Item -Force $exe, $cfg $dst; $e2 = Join-Path $dst 'Sysmon64.exe'; $c2 = Join-Path $dst 'sysmonconfig.xml'
  $svc = Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($svc) { $exe = if ($svc.Name -eq 'Sysmon') { Join-Path $env:windir 'System32\Sysmon.exe' } else { $e2 }; (& $exe -accepteula -c $c2 2>&1) | ForEach-Object { Say "   $_" } }
  else {
    (& $e2 -accepteula -i $c2 2>&1) | ForEach-Object { Say "   $_" }; Start-Sleep 3
    if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
      # Windows 11 récent : Sysmon fait partie de Windows (fonctionnalité facultative). On l'active et on lui donne la même configuration.
      Say 'Sysmon autonome refusé : essai du Sysmon intégré à Windows'; (& dism.exe /Online /Get-FeatureInfo /FeatureName:Sysmon /English 2>&1) | Where-Object { $_ -match 'State|Feature Name|Error' } | ForEach-Object { Say "   $_" }
      (& dism.exe /Online /Enable-Feature /FeatureName:Sysmon /All /NoRestart /Quiet 2>&1) | ForEach-Object { Say "   $_" }; Say "dism : code $LASTEXITCODE"
      $b = Join-Path $env:windir 'System32\Sysmon.exe'; if (-not (Test-Path $b)) { throw 'Sysmon intégré introuvable après activation' }; Sig $b 'Microsoft'
      (& $b -accepteula -i $c2 2>&1) | ForEach-Object { Say "   $_" }; Start-Sleep 3
    }
  }
  $svc = Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1; if (-not $svc -or $svc.Status -ne 'Running') { throw 'Aucun service Sysmon en marche' }
  if ($svc.Name -eq 'Sysmon') { $dst = Join-Path $env:windir 'System32'; Copy-Item -Force $c2 (Join-Path $Root 'sysmonconfig.xml'); Note 'sysmon' $dst ((Get-Item (Join-Path $dst 'Sysmon.exe')).VersionInfo.FileVersion) @('Sysmon.exe') @{ config = 'sysmon-modular a45dedb'; service = 'Sysmon'; builtin = $true } }
  else { $v = (Get-Item $e2).VersionInfo.FileVersion; Note 'sysmon' $dst $v @('Sysmon64.exe', 'sysmonconfig.xml') @{ config = 'sysmon-modular a45dedb'; service = 'Sysmon64' } }
} } else { Say '== Sysmon : ignoré (licence Sysinternals non acceptée)' }

# ---------------------------------------------------------------- outils d'enquête
Step 'osquery' { $z = Pinned 'osquery-5.24.1.windows_x86_64.zip'; $t = Fresh; Unzip $z $t; $s = Get-ChildItem $t -Recurse -Filter osqueryi.exe | Select-Object -First 1; Sig $s.FullName 'osquery|OSQUERY'; $d = Join-Path $Root 'osquery'; Mirror $s.DirectoryName $d; Remove-Item -Recurse -Force $t; Note 'osquery' $d '5.24.1' @('osqueryi.exe') @{} }
Step 'Velociraptor' {
  $g = Pinned 'velociraptor-v0.77.4-windows-amd64.exe.gz'; $d = Join-Path $Root 'velociraptor'; New-Item -ItemType Directory -Force $d | Out-Null; $o = Join-Path $d 'velociraptor.exe'
  $in = [IO.File]::OpenRead($g); $gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress); $fs = [IO.File]::Create($o); $gz.CopyTo($fs); $fs.Close(); $gz.Close(); $in.Close()
  Sig $o 'Velocidex|Rapid7'; Note 'velociraptor' $d '0.77.4' @('velociraptor.exe') @{}
}
Step 'capa' { $z = Pinned 'capa-v10.0.0-windows.zip'; $d = Join-Path $Root 'capa'; New-Item -ItemType Directory -Force $d | Out-Null; Unzip $z $d; Note 'capa' $d '10.0.0' @('capa.exe') @{} }
Step 'Volatility 3 + WinPmem' {
  $z = Pinned 'volatility3-win-exes-2.28.2.zip'; $d = Join-Path $Root 'volatility'; New-Item -ItemType Directory -Force $d | Out-Null; $t = Fresh; Unzip $z $t; Mirror (Get-ChildItem $t -Recurse -Filter vol.exe | Select-Object -First 1).DirectoryName $d; Remove-Item -Recurse -Force $t
  Copy-Item -Force (Pinned 'go-winpmem_amd64_1.0-rc2_signed.exe') (Join-Path $d 'winpmem.exe'); New-Item -ItemType Directory -Force (Join-Path $d 'cache') | Out-Null
  Note 'volatility' $d '2.28.2' @('vol.exe', 'winpmem.exe') @{ winpmem = 'v4.0.rc1' }
}
Step 'Hayabusa (règles Sigma)' {
  $z = Pinned 'hayabusa-4.5.1-win-x64.zip'; $d = Join-Path $Root 'hayabusa'; New-Item -ItemType Directory -Force $d | Out-Null; $t = Fresh; Unzip $z $t
  Mirror $t $d; Remove-Item -Recurse -Force $t; $x = Get-ChildItem $d -Filter 'hayabusa-*.exe' | Select-Object -First 1; Move-Item -Force $x.FullName (Join-Path $d 'hayabusa.exe')
  $n = (Get-ChildItem (Join-Path $d 'rules') -Recurse -Filter *.yml).Count; Say "Hayabusa : $n règles"
  Note 'hayabusa' $d '4.5.1' @('hayabusa.exe') @{ rules = $n }
}

# ---------------------------------------------------------------- Ollama + modèle local
if ($SansIA) { Say '== Ollama : ignoré (installation sans IA)' } else { Step 'Ollama' {
  $z = Pinned 'ollama-windows-amd64.zip'; $d = Join-Path $Root 'ollama'; Get-Process ollama -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$d*" -or $_.Path -like "$Staging*" } | Stop-Process -Force
  New-Item -ItemType Directory -Force $d | Out-Null; Unzip $z $d; Sig (Join-Path $d 'ollama.exe') 'Ollama'
  $sm = Join-Path $Staging 'models'; if (Test-Path (Join-Path $sm 'blobs')) { foreach ($sub in Get-ChildItem $sm) { $to = Join-Path $Models $sub.Name; if (Test-Path $to) { Mirror $sub.FullName $to; Remove-Item -Recurse -Force $sub.FullName } else { Move-Item $sub.FullName $to } } }
  & icacls.exe "$Models\*" /reset /T /C /Q 2>$null | Out-Null
  $env:OLLAMA_HOST = '127.0.0.1:11436'; $env:OLLAMA_MODELS = $Models; $env:OLLAMA_NO_CLOUD = '1'; $env:OLLAMA_NOPRUNE = '1'
  $p = Start-Process -FilePath (Join-Path $d 'ollama.exe') -ArgumentList 'serve' -WindowStyle Hidden -PassThru
  try { $tags = $null; for ($i = 0; $i -lt 30 -and -not $tags; $i++) { Start-Sleep 1; try { $tags = Invoke-RestMethod 'http://127.0.0.1:11436/api/tags' -TimeoutSec 3 } catch { } }
    if (-not $tags) { throw 'Ollama ne répond pas' }
    if (-not ($tags.models | Where-Object { $_.name -eq $Modele })) {
      if (-not $Telecharger) { throw "Modèle $Modele introuvable par Ollama" }
      # Le modèle vient du registre officiel d'Ollama ; chaque morceau porte son empreinte SHA-256, revérifiée juste après.
      Say "Téléchargement du modèle $Modele (registre Ollama)…"; $req = [Net.HttpWebRequest]::Create('http://127.0.0.1:11436/api/pull'); $req.Method = 'POST'; $req.ContentType = 'application/json'; $req.Timeout = 600000; $req.ReadWriteTimeout = 600000
      $b = [Text.Encoding]::UTF8.GetBytes((@{ model = $Modele; stream = $true } | ConvertTo-Json -Compress)); $s = $req.GetRequestStream(); $s.Write($b, 0, $b.Length); $s.Close()
      $all = 0; try { $nm = $Modele.Split(':'); $rm = Invoke-RestMethod "https://registry.ollama.ai/v2/library/$($nm[0])/manifests/$($nm[1])" -Headers @{ Accept = 'application/vnd.docker.distribution.manifest.v2+json' } -TimeoutSec 30; $all = [double]($rm.layers | Measure-Object size -Sum).Sum } catch { }
      $rd = New-Object IO.StreamReader($req.GetResponse().GetResponseStream()); $last = -10; $st = ''; $got = @{}
      while (($line = $rd.ReadLine()) -ne $null) { if (-not $line) { continue }; $j = $line | ConvertFrom-Json; if ($j.error) { throw "Ollama : $($j.error)" }; $st = $j.status
        if ($j.digest -and $j.completed) { $got[$j.digest] = [double]$j.completed }
        $tot = if ($all -gt 0) { $all } elseif ($j.total) { [double]$j.total } else { 0 }; $done = if ($all -gt 0) { ($got.Values | Measure-Object -Sum).Sum } else { [double]$j.completed }
        if ($tot -gt 0 -and $done) { $pc = [int][Math]::Min(100, [Math]::Floor(100 * $done / $tot)); if ($pc -ge $last + 10) { $last = $pc - ($pc % 10); Say ("Modèle {0} : {1} % de {2:N1} Go" -f $Modele, $last, ($tot / 1GB)) } } }
      $rd.Close(); if ($st -ne 'success') { throw "Téléchargement du modèle incomplet ($st)" }
      $tags = Invoke-RestMethod 'http://127.0.0.1:11436/api/tags' -TimeoutSec 10
    }
    Say 'Vérification de chaque morceau du modèle (son nom est son empreinte)…'
    foreach ($bl in Get-ChildItem (Join-Path $Models 'blobs') -File) { $want = $bl.Name -replace '^sha256-', ''; if ((Sha $bl.FullName) -ne $want) { throw "Morceau du modèle abîmé ou modifié : $($bl.Name)" } }
    $m = $tags.models | Where-Object { $_.name -eq $Modele } | Select-Object -First 1; if (-not $m) { throw "Modèle $Modele introuvable par Ollama" }
    $show = Invoke-RestMethod 'http://127.0.0.1:11436/api/show' -Method Post -Body (@{ model = $Modele } | ConvertTo-Json -Compress) -ContentType 'application/json' -TimeoutSec 30
    $lic = if ($show.license -match 'Apache License') { 'Apache-2.0' } else { ($show.license -split "`n")[0] }
    Say "Modèle : $($m.name) · $($m.details.parameter_size) · $($m.details.quantization_level) · empreinte $($m.digest) · licence $lic"
    Note 'ollama' $d ((& (Join-Path $d 'ollama.exe') --version) -join ' ' -replace '.*?(\d+\.\d+\.\d+).*', '$1') @('ollama.exe') @{ models = $Models; model = $m.name; digest = $m.digest; model_t = (Now); model_license = $lic; model_size = $m.size; model_params = $m.details.parameter_size + ' ' + $m.details.quantization_level }
  } finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Get-Process ollama -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$d*" } | Stop-Process -Force -ErrorAction SilentlyContinue }
} }

# ---------------------------------------------------------------- fin
Get-ChildItem $Root, $Staging -Directory -Filter '_x_*' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
& icacls.exe "$Root\*" /reset /T /C /Q | Out-Null
Say ("Installés : " + ($ok -join ', ')); if ($bad.Count) { Say ("Ratés : " + ($bad -join ' | ')); exit 1 } else { Say 'Tout est installé.'; exit 0 }
