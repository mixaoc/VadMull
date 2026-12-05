<#
  Installe les moteurs officiels à côté de VadMull, à lancer en administrateur.
  Tout vient de D:\VadMull\Staging (téléchargé depuis les dépôts GitHub officiels, empreintes notées dans manifest.txt).
  Chaque archive est revérifiée avant d'être décompressée. Chaque programme installé est noté avec son empreinte
  dans engines.json : VadMull refuse de lancer un programme dont l'empreinte a changé.
  -AccepteSysmonEula : seulement si l'utilisateur a accepté la licence Sysinternals.
#>
param([switch]$AccepteSysmonEula, [string[]]$Seulement, [string]$Staging = $(if (Test-Path 'D:\VadMull') { 'D:\VadMull\Staging' } else { "$env:ProgramData\VadMull\Staging" }), [string]$Root = $(if (Test-Path 'D:\VadMull') { 'D:\VadMull\Engines' } else { "$env:ProgramData\VadMull\Engines" }), [string]$Models = $(if (Test-Path 'D:\VadMull') { 'D:\VadMull\Models' } else { "$env:ProgramData\VadMull\Models" }), [switch]$SansFreshclam)
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'À lancer en administrateur.' }
New-Item -ItemType Directory -Force $Root, $Models | Out-Null
$log = Join-Path $Root 'install.log'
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
function Save { $j = $script:man | ConvertTo-Json -Depth 6; [IO.File]::WriteAllText($mf + '.tmp', $j, (New-Object Text.UTF8Encoding $false)); Move-Item -Force ($mf + '.tmp') $mf }
function Sig($p, $who) { $s = Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch $who) { throw "Signature invalide pour $p : $($s.Status) $($s.SignerCertificate.Subject)" }; Say "Signature valide : $(Split-Path $p -Leaf) ($($s.SignerCertificate.GetNameInfo('SimpleName', $false)))" }
function Fresh($d) { $t = Join-Path $Root ('_x_' + [IO.Path]::GetRandomFileName()); New-Item -ItemType Directory $t | Out-Null; return $t }
function Unzip($zip, $dest) { & tar.exe -m -xf $zip -C $dest; if ($LASTEXITCODE -ne 0) { throw "Décompression ratée : $zip" } }
function Mirror($from, $to) { & robocopy.exe $from $to /E /NFL /NDL /NJH /NJS /NP /R:2 /W:2 | Out-Null; if ($LASTEXITCODE -ge 8) { throw "Copie ratée : $from -> $to" } }
function Step($name, [scriptblock]$b) { if ($Seulement -and -not ($Seulement | Where-Object { $name -like "$_*" })) { return }; Say "== $name"; try { & $b; $script:ok += $name } catch { Say "ÉCHEC $name : $($_.Exception.Message)"; $script:bad += "$name : $($_.Exception.Message)" } }
$ok = @(); $bad = @()

# ---------------------------------------------------------------- 1. empreintes des téléchargements
$pins = @{}; foreach ($l in Get-Content (Join-Path $Staging 'manifest.txt')) { $a = $l.Split('|'); if ($a.Count -ge 5) { $pins[$a[2]] = @{ repo = $a[0]; tag = $a[1]; sha = $a[3].ToLower() } } }
function Pinned($name) {
  $f = Get-ChildItem -LiteralPath $Staging -Recurse -File -Filter $name | Where-Object { $_.FullName -notmatch '\\_x_' } | Sort-Object { $_.FullName.Length } | Select-Object -First 1
  if (-not $f) { throw "Téléchargement absent : $name" }; $p = $pins[$name]; if (-not $p) { throw "Aucune empreinte notée pour $name" }
  $h = Sha $f.FullName; if ($h -ne $p.sha) { throw "Empreinte différente pour $name : $h (attendu $($p.sha)). Rien n'est installé depuis ce fichier." }
  Say "Empreinte vérifiée : $name ($($p.repo) $($p.tag))"; return $f.FullName
}

# Les dossiers du moteur : seuls SYSTEM et les administrateurs écrivent, les utilisateurs lisent et lancent.
foreach ($d in $Root, $Models) { & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null }
if ($Root -ne 'D:\VadMull\Engines') { try { if (-not (Test-Path 'HKLM:\SOFTWARE\VadMull')) { New-Item -Path 'HKLM:\SOFTWARE\VadMull' | Out-Null }; Set-ItemProperty 'HKLM:\SOFTWARE\VadMull' -Name EnginesDir -Value $Root } catch { Say "Registre protégé par VadMull : EnginesDir non écrit ($($_.Exception.Message))" } }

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
  if (-not $SansFreshclam) { Say 'freshclam : téléchargement des signatures (quelques minutes)…'; Push-Location $d; & .\freshclam.exe "--config-file=$d\freshclam.conf" --stdout | Select-Object -Last 6 | ForEach-Object { Say "   $_" }; $c = $LASTEXITCODE; Pop-Location; if ($c -gt 1) { throw "freshclam a échoué (code $c)" } }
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
  $z = Pinned 'yara-4.6.0-2443-win64.zip'; $d = Join-Path $Root 'yara'; New-Item -ItemType Directory -Force $d | Out-Null; $t = Fresh; Unzip $z $t
  foreach ($e in 'yara64.exe', 'yarac64.exe') { $f = Get-ChildItem $t -Recurse -Filter $e | Select-Object -First 1; Copy-Item -Force $f.FullName (Join-Path $d $e) }; Remove-Item -Recurse -Force $t
  foreach ($e in 'rules.yarc', 'noisy.txt') { Copy-Item -Force (Join-Path $Staging "yara\$e") (Join-Path $d $e) }
  $n = (Get-Content (Join-Path $Staging 'yara\rules.yarc.files.txt')).Count
  @{ version = 'Yara-Rules@0f93570 + signature-base@a09dc48'; t = (Now); files = $n; sources = @('Yara-Rules/rules@0f93570194a80d2f2032869055808b0ddcdfb360', 'Neo23x0/signature-base@a09dc48ba4078e10d725169e860ef6a7fa598d79') } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $d 'rules.json')
  $r = & (Join-Path $d 'yara64.exe') -C (Join-Path $d 'rules.yarc') -w -p 1 (Join-Path $env:windir 'System32\notepad.exe'); Say "Essai des règles sur notepad.exe : $(@($r).Count) règle(s) (bruyantes comprises)"
  Note 'yara' $d (((& (Join-Path $d 'yara64.exe') -v) -join '').Trim()) @('yara64.exe', 'yarac64.exe', 'rules.yarc') @{}
}

# ---------------------------------------------------------------- PRX-SD
Step 'PRX-SD' {
  $x = Pinned 'sd-windows-x86_64.exe'; $d = Join-Path $Root 'prxsd'; New-Item -ItemType Directory -Force $d | Out-Null; Copy-Item -Force $x (Join-Path $d 'sd.exe')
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
  $ErrorActionPreference = 'Continue'; $cfg = Pinned 'sysmonconfig.xml'; $exe = Join-Path $Staging 'sysmon\x\Sysmon64.exe'; Sig $exe 'Microsoft'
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
Step 'Ollama' {
  $z = Pinned 'ollama-windows-amd64.zip'; $d = Join-Path $Root 'ollama'; Get-Process ollama -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$d*" -or $_.Path -like "$Staging*" } | Stop-Process -Force
  New-Item -ItemType Directory -Force $d | Out-Null; Unzip $z $d; Sig (Join-Path $d 'ollama.exe') 'Ollama'
  $sm = Join-Path $Staging 'models'; if (Test-Path (Join-Path $sm 'blobs')) { foreach ($sub in Get-ChildItem $sm) { $to = Join-Path $Models $sub.Name; if (Test-Path $to) { Mirror $sub.FullName $to; Remove-Item -Recurse -Force $sub.FullName } else { Move-Item $sub.FullName $to } } }
  & icacls.exe "$Models\*" /reset /T /C /Q | Out-Null
  Say 'Vérification de chaque morceau du modèle (son nom est son empreinte)…'
  foreach ($b in Get-ChildItem (Join-Path $Models 'blobs') -File) { $want = $b.Name -replace '^sha256-', ''; if ((Sha $b.FullName) -ne $want) { throw "Morceau du modèle abîmé ou modifié : $($b.Name)" } }
  $env:OLLAMA_HOST = '127.0.0.1:11436'; $env:OLLAMA_MODELS = $Models; $env:OLLAMA_NO_CLOUD = '1'; $env:OLLAMA_NOPRUNE = '1'
  $p = Start-Process -FilePath (Join-Path $d 'ollama.exe') -ArgumentList 'serve' -WindowStyle Hidden -PassThru
  try { $tags = $null; for ($i = 0; $i -lt 30 -and -not $tags; $i++) { Start-Sleep 1; try { $tags = Invoke-RestMethod 'http://127.0.0.1:11436/api/tags' -TimeoutSec 3 } catch { } }
    $m = $tags.models | Where-Object { $_.name -eq 'qwen3.5:9b' } | Select-Object -First 1; if (-not $m) { throw 'Modèle qwen3.5:9b introuvable par Ollama' }
    $show = Invoke-RestMethod 'http://127.0.0.1:11436/api/show' -Method Post -Body '{"model":"qwen3.5:9b"}' -ContentType 'application/json' -TimeoutSec 30
    $lic = if ($show.license -match 'Apache License') { 'Apache-2.0' } else { ($show.license -split "`n")[0] }
    Say "Modèle : $($m.name) · $($m.details.parameter_size) · $($m.details.quantization_level) · empreinte $($m.digest) · licence $lic"
    Note 'ollama' $d ((& (Join-Path $d 'ollama.exe') --version) -join ' ' -replace '.*?(\d+\.\d+\.\d+).*', '$1') @('ollama.exe') @{ models = $Models; model = $m.name; digest = $m.digest; model_t = (Now); model_license = $lic; model_size = $m.size; model_params = $m.details.parameter_size + ' ' + $m.details.quantization_level }
  } finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; Get-Process ollama -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$d*" } | Stop-Process -Force -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------- fin
Get-ChildItem $Root -Directory -Filter '_x_*' | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
& icacls.exe "$Root\*" /reset /T /C /Q | Out-Null
Say ("Installés : " + ($ok -join ', ')); if ($bad.Count) { Say ("Ratés : " + ($bad -join ' | ')); exit 1 } else { Say 'Tout est installé.'; exit 0 }
