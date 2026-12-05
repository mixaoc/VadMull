# Fabrique une mise à jour signée (.vmu) à installer dans VadMull, page « IA et règles ». Aucun serveur n'est nécessaire.
# Exemple : .\tools\Mise-a-jour.ps1 -Regles rules\default.json -Empreintes liste.txt -Sortie dist\maj.vmu
param([string]$Regles, [string]$Empreintes, [string]$Adresses, [string]$Sortie = "$PSScriptRoot\..\dist\vadmull.vmu")
$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.IO.Compression
$key = "$PSScriptRoot\..\keys\signing.private.json"; if (-not (Test-Path $key)) { throw 'Clé de signature absente : lance build.ps1 une première fois.' }
$rsa = New-Object System.Security.Cryptography.RSACng; $k = Get-Content $key -Raw | ConvertFrom-Json; $p = New-Object System.Security.Cryptography.RSAParameters
foreach ($n in 'Modulus', 'Exponent', 'D', 'P', 'Q', 'DP', 'DQ', 'InverseQ') { $p.$n = [Convert]::FromBase64String($k.$n) }; $rsa.ImportParameters($p)
$files = @{ 'manifest.json' = [Text.Encoding]::UTF8.GetBytes((@{ serial = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() } | ConvertTo-Json -Compress)) }
if ($Regles) { $files['rules.json'] = [IO.File]::ReadAllBytes((Resolve-Path $Regles)) }; if ($Empreintes) { $files['hashes.txt'] = [IO.File]::ReadAllBytes((Resolve-Path $Empreintes)) }; if ($Adresses) { $files['ips.txt'] = [IO.File]::ReadAllBytes((Resolve-Path $Adresses)) }
$ms = New-Object IO.MemoryStream; $z = New-Object IO.Compression.ZipArchive($ms, [IO.Compression.ZipArchiveMode]::Create, $true)
foreach ($n in $files.Keys) { $s = $z.CreateEntry($n).Open(); $s.Write($files[$n], 0, $files[$n].Length); $s.Dispose() }; $z.Dispose(); $body = $ms.ToArray()
$sig = $rsa.SignData($body, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pss)
$o = New-Object IO.MemoryStream; foreach ($b in [Text.Encoding]::ASCII.GetBytes('VMU1'), [BitConverter]::GetBytes([int]$sig.Length), $sig, $body) { $o.Write($b, 0, $b.Length) }
[IO.File]::WriteAllBytes($Sortie, $o.ToArray()); Write-Host "Créé : $Sortie ($($o.Length) octets)"