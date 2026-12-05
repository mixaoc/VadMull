# Builds VadMull with no download: Visual Studio Build Tools compiler + the .NET Framework 4.8 that ships with Windows.
# Output: bin\ (64-bit), bin32\ (32-bit), dist\VadMull-Setup-x64.exe and dist\VadMull-Setup-x86.exe.
param([switch]$SansTests, [switch]$SansInstallateur)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot; $out = Join-Path $root 'bin'; $fx = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
$csc = Get-ChildItem 'C:\Program Files*\Microsoft Visual Studio\*\*\MSBuild\Current\Bin\Roslyn\csc.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $csc) { throw 'Compiler not found: install Visual Studio Build Tools.' }
New-Item -ItemType Directory -Force $out, "$root\keys", "$root\dist", "$root\obj" | Out-Null

# Signing key: the private part stays in keys\ and is never put in the application (keys\ is not in the repository).
$key = "$root\keys\signing.private.json"
$rsa = New-Object System.Security.Cryptography.RSACng 3072
if (Test-Path $key) { $k = Get-Content $key -Raw | ConvertFrom-Json; $p = New-Object System.Security.Cryptography.RSAParameters; foreach ($n in 'Modulus', 'Exponent', 'D', 'P', 'Q', 'DP', 'DQ', 'InverseQ') { $p.$n = [Convert]::FromBase64String($k.$n) }; $rsa.ImportParameters($p) }
else { $p = $rsa.ExportParameters($true); $h = [ordered]@{}; foreach ($n in 'Modulus', 'Exponent', 'D', 'P', 'Q', 'DP', 'DQ', 'InverseQ') { $h[$n] = [Convert]::ToBase64String($p.$n) }; [IO.File]::WriteAllText($key, ($h | ConvertTo-Json)); & icacls $key /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null }
$pub = $rsa.ExportParameters($false)
[IO.File]::WriteAllText("$root\obj\BuildKey.cs", "namespace VadMull.Core { static class BuildKey { public const string Public = `"$([Convert]::ToBase64String($pub.Modulus))|$([Convert]::ToBase64String($pub.Exponent))`"; } }")
[IO.File]::WriteAllText("$root\obj\Info.cs", '[assembly: System.Reflection.AssemblyTitle("VadMull")] [assembly: System.Reflection.AssemblyProduct("VadMull")] [assembly: System.Reflection.AssemblyVersion("3.1.0.0")] [assembly: System.Reflection.AssemblyFileVersion("3.1.0.0")] [assembly: System.Reflection.AssemblyCompany("mixaoc")] [assembly: System.Reflection.AssemblyCopyright("Copyright (c) 2026 mixaoc")] [assembly: System.Reflection.AssemblyDescription("VadMull - complementary security monitor for Windows")] [assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]')
$refs = 'mscorlib', 'System', 'System.Core', 'System.Data', 'System.Xml', 'System.Management', 'System.Security', 'System.ServiceProcess', 'System.Web.Extensions', 'System.IO.Compression', 'System.IO.Compression.FileSystem', 'Microsoft.CSharp', 'System.Net.Http', 'System.Drawing', 'System.Windows.Forms', 'System.Xaml' | ForEach-Object { "/r:$fx\$_.dll" }
$wpf = 'PresentationCore', 'PresentationFramework', 'WindowsBase' | ForEach-Object { "/r:$fx\WPF\$_.dll" }
$common = @('/nologo', '/noconfig', '/nostdlib+', '/langversion:latest', '/optimize+', '/unsafe+', '/deterministic+', '/utf8output', '/nowarn:1701,1702,8632,0168,0649', '/warn:3')
function Compile([string]$name, [string[]]$a) { & $csc @common @a; if ($LASTEXITCODE -ne 0) { throw "Build failed: $name" }; Write-Host "  OK $name" }

# Icon (drawn by source code, no external file)
Compile 'Icon' (@('/target:exe', '/platform:x64', "/out:$root\obj\Icon.exe", "$root\tools\Icon.cs") + $refs); & "$root\obj\Icon.exe" "$root\obj\vadmull.ico" "$root\obj\vadmull.png"; $ico = "/win32icon:$root\obj\vadmull.ico"
# Compressed rules and translations: otherwise our own DLL would contain the searched patterns in clear text.
function Pack([string]$src, [string]$dst) { $ms = New-Object IO.MemoryStream; $gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress); $rb = [IO.File]::ReadAllBytes($src); $gz.Write($rb, 0, $rb.Length); $gz.Dispose(); [IO.File]::WriteAllBytes($dst, $ms.ToArray()) }
Pack "$root\rules\default.json" "$root\obj\default.json.gz"; Pack "$root\src\UI\lang.tsv" "$root\obj\lang.tsv.gz"
$core = @("$root\src\Core\*.cs", "$root\obj\BuildKey.cs", "$root\obj\Info.cs")

# Two versions from the same source: 64-bit (bin\) and 32-bit (bin32\).
function Build-Arch([string]$arch, [string]$dir) {
  New-Item -ItemType Directory -Force $dir | Out-Null; $pf = "/platform:$arch"
  Compile "VadMull.Core.dll ($arch)" (@('/target:library', $pf, "/out:$dir\VadMull.Core.dll", "/res:$root\obj\default.json.gz,default.json") + $refs + $core)
  Compile "VadMull.Service.exe ($arch)" (@('/target:exe', $pf, "/out:$dir\VadMull.Service.exe", "/r:$dir\VadMull.Core.dll", $ico, "$root\src\Service\*.cs", "$root\obj\Info.cs") + $refs)
  Compile "VadMull.exe ($arch)" (@('/target:winexe', $pf, "/out:$dir\VadMull.exe", "/r:$dir\VadMull.Core.dll", "/res:$root\src\UI\Theme.xaml,Theme.xaml", "/res:$root\obj\vadmull.ico,vadmull.ico", "/res:$root\obj\lang.tsv.gz,lang.tsv", "/win32manifest:$root\src\UI\app.manifest", $ico, "$root\src\UI\*.cs", "$root\obj\Info.cs") + $refs + $wpf)
  # Signed integrity list
  Copy-Item "$root\tools\Install-Engines.ps1" "$dir\" -Force
  $man = [ordered]@{}; foreach ($f in 'VadMull.Core.dll', 'VadMull.Service.exe', 'VadMull.exe', 'Install-Engines.ps1') { $man[$f] = (Get-FileHash "$dir\$f").Hash.ToLower() }
  $mb = [Text.Encoding]::UTF8.GetBytes(($man | ConvertTo-Json -Compress)); [IO.File]::WriteAllBytes("$dir\integrity.json", $mb)
  [IO.File]::WriteAllBytes("$dir\integrity.sig", $rsa.SignData($mb, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pss))
}
Build-Arch 'x64' $out
Build-Arch 'x86' "$root\bin32"

Copy-Item "$out\VadMull.Core.dll", "$out\integrity.json", "$out\integrity.sig" "$root\obj\" -Force
Compile 'Tests' (@('/target:exe', '/platform:x64', "/out:$root\obj\Tests.exe", "/r:$out\VadMull.Core.dll", "$root\tests\*.cs", "$root\obj\Info.cs") + $refs)
if (-not $SansTests) { & "$root\obj\Tests.exe"; if ($LASTEXITCODE -ne 0) { throw 'Some tests failed.' } }

if (-not $SansInstallateur) {
  Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
  foreach ($a in @(@('x64', $out), @('x86', "$root\bin32"))) {
    $zip = "$root\obj\payload-$($a[0]).zip"; if (Test-Path $zip) { Remove-Item $zip }
    $z = [IO.Compression.ZipFile]::Open($zip, 'Create'); foreach ($f in 'VadMull.Core.dll', 'VadMull.Service.exe', 'VadMull.exe', 'Install-Engines.ps1', 'integrity.json', 'integrity.sig') { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, "$($a[1])\$f", $f) }; $z.Dispose()
    Compile "VadMull-Setup-$($a[0]).exe" (@('/target:winexe', "/platform:$($a[0])", "/out:$root\dist\VadMull-Setup-$($a[0]).exe", "/res:$zip,payload.zip", "/res:$root\obj\vadmull.ico,vadmull.ico", "/win32manifest:$root\src\Setup\setup.manifest", $ico, "$root\src\Setup\*.cs", "$root\src\UI\Logo.cs", "$root\obj\Info.cs") + $refs + $wpf)
  }
  Copy-Item "$root\dist\VadMull-Setup-x64.exe" "$root\dist\VadMull-Setup.exe" -Force
}
Write-Host 'Done.'
