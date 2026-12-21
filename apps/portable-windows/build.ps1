[CmdletBinding()]
param(
    [switch]$PrivateTesting,
    [switch]$MaintenanceCandidate,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$SigningThumbprint,
    [string]$OutDir
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($SigningThumbprint -and $PrivateTesting) {throw 'Never sign or publish a preconfigured private test folder.'}
function Add-KernAidSignature {
    param([string]$Binary)
    if (!$SigningThumbprint) {return}
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$SigningThumbprint"
    if (!$cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date) -or
        '1.3.6.1.5.5.7.3.3' -notin @($cert.Extensions | Where-Object {$_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]} | ForEach-Object {$_.EnhancedKeyUsages} | ForEach-Object {$_.Value})) {
        throw 'A currently valid code signing identity is required.'
    }
    $sdk = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    $tool = Get-ChildItem -Path "$sdk\10.*\x64\signtool.exe" | Sort-Object -Property FullName -Descending | Select-Object -First 1
    if (!$tool -or (Get-AuthenticodeSignature -LiteralPath $tool.FullName).Status -ne 'Valid') {throw 'A trusted SDK SignTool is required.'}
    & $tool.FullName sign /sha1 $SigningThumbprint /fd SHA256 /tr 'http://timestamp.digicert.com' /td SHA256 $Binary
    if ($LASTEXITCODE -ne 0) {throw 'Code signing failed.'}
    $result=Get-AuthenticodeSignature -LiteralPath $Binary
    if ($result.Status -ne 'Valid' -or !$result.TimeStamperCertificate -or $result.SignerCertificate.Thumbprint -ne $SigningThumbprint) {throw 'Signature or timestamp did not verify.'}
}
$root = (Get-Item -LiteralPath "$PSScriptRoot\..\..").FullName
$fw = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$csc = Join-Path $fw 'csc.exe'
$dev = Join-Path $root 'target\portable-windows'
if ($MaintenanceCandidate) { $dev = Join-Path $root 'target\portable-windows-maintenance' }
if ($PrivateTesting -and !$OutDir) { throw 'Specify a new private directory outside the checkout.' }
if (!$PrivateTesting -and $OutDir) { throw 'The ordinary build always uses target\portable-windows.' }
if ($PrivateTesting) {
    $out = [IO.Path]::GetFullPath($OutDir)
    $parent = Get-Item -LiteralPath (Split-Path -Path $out -Parent)
    if (!$parent.PSIsContainer -or $out.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase) -or
        (Test-Path -LiteralPath $out) -or $out -notmatch '^[A-Za-z]:\\') { throw 'A new local output outside the checkout is required.' }
    $ancestor = $parent
    while ($null -ne $ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Use an output without junctions.' }
        $ancestor = $ancestor.Parent
    }
    $file = Get-Item -LiteralPath $env:KERNAID_PRIVATE_GEMROUTER_KEY_FILE
    if ($file.PSIsContainer -or $file.FullName.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase) -or
        $file.Attributes -band [IO.FileAttributes]::ReparsePoint -or $file.Length -gt 4096) { throw 'Invalid private profile.' }
}
New-Item -ItemType Directory -Force -Path $dev | Out-Null
if (Test-Path -LiteralPath "$dev\Gemrouter.private") { throw 'Do not mix private and public folders.' }
$binary = Join-Path $dev 'KernAid.exe'
$refs = @('/r:System.Management.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
    "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
$src = @('Agent','Collectors','Desktop','Dialogs','DriverClasses','DriverMatch','DriverOffers','Evidence','Knowledge','Ledger','MaintenanceLink','Model') |
    ForEach-Object {Join-Path $PSScriptRoot "$_.cs"}
if ($MaintenanceCandidate) {
    $maintenance = Join-Path $PSScriptRoot 'maintenance'
    $broker = Join-Path $dev 'KernAid.Maintenance.exe'
    $obj = Join-Path $root 'target\portable-obj'
    New-Item -ItemType Directory -Force -Path $obj | Out-Null
    $manifest = Join-Path $obj 'KernAid.Maintenance.manifest'
    $xml = [IO.File]::ReadAllText("$PSScriptRoot\KernAid.manifest").Replace('KernAid.Agent','KernAid.Maintenance').Replace('asInvoker','requireAdministrator')
    [IO.File]::WriteAllText($manifest,$xml)
    & $csc /nologo /target:winexe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /optimize+ /main:KernAid.Maintenance.ConsoleWindow "/out:$broker" "/resource:$maintenance\Maintenance.xaml,Maintenance.xaml" "/win32manifest:$manifest" @refs /r:System.Security.dll "$maintenance\*.cs"
    if ($LASTEXITCODE -ne 0) {throw 'Maintenance compilation failed.'}
    Add-KernAidSignature $broker
    $brokerHash=(Get-FileHash -LiteralPath $broker -Algorithm SHA256).Hash.ToLowerInvariant()
    $pin=Join-Path $obj 'Broker.sha256'
    [IO.File]::WriteAllText($pin,$brokerHash,[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText("$broker.sha256","$brokerHash  KernAid.Maintenance.exe"+[Environment]::NewLine,[Text.Encoding]::ASCII)
    $refs += "/resource:$pin,Broker.sha256"
    Copy-Item -LiteralPath "$maintenance\PROVA.txt" -Destination $dev -Force
    Write-Output "SHA-256  $brokerHash  KernAid.Maintenance.exe"
}
& $csc /nologo /target:winexe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /optimize+ /main:KernAid.Portable.Desktop "/out:$binary" "/resource:$PSScriptRoot\Window.xaml,Window.xaml" "/win32manifest:$PSScriptRoot\KernAid.manifest" @refs @src
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }
Add-KernAidSignature $binary
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $binary).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$binary.sha256","$hash  KernAid.exe" + [Environment]::NewLine,[Text.Encoding]::ASCII)
Copy-Item -LiteralPath "$PSScriptRoot\LEGGIMI.txt" -Destination $dev -Force
if ($PrivateTesting) {
    $profile = [IO.File]::ReadAllBytes($file.FullName)
    try {
        $size = $profile.Length
        while ($size -gt 0 -and $profile[$size-1] -in @(10,13)) { $size-- }
        if ($size -eq 0) { throw 'Empty private profile.' }
        for ($i=0; $i -lt $size; $i++) {
            if ($profile[$i] -lt 33 -or $profile[$i] -gt 126) { throw 'Unexpected private profile format.' }
        }
        New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
        $who = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        & "$env:SystemRoot\System32\icacls.exe" $out '/inheritance:r' '/grant:r' "*$($who):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) {throw 'Cannot restrict access to the private build.'}
        Copy-Item -LiteralPath $binary,"$binary.sha256","$dev\LEGGIMI.txt" -Destination $out
        if ($MaintenanceCandidate) {
            Copy-Item -LiteralPath $broker,"$broker.sha256","$dev\PROVA.txt" -Destination $out
        }
        $stream = [IO.File]::Open((Join-Path $out 'Gemrouter.private'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($profile,0,$size) } finally { $stream.Dispose() }
    } finally { [Array]::Clear($profile,0,$profile.Length) }
}
Write-Output "SHA-256  $hash  KernAid.exe"
