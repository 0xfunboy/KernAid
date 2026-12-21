[CmdletBinding()]
param(
    [switch]$PrivateTesting,
    [string]$OutDir
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Get-Item -LiteralPath "$PSScriptRoot\..\..").FullName
$fw = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$csc = Join-Path $fw 'csc.exe'
$dev = Join-Path $root 'target\portable-windows'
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
$src = @('Agent','Collectors','Desktop','Dialogs','DriverClasses','DriverMatch','DriverOffers','Evidence','Knowledge','Ledger','Model') |
    ForEach-Object {Join-Path $PSScriptRoot "$_.cs"}
& $csc /nologo /target:winexe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /optimize+ /main:KernAid.Portable.Desktop "/out:$binary" "/resource:$PSScriptRoot\Window.xaml,Window.xaml" "/win32manifest:$PSScriptRoot\KernAid.manifest" @refs @src
if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }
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
        $stream = [IO.File]::Open((Join-Path $out 'Gemrouter.private'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($profile,0,$size) } finally { $stream.Dispose() }
    } finally { [Array]::Clear($profile,0,$profile.Length) }
}
Write-Output "SHA-256  $hash  KernAid.exe"
