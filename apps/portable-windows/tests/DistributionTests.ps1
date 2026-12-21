#requires -Version 7.2
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$app=(Get-Item -LiteralPath "$PSScriptRoot\..").FullName
$work=(Get-Item -LiteralPath "$app\..\..\target").FullName
$source=Join-Path $work 'portable-windows-maintenance'
$fw=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$check=Join-Path $app 'verify-package.ps1'
& $check -Profile MaintenanceCandidate -Folder $source
$dir=Join-Path $work ("package-test-"+[guid]::NewGuid().ToString("N"))
$files=@('KernAid.exe','KernAid.exe.sha256','LEGGIMI.txt','KernAid.Maintenance.exe','KernAid.Maintenance.exe.sha256','PROVA.txt')
$gate=$dir+'.exe'
$pin=$dir+'.sha256'
$broker=Join-Path $dir 'KernAid.Maintenance.exe'
function Confirm-KernAidLinkCheck([string]$Expected) {
    & $gate $broker $Expected
    if($LASTEXITCODE -ne 0){throw "Unexpected link decision. Expected $Expected."}
}
function Confirm-KernAidPackageRejection([string]$Expected) {
    try { & $check -Folder $dir -Profile MaintenanceCandidate | Out-Null }
    catch {if($_.Exception.Message -like $Expected){return} throw}
    throw 'Package check accepted a mismatched fixture.'
}
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    foreach($name in $files){Copy-Item -LiteralPath (Join-Path $source $name) -Destination $dir}
    $digest=(Get-FileHash -LiteralPath $broker -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($pin,$digest,[Text.Encoding]::ASCII)
    & "$fw\csc.exe" /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /r:System.Xaml.dll "/out:$gate" "/resource:$pin,Broker.sha256" "/r:$fw\WPF\PresentationFramework.dll" "/r:$fw\WPF\WindowsBase.dll" "/r:$fw\WPF\PresentationCore.dll" "$app\MaintenanceLink.cs" "$PSScriptRoot\MaintenanceLinkTests.cs"
    if($LASTEXITCODE -ne 0){throw 'Link test compilation failed.'}
    Confirm-KernAidLinkCheck accept
    [IO.File]::WriteAllText("$broker.config",'<configuration/>')
    Confirm-KernAidLinkCheck reject
    Confirm-KernAidPackageRejection 'Unexpected file count*'
    Remove-Item -LiteralPath "$broker.config"
    $bytes=[IO.File]::ReadAllBytes($broker)
    $bytes[-1]=$bytes[-1] -bxor 1
    [IO.File]::WriteAllBytes($broker,$bytes)
    Confirm-KernAidPackageRejection 'Binary digest mismatch*'
    $digest=(Get-FileHash -LiteralPath $broker -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$broker.sha256","$digest  KernAid.Maintenance.exe",[Text.Encoding]::ASCII)
    Confirm-KernAidPackageRejection 'The administrative component is not the one pinned*'
    Confirm-KernAidLinkCheck reject
    Write-Output 'PASS original pair accepted, extra config and changed maintenance binary rejected even with regenerated checksum. No UAC or host inventory.'
} finally {
    if((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link in test directory.'}
    foreach($name in ($files+@('KernAid.Maintenance.exe.config'))){
        $path=Join-Path $dir $name
        if(Test-Path -LiteralPath $path -PathType Leaf){Remove-Item -LiteralPath $path}
    }
    foreach($path in @($gate,$pin)){if(Test-Path -LiteralPath $path -PathType Leaf){Remove-Item -LiteralPath $path}}
    [IO.Directory]::Delete($dir,$false)
}
