#requires -Version 7.2
# Pure, local contracts. No guest, Hyper-V calls, profile or cloud.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root='D:\ailab\KernAid-RC12-Lab\tmp'
$fw=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$app=(Get-Item -LiteralPath "$PSScriptRoot\..\..\..\apps\portable-windows").FullName
$m="$app\maintenance"
$csc="$fw\csc.exe"
$refs=@('/r:System.Security.dll','/r:System.Management.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
    "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
foreach($dir in 'D:\ailab','D:\ailab\KernAid-RC12-Lab',$root){
    if((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked lab path'}
}
$here=$PSScriptRoot
$before=$env:TEMP,$env:TMP
try{
    $env:TEMP=$env:TMP=$root
    $temp=Join-Path $root ('Integrity-tests-'+[guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $temp -ErrorAction Stop)
    & $csc /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /main:KernAid.Maintenance.IntegrityAuthorityTests "/define:KERNAID_INTEGRITY_LAB;KERNAID_INTEGRITY_TRIAL;KERNAID_INTEGRITY_TESTS" "/out:$temp\AuthorityTests.exe" @refs "$m\*.cs" "$m\tests\IntegrityCheckTests.cs" "$here\IntegrityTrial.cs" "$here\IntegrityAuthorityTests.cs"
    if ($LASTEXITCODE -ne 0){throw 'Authority compile'}
    & "$temp\AuthorityTests.exe"
    if ($LASTEXITCODE -ne 0){throw 'Authority tests'}
    $rtrefs=@(& "$app\winrt-references.ps1")
    & $csc /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /main:KernAid.Portable.IntegrityChatTests "/define:KERNAID_INTEGRITY_TESTS;KERNAID_INTEGRITY_INTENT" "/out:$temp\IntentTests.exe" @refs @rtrefs "$app\*.cs" "$here\IntegrityChat.cs" "$here\IntegrityChatTests.cs"
    if($LASTEXITCODE){throw 'Chat tests compile'}
    & "$temp\IntentTests.exe"
    if($LASTEXITCODE){throw 'Chat tests'}
}finally{$env:TEMP,$env:TMP=$before}
