#requires -Version 7.2
# Pure, local contracts. No guest, Hyper-V calls, profile or cloud.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root='D:\ailab\KernAid-RC13-Lab\tmp'
$fw=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$app=(Get-Item -LiteralPath "$PSScriptRoot\..\..\..\apps\portable-windows").FullName
$m="$app\maintenance"
$csc="$fw\csc.exe"
$refs=@('/r:System.Security.dll','/r:System.Management.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
    "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
foreach($dir in 'D:\ailab','D:\ailab\KernAid-RC13-Lab',$root){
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
    $env:TEMP=$env:TMP=$temp
    $pin=Join-Path $temp 'ControllerPin.cs'
    $key=[Security.Cryptography.RSA]::Create(3072)
    try{$mod=[Convert]::ToBase64String($key.ExportParameters($false).Modulus)}finally{$key.Dispose()}
    [IO.File]::WriteAllText($pin,'namespace KernAid { internal static class ControllerPin { internal const string Modulus="'+$mod+'"; } }')
    & $csc /nologo /target:winexe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /main:KernAid.Maintenance.ConsoleWindow /define:KERNAID_INTEGRITY_PRIVATE "/out:$temp\KernAid.Maintenance.exe" "/resource:$m\Maintenance.xaml,Maintenance.xaml" @refs "$m\*.cs" $pin
    if($LASTEXITCODE){throw 'Maintenance compile'}
    $rtrefs=@(& "$app\winrt-references.ps1")
    $placeholder = Join-Path $temp 'fixture.sha256'
    [IO.File]::WriteAllText($placeholder,(Get-FileHash "$temp\KernAid.Maintenance.exe").Hash.ToLowerInvariant(),[Text.Encoding]::ASCII)
    & $csc /nologo /target:winexe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /main:KernAid.Portable.Desktop /define:KERNAID_INTEGRITY_PRIVATE "/out:$temp\KernAid.exe" "/resource:$app\Window.xaml,Window.xaml" "/resource:$placeholder,Broker.sha256" @refs @rtrefs "$app\*.cs" $pin
    if($LASTEXITCODE){throw 'Agent compile'}
    "PASS controlled pair build"
    $controller=Join-Path $here 'ControllerTests.cs'
    $brokerSources=@(Get-ChildItem "$m\*.cs" | Where-Object Name -ne 'ConsoleWindow.cs' | ForEach-Object FullName)
    & $csc /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /main:KernAid.Tests.ControllerTests '/define:KERNAID_INTEGRITY_PRIVATE;KERNAID_INTEGRITY_TESTS' "/out:$temp\ControllerTests.exe" "/resource:$app\Window.xaml,Window.xaml" "/resource:$placeholder,Broker.sha256" @refs @rtrefs "$app\*.cs" @brokerSources $pin $controller
    if($LASTEXITCODE){throw 'Test compile'}
    & "$temp\ControllerTests.exe"
    if($LASTEXITCODE){throw 'Test run'}
}finally{$env:TEMP,$env:TMP=$before}
