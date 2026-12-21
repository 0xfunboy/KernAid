[CmdletBinding()]
param([switch]$HostChecks, [switch]$SearchChecks, [switch]$LiveSynthetic)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$fw = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$csc = Join-Path $fw 'csc.exe'
$base = (Get-Item -LiteralPath "$PSScriptRoot\..\..").FullName
$work = Join-Path $base 'target\portable-qa'
New-Item -ItemType Directory -Force -Path $work | Out-Null
if (Test-Path -LiteralPath "$work\Gemrouter.private") {throw 'Use a keyless test directory.'}
$refs = @('/r:System.Management.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
    "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
function Invoke-KernAidTest {
    param([string]$Suite, [string[]]$Flags = @())
    $exe = Join-Path $work "$Suite.exe"
    & $csc /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ "/main:KernAid.Portable.$Suite" "/out:$exe" "/resource:$PSScriptRoot\Window.xaml,Window.xaml" @refs "$PSScriptRoot\*.cs" "$PSScriptRoot\tests\*.cs"
    if ($LASTEXITCODE -ne 0) {throw "Compilation failed for $Suite."}
    & $exe @Flags
    if ($LASTEXITCODE -ne 0) {throw "$Suite failed with code $LASTEXITCODE."}
}
Invoke-KernAidTest 'OfflineWindowTests' @($work,'diagnostics')
$placeholder = Join-Path $work 'fixture.sha256'
[IO.File]::WriteAllText($placeholder,('0'*64),[Text.Encoding]::ASCII)
$ordinaryRefs=$refs
try {
    $refs += "/resource:$placeholder,Broker.sha256"
    Invoke-KernAidTest 'OfflineWindowTests' @($work,'candidate')
} finally { $refs=$ordinaryRefs }
Invoke-KernAidTest 'AgentTests'
if ($SearchChecks) { Invoke-KernAidTest 'KnowledgeTests' @('--live') }
else { Invoke-KernAidTest 'KnowledgeTests' }
# The maintenance suite has its own entry point, no UAC manifest and
# disposable fixtures. It never invokes an installed service or driver.
$m = Join-Path $PSScriptRoot 'maintenance'
$test = Join-Path $work 'MaintenanceTests.exe'
& $csc /nologo /target:exe /platform:x64 /langversion:5 /codepage:65001 /warnaserror+ /main:KernAid.Maintenance.IsolatedTests "/out:$test" "/resource:$m\Maintenance.xaml,Maintenance.xaml" @refs /r:System.Security.dll "$m\*.cs" "$m\tests\*.cs"
if ($LASTEXITCODE -ne 0) {throw 'Compilation failed for maintenance tests.'}
& $test $work
if ($LASTEXITCODE -ne 0) {throw 'Isolated maintenance tests failed.'}
if ($HostChecks) {
    Invoke-KernAidTest 'CollectorTests'
    Invoke-KernAidTest 'DesktopTests' @($work)
}
if ($LiveSynthetic) {
    if (!$env:KERNAID_PRIVATE_GEMROUTER_KEY_FILE) { throw 'Set the external private testing profile location.' }
    Invoke-KernAidTest 'AgentTests' @('--live-synthetic')
    if ($SearchChecks) { Invoke-KernAidTest 'AgentTests' @('--live-search-synthetic') }
}
