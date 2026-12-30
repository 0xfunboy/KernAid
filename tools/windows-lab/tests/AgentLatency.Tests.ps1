#requires -Version 7.2
# Offline C#5 routing regression. No Hyper-V, guest, credentials, signing or remote calls.
# Compare requires the isolated P80-S1 source snapshot. Times are synthetic wall times,
# including parallel specialist waits. Regression checks use call counts, not a time SLA.
[CmdletBinding()]
param(
    [ValidateSet('P80','Current','Compare')][string]$Mode='Current',
    [ValidateRange(1,9)][int]$Iterations=3,
    [ValidateRange(10,500)][int]$DelayMs=80
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$road='D:\ailab\TestData\KernAid-0.2.0\Roadmap'
$entry=Get-Item -LiteralPath $road
while($entry) {
    if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link.'}
    $entry=$entry.Parent
}
$work=Join-Path $road ("AgentLatency-"+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $work){throw 'Need a fresh test directory.'}
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','ContainerInherit, ObjectInherit','None','Allow'))
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($work),$acl)
$apps=@{
    P80="$road\KernAid-Signing\P80-S1\apps\portable-windows"
    Current=(Get-Item -LiteralPath "$PSScriptRoot\..\..\..\apps\portable-windows").FullName
}
$builds=if($Mode -eq 'Compare'){'P80','Current'}else{$Mode}
$oldTemp=$env:TEMP
$oldTmp=$env:TMP
Push-Location -LiteralPath $work
try {
    $env:TEMP=$env:TMP=$work
    $fw=Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
    $refs=@('/r:System.Security.dll','/r:System.Management.dll','/r:System.Web.Extensions.dll','/r:System.Xaml.dll',
        "/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationFramework.dll","/r:$fw\WPF\PresentationCore.dll")
    $refs+=@(& "$($apps.Current)\winrt-references.ps1")
    $summary=foreach($build in $builds) {
        $app=$apps[$build]
        $exe="$work\$build.exe"
        $sources=(Get-ChildItem -LiteralPath $app -File -Filter '*.cs').FullName
        $options=@('/nologo','/target:exe','/platform:x64','/langversion:5','/codepage:65001','/warnaserror+',
            '/main:KernAid.Portable.AgentLatency',"/out:$exe","/resource:$app\Window.xaml,Window.xaml")
        & "$fw\csc.exe" @options @refs @sources "$PSScriptRoot\AgentLatency.cs" | Out-Host
        if($LASTEXITCODE){throw "$build compilation failed."}
        $lines=@(& $exe $Iterations $DelayMs)
        if($LASTEXITCODE -or $lines.Count -ne 3*$Iterations){throw "$build benchmark failed."}
        $lines | Set-Content -LiteralPath "$work\$build.jsonl" -Encoding utf8
        $rows=@($lines | ConvertFrom-Json)
        foreach($scenario in 'complete','mixed','incomplete') {
            $samples=@($rows | Where-Object scenario -eq $scenario)
            if($samples.Count -ne $Iterations){throw "Missing samples for $build $scenario."}
            foreach($sample in $samples) {
                $rounds=$sample.result.rounds
                foreach($round in $rounds) {
                    $direct=$build -eq 'Current' -and ($scenario -eq 'complete' -or
                        ($scenario -eq 'mixed' -and $round.topic -eq 'print'))
                    if($direct) {
                        if($round.calls -ne 1 -or $round.menu -ne 1 -or $round.immediate -ne 1) {
                            throw "$build $scenario $($round.topic) expected a single menu-based answer."
                        }
                    } elseif($round.specialists -ne 2 -or $round.plans -ne 0 -or $round.immediate -ne 0) {
                        throw "$build $scenario $($round.topic) lost a fallback check."
                    }
                }
            }
            $times=@($samples.result.elapsedMs | Sort-Object)
            $median=($times[[math]::Floor(($Iterations-1)/2)]+$times[[math]::Floor($Iterations/2)])/2
            [pscustomobject]@{build=$build;scenario=$scenario;delayMs=$DelayMs;iterations=$Iterations;
                planner=$sample.result.planner;print=$rounds[0].calls;search=$rounds[1].calls;
                total=$sample.result.calls;medianMs=$median}
        }
    }
    $summary | ConvertTo-Json | Set-Content -LiteralPath "$work\summary.json" -Encoding utf8
    Write-Host "Synthetic benchmark in $work"
    $summary
} finally {
    $env:TEMP=$oldTemp
    $env:TMP=$oldTmp
    Pop-Location
}
