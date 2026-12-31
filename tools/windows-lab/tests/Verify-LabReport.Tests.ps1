#requires -Version 7.2
# In-memory records only. No Hyper-V, physical report, network or file writes.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$validator = "$PSScriptRoot\..\Verify-LabReport.ps1"
. $validator

function New-RunFixture {
    . "$PSScriptRoot\..\LabHost.ps1"
    $start = [datetime]::new(2026,1,2,3,4,5,[DateTimeKind]::Utc)
    $plan = [ordered]@{
        utc=$start.ToString('o'); target=$vmId; action='Run'
        before=@{
            Name='KernAid-LAB'; State='Running'; Connected=0; VHDXCount=3; Checkpoints=@('base','clean')
            DVD=@([IO.Path]::GetFileName($controlDisc),[IO.Path]::GetFileName($qaDisc))
        }
        evidence='media'; risk='network'; backup='checkpoint'; validate='counters'; rollback='disconnect'
    }
    $plan | ConvertTo-Json -Depth 4 -Compress
    $a='a'*32
    $b='b'*32
    $c='c'*32
    $records = @(
        "pending v1|$a|probe|$($pins.probe)"
        "reply v1|$a|READY|0|-"
        'cleanup job absent'
        'verified offline and job absent'
        "pending v1|$b|suite|$($pins.suite)"
        "reply v1|$b|RUNNING|0|-"
        "reply v1|$b|RUNNING|0|1"
        "reply v1|$b|RUNNING|0|4"
        "reply v1|$b|DONE|0|0,0,0,0,0,0,0,0,97,8,5,85,3750,3760,10,31,1,79,2,5"
        'cleanup job absent'
        'verified offline and job absent'
        "pending v1|$c|network|$($pins.network)"
        "reply v1|$c|RUNNING|0|-"
        "reply v1|$c|WAIT_NET|0|1,0,0,1,110"
        'network attach temporary Default Switch'
        "reply v1|$c|DONE|0|0,1,4,1,1,1,0"
        'network offline confirmed'
        'cleanup job absent'
        'verified offline and job absent'
    )
    $offset = 0
    foreach ($record in $records) {
        $offset += 2
        $event,$detail = $record.Split(' ',2)
        [ordered]@{utc=$start.AddSeconds($offset).ToString('o'); event=$event; detail=$detail} | ConvertTo-Json -Compress
    }
}

function Assert-Rejected([string]$Case,[string[]]$Records) {
    try {$null = Get-KernAidRunSummary -Lines $Records}
    catch {return}
    throw "Invalid fixture accepted for $Case."
}
function Assert-ChangedLineRejected([int]$Index,[string]$From,[string]$To) {
    $copy = $good.Clone()
    $copy[$Index] = $copy[$Index].Replace($From,$To)
    if ($copy[$Index] -ceq $good[$Index]) {throw "Fixture at $Index unchanged."}
    Assert-Rejected "line $Index, field $From" $copy
}

$good = @(New-RunFixture)
$vmId = 'unchanged'
$result = Get-KernAidRunSummary -Lines $good
if ($vmId -ne 'unchanged' -or $result.Report -cne 'Synthetic' -or $result.GroupsPassed -ne 8 -or
    $result.TotalSeconds -ne 38 -or $result.ProbeSeconds -ne 2 -or $result.SuiteSeconds -ne 8 -or
    $result.NetworkSeconds -ne 8 -or $result.SwitchSeconds -ne 4 -or !$result.OfflineCleanupRecorded -or
    $result.CpuLoadPercent -ne 97 -or $result.CpuIdlePercent -ne 8 -or !$result.PnpComplete -or
    $result.Devices -ne 79 -or $result.DeviceFaults -ne 2 -or $result.DriverOffers -ne 5 -or
    $result.NetworkPolls -ne 4 -or $result.FunctionalConfirmation) {throw 'Bad Run summary or scope leak.'}

foreach ($index in 0,1,2,3,4,5,9,10,11,12,14,15,16,17,18,19) {
    $short = @(for ($i=0; $i -lt $good.Count; $i++) {if ($i -ne $index) {$good[$i]}})
    Assert-Rejected "missing record $index" $short
}
Assert-Rejected 'appended event' ($good + $good[19])
Assert-Rejected 'multiple reports' ($good + $good)
Assert-Rejected 'oversized record' (@('x'*8193) + $good[1..19])
Assert-Rejected 'malformed JSON' (@('{') + $good[1..19])
Assert-Rejected 'reused job ID across modes' ($good -creplace ('b'*32),('a'*32))
Assert-ChangedLineRejected 0 '"Run"' '"Suite"'
Assert-ChangedLineRejected 0 '"Run"' '"Network","action":"Run"'
Assert-ChangedLineRejected 0 'KernAid-LAB' 'KernAid-LAB-other'
Assert-ChangedLineRejected 0 '5ec11988' '5ec11989'
Assert-ChangedLineRejected 0 '"Connected":0' '"Connected":1'
Assert-ChangedLineRejected 0 '"Connected":0' '"Connected":"0"'
Assert-ChangedLineRejected 0 '"VHDXCount":3' '"VHDXCount":4'
Assert-ChangedLineRejected 0 'KernAid-Control' 'other-control'
Assert-ChangedLineRejected 0 'KernAid-PRIVATE' 'other-QA'
Assert-ChangedLineRejected 1 'probe|' 'stop|'
Assert-ChangedLineRejected 2 ('a'*32) ('f'*32)
Assert-ChangedLineRejected 2 'READY' 'DONE'
Assert-ChangedLineRejected 2 'READY' 'READY\u0000'
Assert-ChangedLineRejected 3 'job absent' 'retained'
Assert-ChangedLineRejected 4 '2026-' '2025-'
Assert-ChangedLineRejected 4 '0000000Z' '0000000+01:00'
Assert-ChangedLineRejected 5 '|suite|' '|suite|A'
Assert-ChangedLineRejected 8 'RUNNING|0|4' 'RUNNING|0|1'
Assert-ChangedLineRejected 9 'DONE|0|' 'DONE|1|'
Assert-ChangedLineRejected 9 'DONE|0|0,' 'DONE|0|1,'
Assert-ChangedLineRejected 9 '97,8,5' '10,8,5'
Assert-ChangedLineRejected 9 '97,8,5' '20,8,5'
Assert-ChangedLineRejected 9 '97,8,5' '97,0,5'
Assert-ChangedLineRejected 9 '1,79,2,5' '1,79,80,5'
Assert-ChangedLineRejected 9 '1,79,2,5' '0,79,2,5'
Assert-ChangedLineRejected 9 '1,79,2,5' '9999999999,9999999999,9999999999,9999999999'
Assert-ChangedLineRejected 9 '1,79,2,5' '1,79,2,100001'
Assert-ChangedLineRejected 11 'verified' 'cleanup'
Assert-ChangedLineRejected 12 '|network|' '|network|B'
Assert-ChangedLineRejected 14 '1,0,0,1,110' '1,1,0,1,110'
Assert-ChangedLineRejected 15 'Default Switch' 'test switch'
Assert-ChangedLineRejected 16 '0,1,4,1,1,1,0' '0,1,4,1,0,1,0'
Assert-ChangedLineRejected 16 '0,1,4,1,1,1,0' '0,1,4,1,1,1,1'
Assert-ChangedLineRejected 17 'offline confirmed' 'attach temporary Default Switch'
Assert-ChangedLineRejected 18 'cleanup' 'verified'
Assert-ChangedLineRejected 19 'offline and job absent' 'job absent'

# Substitute a different *well-formed* hash. The parser must consult both pins.
foreach ($index in 5,12) {
    $old = [regex]::Match($good[$index],'\|([A-F0-9]{64})"').Groups[1].Value
    Assert-ChangedLineRejected $index $old ('A'*64)
}
$swapped = $good.Clone()
$swapped[14] = $good[15].Replace('03:04:35','03:04:33')
$swapped[15] = $good[14].Replace('03:04:33','03:04:35')
Assert-Rejected 'attachment before WAIT_NET' $swapped

$name = 'KernAid-Channel-'+('a'*32)+'.jsonl'
foreach ($bad in "C:\ailab\TestData\KernAid\Reports\$name","D:\ailab\Reports\$name","D:\ailab\TestData\KernAid\Reports\..\Reports\$name",
    "D:\ailab\TestData\KernAid\Reports\$name.extra","\\host\share\$name",'D:\ailab\TestData\KernAid\Reports\*.jsonl') {
    try {$null = & $validator -Path $bad}
    catch {
        if ($_.Exception.Message -like 'Expected a local KernAid*') {continue}
        throw
    }
    throw 'Accepted a path outside the allowed report set.'
}
Write-Output 'PASS offline Run report, counters, ordered cleanup, pin and nonce checks, network sequence, format and path rejection.'
