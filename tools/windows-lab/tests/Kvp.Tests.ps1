#requires -Version 7.2
# All CIM calls are local stubs. Run with pwsh -File, never dot-source.
if ($MyInvocation.InvocationName -eq '.') {throw 'Run the KVP fixture as a script.'}
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\Kvp.ps1"

function Assert-KvpFixture {
    param([bool]$Passed, [string]$Reason)
    if (!$Passed) {throw "KVP fixture failed. $Reason"}
}
function Assert-KvpRejection {
    param([scriptblock]$Action, [string]$Reason)
    try { $null = & $Action }
    catch {
        if ($_.Exception.Message.Contains('UNRELATED_PRIVATE')) {throw 'Unexpected value in KVP error.'}
        return
    }
    throw "KVP fixture accepted $Reason."
}
function New-KvpFixtureRow {
    param([string]$Key, [string]$Data, [int]$Source = 1)
    return '<INSTANCE CLASSNAME="Msvm_KvpExchangeDataItem">' +
        '<PROPERTY NAME="Name" TYPE="string"><VALUE>' + $Key + '</VALUE></PROPERTY>' +
        '<PROPERTY NAME="Data" TYPE="string"><VALUE>' + $Data + '</VALUE></PROPERTY>' +
        '<PROPERTY NAME="Source" TYPE="uint16"><VALUE>' + $Source + '</VALUE></PROPERTY></INSTANCE>'
}

$uuid = '5EC11988-C299-459C-A80C-D6A5723BFDC2'
$component = '2A34B1C2-FD73-4043-8A5B-DD2159BC743F'
$nonce = 'a' * 32
$probe = "v1|$nonce|probe|" + ('0' * 64)
$suite = 'v1|' + ('b' * 32) + '|suite|' + ('D' * 64)
$network = 'v1|' + ('1' * 32) + '|network|' + ('9' * 64)
$stop = 'v1|' + ('c' * 32) + '|stop|' + ('0' * 64)
$result = "v1|$nonce|NET_WAIT|0|1,0,0"
$key = 'KernAid.Lab.v1.Result'
$other = New-KvpFixtureRow 'Other' 'UNRELATED_PRIVATE'
$row = New-KvpFixtureRow $key $result
$fake = @{
    Machine = [pscustomobject]@{Name=$uuid; ElementName='KernAid-LAB'; EnabledState=2}
    Adapter = [pscustomobject]@{SystemName=$uuid; DeviceID="Microsoft:$component"; EnabledState=2; GuestExchangeItems=@($other,$row)}
    Settings = [pscustomobject]@{InstanceID="Microsoft:$uuid\$component"; HostExchangeItems=@()}
    Service = [pscustomobject]@{Id='local'}
    Writes = [Collections.Generic.List[string]]::new()
    Mode = 'normal'
    Polls = 0
}
function Get-CimInstance {
    [CmdletBinding()]
    param($Namespace,$ClassName,$Filter,$InputObject,$OperationTimeoutSec)
    if ($InputObject -eq 'mockJob') {
        $fake.Polls++
        return [pscustomobject]@{JobState=7;ErrorCode=([int]($fake.Mode -eq 'failed'))}
    }
    if ($Namespace -ne 'root\virtualization\v2') {throw 'Unexpected namespace'}
    if ($ClassName -eq 'Msvm_ComputerSystem' -and $Filter -eq "Name='$uuid'") {return $fake.Machine}
    if ($ClassName -eq 'Msvm_VirtualSystemManagementService') {return $fake.Service}
    throw 'Unexpected instance query.'
}
function Get-CimAssociatedInstance {
    [CmdletBinding()]
    param($InputObject,$ResultClassName,$OperationTimeoutSec)
    if ($InputObject -eq $fake.Machine -and $ResultClassName -eq 'Msvm_KvpExchangeComponent') {return $fake.Adapter}
    if ($InputObject -eq $fake.Adapter -and $ResultClassName -eq 'Msvm_KvpExchangeComponentSettingData') {return $fake.Settings}
    throw 'Unexpected association.'
}
function Invoke-CimMethod {
    [CmdletBinding()]
    param($InputObject, $MethodName, $Arguments, $OperationTimeoutSec)
    Assert-KvpFixture ($InputObject -eq $fake.Service -and $Arguments.TargetSystem -eq $fake.Machine -and
        $Arguments.DataItems -is [string[]] -and $Arguments.DataItems.Count -eq 1) 'CIM target and parameter contract'
    $fake.Writes.Add($MethodName)
    if ($fake.Mode -eq 'rejected') {return [pscustomobject]@{ReturnValue=32768}}
    if ($fake.Mode -eq 'failed') {return [pscustomobject]@{ReturnValue=4096;Job='mockJob'}}
    if ($MethodName -eq 'RemoveKvpItems') {
        Assert-KvpFixture ($Arguments.DataItems[0].Contains('<VALUE>KernAid.Lab.v1.Job</VALUE>')) 'fixed removal key'
        $fake.Settings.HostExchangeItems=@()
    } elseif ($fake.Mode -eq 'changed') {
        $fake.Settings.HostExchangeItems=@(New-KvpFixtureRow 'KernAid.Lab.v1.Job' $network 0)
    } else {
        $fake.Settings.HostExchangeItems=$Arguments.DataItems
    }
    if ($fake.Mode -eq 'async') {return [pscustomobject]@{ReturnValue=4096;Job='mockJob'}}
    return [pscustomobject]@{ReturnValue=0}
}

Assert-KvpFixture ($null -eq (Get-KernAidExchange -Direction Host)) 'empty host mailbox'
Assert-KvpFixture ((Get-KernAidExchange -Direction Guest) -ceq $result) 'result only'
Assert-KvpFixture ($null -eq (Read-KernAidKvpItem -Items $other -Direction Guest)) 'ignore unrelated key'
foreach ($invalid in @($suite.ToLowerInvariant(),$probe.ToUpperInvariant(),$probe.Replace('probe','other'),
    $probe.Replace('probe','network'),$suite.Replace('suite','stop'),"$probe ",($probe+[char]10),$result)) {
    Assert-KvpRejection {Set-KernAidJob -Value $invalid -Previous ''} 'invalid job language'
}
foreach ($invalid in @($result.ToLowerInvariant(),$result.Replace('1,0,0','1,,0'),$result.Replace('1,0,0','-1'),
    $result.Replace('1,0,0','UNRELATED_PRIVATE'),$result.Replace('NET_WAIT','INVALID!'),($result+('8'*361)))) {
    $badRow = New-KvpFixtureRow $key $invalid
    Assert-KvpRejection {Read-KernAidKvpItem -Direction Guest -Items $badRow} 'malformed result'
}
foreach ($badRow in @($row.Replace('>1</VALUE>','>0</VALUE>'),$row.Replace($key,$key.ToLowerInvariant()),
    $row.Replace('>1</VALUE>','><x>1</x></VALUE>'),('<!DOCTYPE INSTANCE>'+$row),'<INSTANCE>',($row+(' '*32769)))) {
    Assert-KvpRejection {Read-KernAidKvpItem -Direction Guest -Items $badRow} 'untrusted envelope'
}
Assert-KvpRejection {Read-KernAidKvpItem -Items @($row,$row) -Direction Guest} 'duplicate keys'
$fake.Machine.EnabledState=3
Assert-KvpRejection {Set-KernAidJob -Value $probe -Previous ''} 'VM offline'
$fake.Machine.EnabledState=2
$fake.Machine.ElementName='Other'
Assert-KvpRejection {Set-KernAidJob -Value $probe -Previous ''} 'wrong name'
$fake.Machine.ElementName='KernAid-LAB'
$fake.Machine.Name=[guid]::Empty.ToString()
Assert-KvpRejection {Set-KernAidJob -Value $probe -Previous ''} 'wrong UUID'
$fake.Machine.Name=$uuid
$fake.Adapter.EnabledState=3
Assert-KvpRejection {Set-KernAidJob -Value $probe -Previous ''} 'disabled exchange'
$fake.Adapter.EnabledState=2
Assert-KvpFixture ($fake.Writes.Count -eq 0) 'no writes from invalid inputs'
Assert-KvpFixture ($null -eq (Set-KernAidJob -Value $probe -Previous '')) 'publish without returning guest data'
Assert-KvpFixture ((Get-KernAidExchange -Direction Host) -ceq $probe) 'probe round trip'
Assert-KvpRejection {Set-KernAidJob -Value $suite -Previous ''} 'stale add'
Assert-KvpRejection {Remove-KernAidJob -Previous $suite} 'stale removal'
Assert-KvpFixture ($fake.Writes.Count -eq 1) 'stale identities rejected before CIM write'
$fake.Mode='async'
Set-KernAidJob -Value $suite -Previous $probe
Assert-KvpFixture ($fake.Polls -eq 1) 'async status read'
$fake.Mode='normal'
Remove-KernAidJob -Previous $suite
Assert-KvpFixture ($null -eq (Get-KernAidExchange -Direction Host)) 'remove round trip'
Assert-KvpFixture (($fake.Writes -join ',') -ceq 'AddKvpItems,ModifyKvpItems,RemoveKvpItems') 'CIM dispatch'
foreach ($mode in 'failed','rejected','changed') {
    $fake.Mode=$mode
    Assert-KvpRejection {Set-KernAidJob -Value $stop -Previous ''} 'failed or conflicting update'
}
Assert-KvpFixture ($fake.Writes.Count -eq 6 -and (Get-KernAidExchange -Direction Host) -ceq $network) 'preserve third state and never replay'
Write-Output 'PASS KVP mock. Pinned target, message format, source, XML, stale jobs, async completion and third-state handling.'
