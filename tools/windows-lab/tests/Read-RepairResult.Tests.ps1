#requires -Version 7.2
# Read-only fixture. All management calls are intercepted in this scope.
if($MyInvocation.InvocationName -eq '.'){throw 'Run the monitor fixture as a script.'}
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$monitor="$PSScriptRoot\..\Read-RepairResult.ps1"
$uuid='5EC11988-C299-459C-A80C-D6A5723BFDC2'
$device='Microsoft:2A34B1C2-FD73-4043-8A5B-DD2159BC743F'
$nonce='0123456789abcdef0123456789abcdef'
$key='KernAid.Lab.v1.Repair'
$fake=@{
    Computer=[pscustomobject]@{Name=$uuid;ElementName='KernAid-LAB';EnabledState=2}
    Exchange=[pscustomobject]@{SystemName=$uuid;DeviceID=$device;EnabledState=2;GuestExchangeItems=@()}
    Mode='normal';Reads=0;Polls=0;Next=[Collections.Generic.Queue[string]]::new()
}
function Assert-RepairFixture([bool]$Test,[string]$Label){
    if(!$Test){throw "Repair monitor fixture failed. $Label"}
}
function New-RepairRow([string]$Value,[string]$Name=$key){
    return '<INSTANCE CLASSNAME="Msvm_KvpExchangeDataItem">' +
        '<PROPERTY NAME="Caption" TYPE="string"/>' +
        '<PROPERTY NAME="Data" TYPE="string"><VALUE>'+$Value+'</VALUE></PROPERTY>' +
        '<PROPERTY NAME="Name" TYPE="string"><VALUE>'+$Name+'</VALUE></PROPERTY>' +
        '<PROPERTY NAME="Source" TYPE="uint16"><VALUE>1</VALUE></PROPERTY></INSTANCE>'
}
function Get-CimInstance {
    [CmdletBinding()]param($Namespace,$ClassName,$Filter,$OperationTimeoutSec)
    if($Namespace -ne 'root\virtualization\v2' -or $ClassName -cne 'Msvm_ComputerSystem' -or
        $Filter -ne "Name='$uuid'" -or $OperationTimeoutSec -notin 1..5){throw 'Wrong target.'}
    $fake.Reads++
    if($fake.Mode -eq 'provider'){throw 'UNRELATED_PRIVATE'}
    if($fake.Mode -eq 'duplicate'){$fake.Computer}
    $fake.Computer
}
function Get-CimAssociatedInstance {
    [CmdletBinding()]param($InputObject,$ResultClassName,$OperationTimeoutSec)
    if($InputObject -ne $fake.Computer -or $ResultClassName -cne 'Msvm_KvpExchangeComponent' -or
        $OperationTimeoutSec -notin 1..5){throw 'Wrong association.'}
    if($fake.Next.Count){$fake.Exchange.GuestExchangeItems=@($fake.Next.Dequeue())}
    if($fake.Mode -eq 'late'){[Threading.Thread]::Sleep(1050)}
    if($fake.Mode -eq 'duplicateKvp'){$fake.Exchange}
    $fake.Exchange
}
function Invoke-CimMethod {throw 'No CIM writes allowed.'}
function Start-Sleep([int]$Milliseconds) {
    if($Milliseconds -lt 1 -or $Milliseconds -gt 750 -or ++$fake.Polls -gt 8){throw 'Poll count or duration incorrect.'}
    if($fake.Mode -eq 'timeout'){[Threading.Thread]::Sleep(1050)}
}
function Assert-RepairRejected([string]$Why,[string]$Id=$nonce,[int]$Wait=0,[string]$Expected=''){
    $output=[Collections.Generic.List[object]]::new()
    try {& $monitor -Session $Id -WaitSeconds $Wait | ForEach-Object {$output.Add($_)}}
    catch {
        Assert-RepairFixture ($output.Count -eq 0) "Partial result for $Why"
        Assert-RepairFixture (!$_.Exception.Message.Contains('UNRELATED_PRIVATE')) "Guest value disclosed for $Why"
        if($Expected){Assert-RepairFixture ($_.Exception.Message.Contains($Expected)) "Unexpected failure for $Why"}
        return
    }
    throw "Accepted invalid repair status. $Why"
}

$status="v1|$nonce|FINISHED|0|65535"
$row=New-RepairRow $status
$old=New-RepairRow $status.Replace($nonce,('b'*32))
$other=New-RepairRow 'UNRELATED_PRIVATE' 'KernAid.Lab.v1.Result'
$job=New-RepairRow 'UNRELATED_PRIVATE' 'KernAid.Lab.v1.Job'
foreach($invalidId in $nonce.ToUpperInvariant(),$nonce.Substring(1),($nonce+[char]10),'0123456789012345678901234567890g'){
    Assert-RepairRejected 'session format' $invalidId
}
Assert-RepairRejected 'invalid wait' $nonce 901
Assert-RepairFixture ($fake.Reads -eq 0) 'argument validation before CIM'
foreach($phase in 'PLAN','PREPARED','APPROVED','APPLYING','VERIFIED','RESTORING','RESTORED','FAILED','CANCELLED','FINISHED'){
    $fake.Exchange.GuestExchangeItems=@($other,(New-RepairRow "v1|$nonce|$phase|99999|65535"),$job)
    $result=@(& $monitor -Session $nonce)
    Assert-RepairFixture ($result.Count -eq 1 -and $result[0].Session -ceq $nonce -and $result[0].Stage -ceq $phase -and
        $result[0].Code -eq 99999 -and $result[0].Flags -eq 65535 -and
        ($result[0].PSObject.Properties.Name -join ',') -ceq 'Session,Stage,Code,Flags') "single reading $phase"
}
foreach($values in @(),@($other,$job),@($old),@($row,$old),@($row,$row)){
    $fake.Exchange.GuestExchangeItems=$values
    Assert-RepairRejected 'absent, stale or duplicate row'
}
foreach($invalid in 'finished|0|0','OTHER|0|0','FINISHED|100000|0','FINISHED|0|65536','FINISHED|0|-1',
    'FINISHED|1|0 ','FINISHED|0|0|1','FINISHED|01|2','FINISHED|+1|3','FINISHED|١|1',
    'RECONCILED|0|65535','RECONCILED|4|65535','RECONCILED|3|65534','RECONCILED|01|65535','reconciled|1|65535',
    'FAILED|1|UNRELATED_PRIVATE',('PLAN|0|1'+[char]10)){
    $fake.Exchange.GuestExchangeItems=@(New-RepairRow "v1|$nonce|$invalid")
    Assert-RepairRejected 'payload grammar'
}
foreach($bad in $row.Replace('>1</VALUE>','>0</VALUE>'),$row.Replace($key,$key.ToLowerInvariant()),
    $row.Replace('TYPE="uint16"','TYPE="string"'),$row.Replace($status,"<X>$status</X>"),
    $row.Replace('NAME="Caption"','NAME="data"'),$row.Replace($status,"<![CDATA[$status]]>"),
    ('<!DOCTYPE INSTANCE>'+$row),'<INSTANCE>UNRELATED_PRIVATE',($row+(' '*32769))){
    $fake.Exchange.GuestExchangeItems=@($bad)
    Assert-RepairRejected 'unsafe or ambiguous XML'
}
$fake.Exchange.GuestExchangeItems=@($row)
foreach($mode in 'provider','duplicate','duplicateKvp'){
    $fake.Mode=$mode
    Assert-RepairRejected $mode
}
$fake.Mode='normal'
foreach($test in @('Computer','Name','other'),@('Computer','ElementName','other'),@('Computer','EnabledState',3),
    @('Exchange','SystemName','other'),@('Exchange','DeviceID','other'),@('Exchange','EnabledState',3)){
    $object=$fake[$test[0]]
    $field=$test[1]
    $original=$object.$field
    $object.$field=$test[2]
    Assert-RepairRejected "unexpected $field"
    $object.$field=$original
}
foreach($terminal in 'FAILED|110','CANCELLED|2','FINISHED|0','RECONCILED|1','RECONCILED|2','RECONCILED|3'){
    $end,$code=$terminal.Split('|')
    $fake.Polls=0
    foreach($item in $old,$other,($row.Replace('FINISHED','APPROVED')),($row.Replace('FINISHED','APPROVED')),
        ($row.Replace('FINISHED','RESTORED')),($row.Replace('FINISHED|0',$terminal))){
        $fake.Next.Enqueue($item)
    }
    $stream=@(& $monitor -Session $nonce -WaitSeconds 8 -Verbose 4>&1)
    Assert-RepairFixture ($fake.Polls -eq 5 -and $stream.Count -eq 4 -and $stream[-1].Stage -ceq $end -and
        $stream[-1].Code -eq [int]$code -and $stream[-1].Flags -eq 65535 -and
        ($stream | Out-String) -notmatch 'UNRELATED_PRIVATE') "wait and deduplicate $end"
}
$fake.Polls=0
$fake.Mode='timeout'
$fake.Exchange.GuestExchangeItems=@($row.Replace('FINISHED','RESTORING'))
Assert-RepairRejected 'timeout' $nonce 1 'Stage RESTORING, code 0, flags 65535.'
$fake.Mode='late'
$fake.Exchange.GuestExchangeItems=@($row)
Assert-RepairRejected 'terminal response after deadline' $nonce 1 'timed out'
Write-Output 'PASS repair monitor fixture. Pinned read-only CIM, KVP isolation, bounded validation, stale sessions, terminal states and deadlines.'
