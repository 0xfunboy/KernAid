#requires -Version 7.2
# Read-only fixture. All management calls are intercepted in this scope.
if($MyInvocation.InvocationName -eq '.'){throw 'Run the monitor fixture as a script.'}
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$monitor="$PSScriptRoot\..\Read-InterruptionResult.ps1"
$uuid='5EC11988-C299-459C-A80C-D6A5723BFDC2'
$device='Microsoft:2A34B1C2-FD73-4043-8A5B-DD2159BC743F'
$nonce='0123456789abcdef0123456789abcdef'
$key='KernAid.Lab.v1.Interrupt'
$fake=@{
    Computer=[pscustomobject]@{Name=$uuid;ElementName='KernAid-LAB';EnabledState=2}
    Exchange=[pscustomobject]@{SystemName=$uuid;DeviceID=$device;EnabledState=2;GuestExchangeItems=@()}
    Mode='normal';Reads=0;Polls=0;Next=[Collections.Generic.Queue[string]]::new()
}
function Assert-InterruptionFixture([bool]$Test,[string]$Label){
    if(!$Test){throw "Interruption monitor fixture failed. $Label"}
}
function New-InterruptionRow([string]$Value,[string]$Name=$key){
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
function Assert-InterruptionRejected([string]$Why,[string]$Id=$nonce,[int]$Wait=0,[string]$Expected=''){
    $output=[Collections.Generic.List[object]]::new()
    try {& $monitor -Session $Id -WaitSeconds $Wait | ForEach-Object {$output.Add($_)}}
    catch {
        Assert-InterruptionFixture ($output.Count -eq 0) "Partial result for $Why"
        Assert-InterruptionFixture (!$_.Exception.Message.Contains('UNRELATED_PRIVATE')) "Guest value disclosed for $Why"
        if($Expected){Assert-InterruptionFixture ($_.Exception.Message.Contains($Expected)) "Unexpected failure for $Why"}
        return
    }
    throw "Accepted invalid interruption status. $Why"
}

$status="v1|$nonce|FINISHED|0|65535"
$row=New-InterruptionRow $status
$old=New-InterruptionRow $status.Replace($nonce,('b'*32))
$other=New-InterruptionRow 'UNRELATED_PRIVATE' 'KernAid.Lab.v1.Result'
$legacy=New-InterruptionRow $status 'KernAid.Lab.v1.Repair'
$job=New-InterruptionRow 'UNRELATED_PRIVATE' 'KernAid.Lab.v1.Job'
foreach($invalidId in $nonce.ToUpperInvariant(),$nonce.Substring(1),($nonce+[char]10),'0123456789012345678901234567890g'){
    Assert-InterruptionRejected 'session format' $invalidId
}
Assert-InterruptionRejected 'invalid wait' $nonce 901
Assert-InterruptionFixture ($fake.Reads -eq 0) 'argument validation before CIM'
foreach($sample in 'PLAN|0|1','ACTIVE|1|7','INTERRUPTED|2|15','INTERRUPTED|22|15','INTERRUPTED|12|15',
    'INTERRUPTED|13|31','INTERRUPTED|14|63','RECOVERED|60|255','RECOVERED|6|511',
    'FAILED|99999|65535','CANCELLED|2|1','FINISHED|0|65535'){
    $phase,$code,$flags=$sample.Split('|')
    $fake.Exchange.GuestExchangeItems=@($other,$legacy,(New-InterruptionRow "v1|$nonce|$sample"),$job)
    $result=@(& $monitor -Session $nonce)
    Assert-InterruptionFixture ($result.Count -eq 1 -and $result[0].Session -ceq $nonce -and $result[0].Stage -ceq $phase -and
        $result[0].Code -eq [int]$code -and $result[0].Flags -eq [int]$flags -and
        ($result[0].PSObject.Properties.Name -join ',') -ceq 'Session,Stage,Code,Flags') "single reading $phase"
}
foreach($values in @(),@($other,$job),@($legacy),@($old),@($row,$old),@($row,$row)){
    $fake.Exchange.GuestExchangeItems=$values
    Assert-InterruptionRejected 'absent, stale or duplicate row'
}
foreach($invalid in 'finished|0|0','OTHER|0|0','FINISHED|100000|0','FINISHED|0|65536','FINISHED|0|-1',
    'FAILED|0|65535','CANCELLED|0|65535','CANCELLED|1|1','FINISHED|1|65535','FINISHED|0|65534',
    'FINISHED|1|0 ','FINISHED|0|0|1','FINISHED|01|2','FINISHED|+1|3','FINISHED|١|1',
    'RECONCILED|1|65535','APPROVED|0|1','RESTORED|0|1',
    'FAILED|1|UNRELATED_PRIVATE',('PLAN|0|1'+[char]10)){
    $fake.Exchange.GuestExchangeItems=@(New-InterruptionRow "v1|$nonce|$invalid")
    Assert-InterruptionRejected 'payload grammar'
}
foreach($bad in $row.Replace('>1</VALUE>','>0</VALUE>'),$row.Replace($key,$key.ToLowerInvariant()),
    $row.Replace('TYPE="uint16"','TYPE="string"'),$row.Replace($status,"<X>$status</X>"),
    $row.Replace('NAME="Caption"','NAME="data"'),$row.Replace($status,"<![CDATA[$status]]>"),
    ('<!DOCTYPE INSTANCE>'+$row),'<INSTANCE>UNRELATED_PRIVATE',($row+(' '*32769))){
    $fake.Exchange.GuestExchangeItems=@($bad)
    Assert-InterruptionRejected 'unsafe or ambiguous XML'
}
$fake.Exchange.GuestExchangeItems=@($row)
foreach($mode in 'provider','duplicate','duplicateKvp'){
    $fake.Mode=$mode
    Assert-InterruptionRejected $mode
}
$fake.Mode='normal'
foreach($test in @('Computer','Name','other'),@('Computer','ElementName','other'),@('Computer','EnabledState',3),
    @('Exchange','SystemName','other'),@('Exchange','DeviceID','other'),@('Exchange','EnabledState',3)){
    $object=$fake[$test[0]]
    $field=$test[1]
    $original=$object.$field
    $object.$field=$test[2]
    Assert-InterruptionRejected "unexpected $field"
    $object.$field=$original
}
foreach($terminal in 'FAILED|110','CANCELLED|2','FINISHED|0'){
    $end,$code=$terminal.Split('|')
    $fake.Polls=0
    foreach($item in $old,$other,($row.Replace('FINISHED','ACTIVE')),($row.Replace('FINISHED','ACTIVE')),
        ($row.Replace('FINISHED','RECOVERED')),($row.Replace('FINISHED|0',$terminal))){
        $fake.Next.Enqueue($item)
    }
    $stream=@(& $monitor -Session $nonce -WaitSeconds 8 -Verbose 4>&1)
    Assert-InterruptionFixture ($fake.Polls -eq 5 -and $stream.Count -eq 4 -and $stream[-1].Stage -ceq $end -and
        $stream[-1].Code -eq [int]$code -and $stream[-1].Flags -eq 65535 -and
        ($stream | Out-String) -notmatch 'UNRELATED_PRIVATE') "wait and deduplicate $end"
}
$fake.Polls=0
$fake.Mode='timeout'
$fake.Exchange.GuestExchangeItems=@($row.Replace('FINISHED','INTERRUPTED'))
Assert-InterruptionRejected 'timeout' $nonce 1 'Stage INTERRUPTED, code 0, flags 65535.'
$fake.Mode='late'
$fake.Exchange.GuestExchangeItems=@($row)
Assert-InterruptionRejected 'terminal response after deadline' $nonce 1 'timed out'
Write-Output 'PASS interruption monitor fixture. Pinned read-only CIM, KVP isolation, bounded validation, stale sessions, terminal states and deadlines.'

# Import the pure record checks only. The dot-source guard exits before
# resolving or opening media paths, calling Stage or accessing the host.
. "$PSScriptRoot\..\Record-InterruptionResult.ps1" -Revision 1 -ExpectedIso ('B'*64) -Session $nonce
# Parent directories returned by .NET have no provider PSIsContainer note.
Assert-InterruptionPath $PSCommandPath
Assert-InterruptionPath $PSScriptRoot
$badPower=$false
try{$null=ConvertFrom-InterruptionMedia '{"Interruption":true,"Revision":12,"PowerLoss":"false"}'}catch{$badPower=$true}
Assert-InterruptionFixture $badPower 'power trial type coerced'
Assert-InterruptionFixture (ConvertFrom-InterruptionMedia '{"Interruption":true,"Revision":12,"PowerLoss":true}').PowerLoss 'power flag missing'
$media=ConvertFrom-InterruptionMedia '{"Interruption":true,"Revision":3}'
Assert-InterruptionFixture ($media.Interruption -is [bool] -and $media.Interruption -and $media.Revision -eq 3) 'interruption media'
foreach($data in '{}','{"Interruption":false,"Revision":3}','{"Interruption":"true","Revision":3}','{"Interruption":1,"Revision":3}',
    '{"interruption":true,"Revision":3}','{"Interruption":true,"Interruption":false,"Revision":3}',
    '{"Interruption":false,"Interruption":true,"Revision":3}','{"Interruption":true,"Revision":"3"}',
    '{"Interruption":true,"Revision":[3]}','{"Interruption":true,"Revision":3,"revision":3}',
    '{"Interruption":true,"Revision":0}','{"Interruption":true,"Revision":100}'){
    $failed=$false
    try {$null=ConvertFrom-InterruptionMedia $data}catch{$failed=$true}
    Assert-InterruptionFixture $failed 'accepted ordinary or ambiguous media'
}
$boundary=[pscustomobject]@{VM='KernAid-LAB';Slot=3;Mounted=$true;Phase='mounted';Connected=0;Journal='fixture';SHA256='B'*64}
Assert-InterruptionBoundary $boundary 'fixture' ('B'*64)
foreach($pair in @('VM','Other'),@('Slot',1),@('Mounted',$false),@('Phase','eject'),@('Connected',1),
    @('Mounted','false'),@('Connected',$false),@('Slot','3'),@('VM',@('KernAid-LAB')),
    @('Journal','unrelated'),@('SHA256',('C'*64))){
    $field=$pair[0]
    $saved=$boundary.$field
    $boundary.$field=$pair[1]
    $failed=$false
    try {Assert-InterruptionBoundary $boundary 'fixture' ('B'*64)}catch{$failed=$true}
    $boundary.$field=$saved
    Assert-InterruptionFixture $failed "accepted changed $field"
}
$expected='guest','intent','created','pendingBeforeStart','splitSeal','applied','restoringBeforeStop','restoringAfterStop',
    'lostOwnership','freshProcesses','verifiedBackup','explicitUndo','noReplay','serviceRemoved','independentRead','allChecksComplete'
$r=[pscustomobject]@{Session=$nonce;Stage='FINISHED';Code=0;Flags=65535}
Assert-InterruptionFixture (Test-InterruptionResultComplete $r $nonce) 'complete result rejected'
foreach($index in 0..15){
    $flag=1 -shl $index
    $bits=Get-InterruptionChecks $flag
    Assert-InterruptionFixture ($bits.Count -eq 16 -and $bits[$expected[$index]] -and
        @($bits.Values | Where-Object {$_}).Count -eq 1) "incorrect bit $index"
    $r.Flags=65535 -bxor $flag
    Assert-InterruptionFixture (!(Test-InterruptionResultComplete $r $nonce)) "accepted result missing bit $index"
}
$r.Flags=65535
foreach($name in 'PLAN','ACTIVE','INTERRUPTED','RECOVERED','FAILED','CANCELLED','RECONCILED','finished'){
    $r.Stage=$name
    Assert-InterruptionFixture (!(Test-InterruptionResultComplete $r $nonce)) "accepted $name"
    Assert-InterruptionFixture (!(Test-InterruptionTerminal $r $nonce)) "invalid zero-code terminal status $name"
}
foreach($pair in @('CANCELLED',2),@('FAILED',501)){
    $r.Stage,$r.Code=$pair
    Assert-InterruptionFixture (Test-InterruptionTerminal $r $nonce) "not a terminal status $($r.Stage)"
    Assert-InterruptionFixture (!(Test-InterruptionResultComplete $r $nonce)) "accepted $($r.Stage)"
}
$r.Code=0
$r.Stage='FINISHED'
foreach($field in 'Stage','Flags','Session','Code'){
    $valid=$r.$field
    $r.$field=@($valid,$valid)
    Assert-InterruptionFixture (!(Test-InterruptionResultComplete $r $nonce)) "non-scalar $field"
    $r.$field=$valid
}
Assert-InterruptionFixture (!(Test-InterruptionResultComplete $r ('b'*32))) 'accepted a different session'
$r.Code=1
Assert-InterruptionFixture (!(Test-InterruptionResultComplete $r $nonce)) 'accepted nonzero exit code'
'PASS metadata type, mounted offline media, 16 interruption flags, strict terminal result and session checks.'
