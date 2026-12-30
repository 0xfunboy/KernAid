#requires -Version 7.2
$ErrorActionPreference='Stop'
$sessionId='a'*32
. "$PSScriptRoot\..\Record-RepairResult.ps1" -Revision 1 -ExpectedIso ('B'*64) -Session $sessionId
$r=[pscustomobject]@{Session=$sessionId;Stage='FINISHED';Code=0;Flags=65535}
if(!(Test-RepairResultComplete $r $sessionId)){throw 'Missing success.'}
if(Get-RepairReconciliation $r $sessionId){throw 'Classified a clean run as reconciled.'}
foreach($i in 0..15){
    $r.Flags=65535 -bxor (1 -shl $i)
    if(Test-RepairResultComplete $r $sessionId){throw 'Accepted incomplete run.'}
}
$r.Flags=65535
foreach($name in 'PLAN','APPLYING','VERIFIED','RESTORED','CANCELLED','FAILED','finished','RECONCILED'){
    $r.Stage=$name
    if(Test-RepairResultComplete $r $sessionId){throw 'Accepted nonfinal stage.'}
}
$r.Stage='FINISHED'
foreach($field in 'Stage','Flags','Session','Code'){
    $valid=$r.$field
    $r.$field=@($valid,$valid)
    if(Test-RepairResultComplete $r $sessionId){throw 'Accepted non-scalar field.'}
    $r.$field=$valid
}
if(Test-RepairResultComplete $r ('b'*32)){throw 'Accepted another session.'}
$r.Code=1
if(Test-RepairResultComplete $r $sessionId){throw 'Accepted nonzero exit code.'}
$r.Stage='RECONCILED'
foreach($mask in 1,2,3) {
    $r.Code=$mask
    $r.Flags=65535
    if(Test-RepairResultComplete $r $sessionId){throw 'Accepted a reconciled stop as a clean run.'}
    $detail=Get-RepairReconciliation $r $sessionId
    if(!$detail -or $detail.ControlError -ne 1061 -or $detail.FirstTrial -ne ($mask -in 1,3) -or
        $detail.SecondTrial -ne ($mask -in 2,3)){throw 'Incorrect 1061 trial mapping.'}
    if(Get-RepairReconciliation $r ('b'*32)){throw 'Accepted a reconciled reading from another session.'}
    foreach($bit in 0..15) {
        $r.Flags=65535 -bxor (1 -shl $bit)
        if(Get-RepairReconciliation $r $sessionId){throw 'Accepted incomplete reconciliation.'}
    }
}
$r.Flags=65535
foreach($bad in 0,4,99999,'1',@(1,2)){
    $r.Code=$bad
    if(Get-RepairReconciliation $r $sessionId){throw 'Accepted invalid reconciliation mask.'}
}
'PASS RECONCILED keeps both 1061 stop trials separate from a positive result.'
'PASS terminal trial requires the expected session, all sixteen bits, FINISHED and a zero exit.'
