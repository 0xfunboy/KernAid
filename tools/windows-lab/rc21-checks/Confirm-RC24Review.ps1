#requires -Version 7.5
# Verify the exact JSON emitted by rc23_review_run.replay after offline
# readback. The controller supplies independent file and detached VHDX pins.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][byte[]]$SeriesBytes,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}\z')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}\z')][string]$FinalDiskSHA256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($SeriesBytes.Length -gt 256KB -or
   [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($SeriesBytes)) -ine $ExpectedSHA256){
    throw 'Changed R7 review'
}
function Assert-UniqueKeys([Text.Json.JsonElement]$Element){
    if($Element.ValueKind -eq 'Object'){
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($field in $Element.EnumerateObject()){
            if(!$seen.Add($field.Name)){throw 'Ambiguous R7 JSON'}
            Assert-UniqueKeys $field.Value
        }
    }elseif($Element.ValueKind -eq 'Array'){
        foreach($child in $Element.EnumerateArray()){Assert-UniqueKeys $child}
    }
}
function Assert-Fields($Row,[hashtable]$Expected){
    if($Row -isnot [Collections.IDictionary]){throw 'Missing R7 evidence object'}
    foreach($key in $Expected.Keys){
        if(!$Row.Contains($key) -or ![object]::Equals($Row[$key],$Expected[$key])){
            throw "Unexpected R7 field $key"
        }
    }
}
function Assert-Digest($Digest){
    if($Digest -isnot [string] -or $Digest -cnotmatch '^[0-9a-f]{64}\z' -or $Digest -ceq ('0'*64)){
        throw 'Invalid R7 digest'
    }
}
$json=[Text.UTF8Encoding]::new($false,$true).GetString($SeriesBytes)
$doc=[Text.Json.JsonDocument]::Parse($json,[Text.Json.JsonDocumentOptions]@{MaxDepth=12})
try{Assert-UniqueKeys $doc.RootElement}finally{$doc.Dispose()}
$r=ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String -NoEnumerate
Assert-Fields $r @{
    schema='KernAid.R7.verified-review.v1';bench='KernAid-RC23-R3-Review'
    initial_sha256='bbf0db4b57b74b175150ad6ce25f5a7dd0e8529fbea969dd7874a4aa2fed32b5'
    usb_sha256='959d83e9580ba6b1d7470b8d4fe72042571496c973773781a6558b16a436b394'
    final_sha256=$FinalDiskSHA256.ToLowerInvariant();windows_function_tested=$false
    diagnostic_only=$false;revalidated=$true
    local_approvals=1L;offline_execution=$true;gemrouter=$true
}
# A second request to recheck is still a recheck. Keep the model's verdict
# separate from the technician's decision and the single offline approval.
if($r['manual_review'] -isnot [bool]){throw 'Missing R7 review mode'}
if($r.manual_review){
    Assert-Fields $r @{review='recheck';opinions=2L}
}else{
    Assert-Fields $r @{review='local-checks'}
}
Assert-Digest $r.chain_sha256
Assert-Digest $r.usb_sha256
Assert-Digest $r.evidence_sha256
Assert-Digest $r.final_sha256
if($r.final_sha256 -ceq $r.initial_sha256 -or $r.written_bytes -isnot [long] -or $r.written_bytes -le 0 -or
   $r.steps -isnot [array] -or $r.steps.Count -ne 2 -or
   $r.checked_deltas -isnot [array] -or $r.checked_deltas.Count -ne 4 -or
   $r.opinions -isnot [long] -or $r.opinions -notin 1,2){throw 'Incomplete R7 repair'}
# Network observations are separate from the four technician statements.
# Neither set is sent on the first consultation.
foreach($name in 'context_bits','evidence_bits'){
    $bits=$r[$name]
    $expected=if($name -eq 'context_bits'){1L,2L,4L,8L}else{4L,8L}
    if($bits -isnot [array] -or $bits.Count -ne ($expected.Count*($r.opinions-1))){
        throw "Missing or unexpected R7 $name"
    }
    for($i=0;$i -lt $bits.Count;$i++){
        if(![object]::Equals($bits[$i],$expected[$i])){throw "Wrong R7 $name"}
    }
}
$ops='Spooler','WSearch','ethernet','proxy'
for($i=0;$i -lt 2;$i++){
    $step=$r.steps[$i]
    Assert-Fields $step @{name=@('before','after-r7')[$i]}
    $phase=@('AVUR','AVURAV')[$i]
    Assert-Fields $step.phases @{Spooler=$phase;WSearch=$phase;ethernet=$phase;proxy=$phase}
    if($step.phases.Count -ne 4 -or $step.registry.Count -ne 2 -or $step.live_compared.Count -ne 2){
        throw 'Unexpected R7 journal or hive'
    }
    foreach($hive in 'SYSTEM','SOFTWARE'){
        Assert-Digest $step.registry[$hive]
        # A first read of previously unseen bytes correctly reports false.
        if($step.live_compared[$hive] -isnot [bool]){throw 'Missing R7 hive comparison'}
    }
}
$state=@{}
$seen=[Collections.Generic.HashSet[string]]::new()
foreach($hive in 'SYSTEM','SOFTWARE'){
    $state[$hive]=$r.steps[0].registry[$hive]
    if(!$seen.Add($state[$hive])){throw 'Repeated R7 initial hive'}
}
for($i=0;$i -lt 4;$i++){
    $delta=$r.checked_deltas[$i]
    $hive=if($i -eq 3){'SOFTWARE'}else{'SYSTEM'}
    Assert-Fields $delta @{operation=$ops[$i];hive=$hive;before=$state[$hive]}
    Assert-Digest $delta.after
    if(!$seen.Add($delta.after)){throw 'Cyclic R7 hive change'}
    $edit=$delta.edits
    if($i -eq 3){
        if($edit.changed_bytes -isnot [long] -or $edit.changed_bytes -notin 38,39 -or
           $edit.changed_sectors -isnot [long] -or $edit.changed_sectors -notin (1..8)){throw 'Invalid R7 proxy edits'}
    }else{
        Assert-Fields $edit @{changed_bytes=1L;changed_sectors=1L;from_byte=@(4L,4L,1L)[$i];to_byte=@(2L,2L,0L)[$i]}
        if($edit.byte_offset -isnot [long] -or $edit.byte_offset -lt 0){throw 'Missing R7 byte offset'}
        if($i -lt 2){Assert-Fields $edit @{start_offset=$edit.byte_offset}}
    }
    $state[$hive]=$delta.after
}
Assert-Fields $r.steps[1].registry $state
[pscustomobject]@{
    Schema=$r.schema;ChainSHA256=$r.chain_sha256;EvidenceSHA256=$r.evidence_sha256
    FinalDiskSHA256=$r.final_sha256;Opinions=$r.opinions;NetworkObservations=$r.evidence_bits.Count
    ManualReview=$r.manual_review;GemRouterVerdict=$r.review
    DecisionBy=if($r.manual_review){'technician'}else{'local-checks'}
    LocalApprovals=$r.local_approvals;VerifiedEdits=$r.checked_deltas.Count
}
