#requires -Version 7.5
# All evidence and pins are synthetic except the fixed release and source IDs.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$validate=Join-Path $PSScriptRoot 'Confirm-RC24Review.ps1'
$fields=@{
    schema='KernAid.R7.verified-review.v1';bench='KernAid-RC23-R3-Review'
    initial_sha256='bbf0db4b57b74b175150ad6ce25f5a7dd0e8529fbea969dd7874a4aa2fed32b5'
    usb_sha256='959d83e9580ba6b1d7470b8d4fe72042571496c973773781a6558b16a436b394'
    final_sha256='f'*64;chain_sha256='a'*64;evidence_sha256='b'*64
    diagnostic_only=$false;windows_function_tested=$false;review='local-checks';manual_review=$false;revalidated=$true
    local_approvals=1;offline_execution=$true;gemrouter=$true;written_bytes=8192;opinions=2;context_bits=@(1,2,4,8)
    evidence_bits=@(4,8)
    steps=@(
        @{name='before';phases=@{Spooler='AVUR';WSearch='AVUR';ethernet='AVUR';proxy='AVUR'}
            registry=@{SYSTEM='1'*64;SOFTWARE='5'*64};live_compared=@{SYSTEM=$false;SOFTWARE=$false}},
        @{name='after-r7';phases=@{Spooler='AVURAV';WSearch='AVURAV';ethernet='AVURAV';proxy='AVURAV'}
            registry=@{SYSTEM='4'*64;SOFTWARE='6'*64};live_compared=@{SYSTEM=$false;SOFTWARE=$true}}
    )
    checked_deltas=@(
        @{operation='Spooler';hive='SYSTEM';before='1'*64;after='2'*64
          edits=@{changed_bytes=1;changed_sectors=1;from_byte=4;to_byte=2;start_offset=120;byte_offset=120}},
        @{operation='WSearch';hive='SYSTEM';before='2'*64;after='3'*64
          edits=@{changed_bytes=1;changed_sectors=1;from_byte=4;to_byte=2;start_offset=500;byte_offset=500}},
        @{operation='ethernet';hive='SYSTEM';before='3'*64;after='4'*64
          edits=@{changed_bytes=1;changed_sectors=1;from_byte=1;to_byte=0;byte_offset=1000}},
        @{operation='proxy';hive='SOFTWARE';before='5'*64;after='6'*64
          edits=@{changed_bytes=39;changed_sectors=3}}
    )
}
function Read-Review([string]$Json,[string]$Expected,[string]$Disk=('f'*64)){
    $bytes=[Text.Encoding]::UTF8.GetBytes($Json)
    if(!$Expected){$Expected=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))}
    & $validate -SeriesBytes $bytes -ExpectedSHA256 $Expected -FinalDiskSHA256 $Disk
}
function Assert-Rejected([scriptblock]$Test){
    try{$null=& $Test}catch{return}
    throw "Accepted unsafe review $Test"
}
$base=ConvertTo-Json -InputObject $fields -Depth 10 -Compress
$valid=Read-Review $base
if($valid.VerifiedEdits -ne 4 -or $valid.Opinions -ne 2 -or $valid.NetworkObservations -ne 2 -or
   $valid.ManualReview -or $valid.GemRouterVerdict -cne 'local-checks' -or
   $valid.DecisionBy -cne 'local-checks'){throw 'Wrong R7 result'}
$manualFields=$fields.Clone()
$manualFields.manual_review=$true
$manualFields.review='recheck'
$manual=ConvertTo-Json -InputObject $manualFields -Depth 10 -Compress
$technician=Read-Review $manual
if(!$technician.ManualReview -or $technician.GemRouterVerdict -cne 'recheck' -or
   $technician.DecisionBy -cne 'technician' -or $technician.Opinions -ne 2 -or
   $technician.NetworkObservations -ne 2 -or $technician.LocalApprovals -ne 1 -or
   $technician.VerifiedEdits -ne 4){throw 'Wrong technician review attribution'}
$manualFields.opinions=1
$manualFields.context_bits=@()
$manualFields.evidence_bits=@()
Assert-Rejected {Read-Review (ConvertTo-Json -InputObject $manualFields -Depth 10)}
$fields.opinions=1
$fields.context_bits=@()
Assert-Rejected {Read-Review (ConvertTo-Json -InputObject $fields -Depth 10)}
$fields.evidence_bits=@()
$first=Read-Review (ConvertTo-Json -InputObject $fields -Depth 10)
if($first.Opinions -ne 1 -or $first.NetworkObservations -ne 0){throw 'Wrong first opinion'}
$fields.Remove('evidence_bits')
Assert-Rejected {Read-Review (ConvertTo-Json -InputObject $fields -Depth 10)}
Assert-Rejected {Read-Review $base -Expected ('a'*64)}
Assert-Rejected {Read-Review $base -Disk ('a'*64)}
Assert-Rejected {Read-Review ('{"review":"local-checks",'+$base.Substring(1))}
$tests=@(
    {$r.schema='KernAid.R3.verified-review.v1'},{$r.bench='KernAid-RC24-Lab'},
    {$r.schema='KernAid.R4b.verified-review.v1'},
    {$r.usb_sha256='d54168bd4a61cf2e5f4f2615221f4f1daccafbbabaa37ec0b2cb65623e19e10a'},
    {$r.steps[1].name='after-r4'},
    {$r.schema='KernAid.R5.verified-review.v1'},
    {$r.usb_sha256='2250e052de40eb72fe90389f30400e1eb533db0d0f55b4064a091b0137bd9641'},
    {$r.steps[1].name='after-r5'},
    {$r.schema='KernAid.R6.verified-review.v1'},
    {$r.usb_sha256='90720334e3e0bbfc97d5875e9e447dcf59df10b24a29d4db977f379bf4918553'},
    {$r.steps[1].name='after-r6'},
    {$r.Remove('manual_review')},{$r.manual_review='true'},{$r.manual_review=0},{$r.manual_review=$null},
    {$r.manual_review=!$r.manual_review},{$r.review=if($r.manual_review){'local-checks'}else{'recheck'}},
    {$r.local_approvals=2},{$r.local_approvals=$true},{$r.evidence_bits=@(4,8);$r.context_bits=@()},
    {$r.Remove('evidence_bits')},{$r.evidence_bits=@()},{$r.evidence_bits=@(4)},{$r.evidence_bits=@(8,4)},
    {$r.evidence_bits=@(4,4)},{$r.evidence_bits=@('4','8')},{$r.evidence_bits=@(1,2,4,8)},
    {$r.initial_sha256='a'*64},{$r.usb_sha256='b'*64},{$r.evidence_sha256='0'*64},
    {$r.windows_function_tested=$true},{$r.review='unknown'},{$r.diagnostic_only=$true},
    {$r.gemrouter='true'},{$r.offline_execution=$false},{$r.local_approvals=0},{$r.revalidated=$false},
    {$r.written_bytes=0},{$r.opinions=1},{$r.context_bits=@(1,2,3,4)},{$r.steps[0].name='after-r7'},
    {$r.steps[1].phases.WSearch='AVUR'},{$r.steps[1].live_compared.SYSTEM='false'},
    {$r.steps[1].registry.SYSTEM='a'*64},{$r.checked_deltas[1].before='3'*64},
    {$r.checked_deltas[0].edits.start_offset=125},{$r.checked_deltas[1].operation='Spooler'},
    {$r.checked_deltas[2].edits.to_byte=1},{$r.checked_deltas[3].edits.changed_sectors=9},
    {$r.checked_deltas[3].edits.changed_bytes=40},{$r.checked_deltas=$r.checked_deltas[0..2]}
)
foreach($validCase in $base,$manual){
    foreach($test in $tests){
        $r=ConvertFrom-Json -InputObject $validCase -AsHashtable
        & $test
        Assert-Rejected {Read-Review (ConvertTo-Json -InputObject $r -Depth 10)}
    }
}
"PASS R7 local checks with and without clarification, technician review and $(2*$tests.Count+6) rejected changes."
