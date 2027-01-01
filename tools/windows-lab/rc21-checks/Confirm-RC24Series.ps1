#requires -Version 7.5
# Pure host-side check. The controller must take both SHA256 pins while the
# VHDX is detached, after rc22_evidence.py has replayed the actual evidence.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][byte[]]$SeriesBytes,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}\z')][string]$ExpectedSHA256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}\z')][string]$FinalDiskSHA256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$usb='51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740'
if($SeriesBytes.Length -gt 256KB -or
   [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($SeriesBytes)) -ine $ExpectedSHA256){
    throw 'Changed RC24 evidence'
}
function Assert-UniqueKeys([Text.Json.JsonElement]$Element){
    if($Element.ValueKind -eq 'Object'){
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach($field in $Element.EnumerateObject()){
            if(!$seen.Add($field.Name)){throw 'Ambiguous RC24 JSON'}
            Assert-UniqueKeys $field.Value
        }
    }elseif($Element.ValueKind -eq 'Array'){
        foreach($child in $Element.EnumerateArray()){Assert-UniqueKeys $child}
    }
}
function Assert-Fields($Row,[hashtable]$Expected){
    if($Row -isnot [Collections.IDictionary]){throw 'Missing RC24 evidence object'}
    foreach($key in $Expected.Keys){
        if(!$Row.Contains($key) -or ![object]::Equals($Row[$key],$Expected[$key])){
            throw "Unexpected RC24 field $key"
        }
    }
}
function Assert-Digest($Digest){
    if($Digest -isnot [string] -or $Digest -cnotmatch '^[0-9a-f]{64}\z' -or $Digest -ceq ('0'*64)){
        throw 'Invalid RC24 digest'
    }
}
$json=[Text.UTF8Encoding]::new($false,$true).GetString($SeriesBytes)
$doc=[Text.Json.JsonDocument]::Parse($json,[Text.Json.JsonDocumentOptions]@{MaxDepth=12})
try{Assert-UniqueKeys $doc.RootElement}finally{$doc.Dispose()}
$series=ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String -NoEnumerate
Assert-Fields $series @{
    schema='KernAid.RC24.repair.v1';bench='KernAid-RC24-Lab'
    final_sha256=$FinalDiskSHA256.ToLowerInvariant();power_cuts=0L;complete_rollbacks=1L
    pending=$null;pending_side=$null;pending_sectors=$null;total_sectors=$null
    verified_rollback=$false;windows_function_tested=$false
}
Assert-Fields $series.media_trial @{usb_sha256=$usb;boots=3L;gemrouter_runs=2L;complete_rollbacks=1L;power_cuts=0L}
Assert-Digest $series.chain_sha256
Assert-Digest $series.readback_sha256
Assert-Digest $series.initial_sha256
if($series.passes -isnot [array] -or $series.passes.Count -ne 3){throw 'Incomplete RC24 series'}
$previous=$series.initial_sha256
$transcripts=[Collections.Generic.HashSet[string]]::new()
for($i=0;$i -lt 3;$i++){
    $pass=$series.passes[$i]
    $undo=$i -eq 1
    Assert-Fields $pass @{
        name=@('R2-apply-1','R2-undo-1','R2-apply-2')[$i];before=$previous;usb_sha256=$usb
        single_recovery=$false;full_auto=$true;offline_execution=$true;local_approvals=1L
        gemrouter=(!$undo);restored=$undo;power_cut=$false;cut_sector=0L
        pending=$null;pending_action=$null;pending_side=$null;pending_sectors=$null;total_sectors=$null
        recovery_registry_writes=$null
    }
    Assert-Digest $pass.after
    Assert-Digest $pass.serial_sha256
    if($pass.after -ceq $previous -or !$transcripts.Add($pass.serial_sha256) -or
       $pass.written_bytes -isnot [long] -or $pass.written_bytes -le 0){
        throw 'No independent RC24 write evidence'
    }
    if($undo){
        Assert-Fields $pass @{radio=$null}
        $actions='proxy-undo','ethernet-undo','search-undo','service-undo'
    }else{
        Assert-Fields $pass.radio @{
            security=if($i -eq 0){'WPA2-PSK'}else{'WPA3-SAE'}
            wireless_only=$true;carrier=$true;dhcp=$true;gemrouter=$true
            ap_down=$true;route_and_dns_gone=$true;station_stopped=$true;offline=$true
        }
        $actions='service-apply','search-apply','ethernet-apply','proxy-apply'
    }
    if($pass.rechecked -isnot [array] -or $pass.rechecked.Count -ne $actions.Count){throw 'Incomplete RC24 recheck'}
    for($j=0;$j -lt $actions.Count;$j++){
        if(![object]::Equals($pass.rechecked[$j],$actions[$j])){throw 'Wrong RC24 recheck order'}
    }
    $previous=$pass.after
}
if($previous -cne $series.final_sha256){throw 'RC24 disk chain did not reach the detached disk'}
[pscustomobject]@{
    ChainSHA256=$series.chain_sha256
    ReadbackSHA256=$series.readback_sha256
    FinalDiskSHA256=$series.final_sha256
    PowerCuts=$series.power_cuts
    Rollbacks=$series.complete_rollbacks
    GemRouterRuns=$series.media_trial.gemrouter_runs
}
