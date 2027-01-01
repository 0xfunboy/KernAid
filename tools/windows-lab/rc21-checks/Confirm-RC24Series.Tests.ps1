#requires -Version 7.5
# Synthetic JSON only. No disk, network, guest or provider access.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$validate=Join-Path $PSScriptRoot 'Confirm-RC24Series.ps1'
$usb='51836d24b93070e0a7f3310588ba894663383eb97cefd8df1cd8760e0ea03740'
$disks=('a'*64),('b'*64),('c'*64),('d'*64)
$names='R2-apply-1','R2-undo-1','R2-apply-2'
$data=@{
    schema='KernAid.RC24.repair.v1';bench='KernAid-RC24-Lab'
    chain_sha256='1'*64;readback_sha256='2'*64;initial_sha256=$disks[0];final_sha256=$disks[3]
    power_cuts=0;complete_rollbacks=1;pending=$null;verified_rollback=$false;windows_function_tested=$false
    pending_side=$null;pending_sectors=$null;total_sectors=$null
    media_trial=@{usb_sha256=$usb;boots=3;gemrouter_runs=2;complete_rollbacks=1;power_cuts=0}
    passes=@(foreach($i in 0..2){
        $undo=$i -eq 1
        @{
            name=$names[$i];before=$disks[$i];after=$disks[$i+1];usb_sha256=$usb
            serial_sha256=([string]($i+3))*64;written_bytes=4096
            restored=$undo;single_recovery=$false;offline_execution=$true;local_approvals=1;full_auto=$true
            gemrouter=(!$undo);power_cut=$false;cut_sector=0;pending=$null;pending_action=$null
            pending_side=$null;pending_sectors=$null;total_sectors=$null;recovery_registry_writes=$null
            rechecked=if($undo){'proxy-undo','ethernet-undo','search-undo','service-undo'}
                      else{'service-apply','search-apply','ethernet-apply','proxy-apply'}
            radio=if(!$undo){@{
                security=if($i -eq 0){'WPA2-PSK'}else{'WPA3-SAE'}
                wireless_only=$true;carrier=$true;dhcp=$true;gemrouter=$true
                ap_down=$true;route_and_dns_gone=$true;station_stopped=$true;offline=$true
            }}
        }
    })
}
function Read-Series([string]$Json,[string]$Expected,[string]$Final=$disks[3]){
    $bytes=[Text.Encoding]::UTF8.GetBytes($Json)
    if(!$Expected){$Expected=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))}
    & $validate -SeriesBytes $bytes -ExpectedSHA256 $Expected -FinalDiskSHA256 $Final
}
function Assert-Rejected([scriptblock]$Test){
    try{$null=& $Test}catch{return}
    throw "Accepted damaged series $Test"
}
$base=ConvertTo-Json -InputObject $data -Depth 9 -Compress
$valid=Read-Series $base -Final $disks[3].ToUpperInvariant()
if($valid.GemRouterRuns -ne 2 -or $valid.PowerCuts -ne 0 -or $valid.Rollbacks -ne 1 -or
   $valid.FinalDiskSHA256 -cne $disks[3]){throw 'Wrong RC24 result'}
Assert-Rejected {Read-Series $base -Final $disks[0]}
Assert-Rejected {Read-Series $base -Expected ('f'*64)}
Assert-Rejected {Read-Series ('{"power_cuts":0,'+$base.Substring(1))}
Assert-Rejected {Read-Series ('{"Power_cuts":0,'+$base.Substring(1))}
$tests=@(
    {$case.schema='KernAid.RC23.repair.v1'},
    {$case.bench='KernAid-RC23-Lab'},
    {$case.chain_sha256='0'*64},
    {$case.initial_sha256=$case.final_sha256},
    {$case.passes[1].before=$case.initial_sha256},
    {$case.passes[2].after=$case.initial_sha256},
    {$case.passes[1].serial_sha256=$case.passes[0].serial_sha256},
    {$case.passes[1].written_bytes=0},
    {$case.passes=$case.passes[0,2]},
    {$case.passes[2].name=$case.passes[0].name},
    {$case.passes[2].usb_sha256='f'*64},
    {$case.media_trial.usb_sha256='f'*64},
    {$case.media_trial.boots='3'},
    {$case.media_trial.gemrouter_runs=1},
    {$case.complete_rollbacks=0},
    {$case.power_cuts=1},
    {$case.media_trial.power_cuts=1},
    {$case.windows_function_tested=$true},
    {$case.passes[1].restored=$false},
    {$case.passes[1].radio=$case.passes[0].radio},
    {$case.passes[1].rechecked[0]='ethernet-undo'},
    {$case.passes[2].rechecked=$case.passes[2].rechecked -join ','},
    {$case.passes[0].full_auto='true'},
    {$case.passes[0].gemrouter=$false},
    {$case.passes[0].local_approvals=0},
    {$case.passes[0].power_cut=$true},
    {$case.passes[1].pending='proxy'},
    {$case.passes[1].pending_sectors=1},
    {$case.passes[1].Remove('pending_action')},
    {$case.passes[1].single_recovery=$true},
    {$case.passes[2].offline_execution=$false},
    {$case.passes[2].radio.security='WPA2-PSK'},
    {$case.passes[2].radio.route_and_dns_gone=$false}
)
foreach($test in $tests){
    $case=ConvertFrom-Json -InputObject $base -AsHashtable
    & $test
    Assert-Rejected {Read-Series (ConvertTo-Json -InputObject $case -Depth 9 -Compress)}
}
"PASS RC24 apply, undo, reapply and $($tests.Count+4) rejected changes."
