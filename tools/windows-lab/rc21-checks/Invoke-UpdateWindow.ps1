#requires -Version 7.5
# Called by the lab controller inside its existing offline Hyper-V guard,
# with the same non-shareable file handle and PS Direct session.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][System.Management.Automation.Runspaces.PSSession]$Guest,
    [Parameter(Mandatory)][System.IO.FileStream]$HostLock,
    [Parameter(Mandatory)][guid]$RunId,
    [ValidateSet('Initial','AfterRestart')][string]$Pass='Initial',
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$RC22EvidenceSHA256,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$RC23EvidenceSHA256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$rc22=$PSBoundParameters.ContainsKey('RC22EvidenceSHA256')
$rc23=$PSBoundParameters.ContainsKey('RC23EvidenceSHA256')
if($rc22 -and $rc23){throw 'Ambiguous lab selection'}
$root=if($rc23){'D:\ailab\TestData\KernAid\Laboratorio'}elseif($rc22){'D:\ailab\KernAid-RC22-Lab'}else{'D:\ailab\KernAid-RC21-Lab'}
$disk="$root\Work.vhdx"
$vmId=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$switchId=[guid]'c08cb7b8-9b3c-408e-8e30-5e16a3aeb444'
$nicId="Microsoft:$vmId\FA221343-9700-4E9F-9B05-12C8E2886000"
$scriptFile=Join-Path $PSScriptRoot 'VerifyUpdate.ps1'
$validator=Join-Path $PSScriptRoot 'Confirm-UpdateTrial.ps1'
$prefix="$root\Prove\Update-$($RunId.ToString('N'))"
function Get-BenchNic {
    $items=@(Get-VMNetworkAdapter -VM (Get-VM -Id $vmId))
    if($items.Count -ne 1 -or $items[0].Id -ne $nicId -or $items[0].MacAddress -ne '00155DB27703'){
        throw 'Unexpected lab adapter'
    }
    $items[0]
}
function Assert-BenchOffline {
    if($RunId -eq [guid]::Empty -or $Guest.VMId -ne $vmId -or $Guest.State -ne 'Opened' -or
       !$HostLock.CanWrite -or $HostLock.Name -ine 'D:\ailab\TestData\KernAid-0.2.0\Roadmap\lab-kvp.lock' -or
       (Get-Process -Name vmconnect -ErrorAction SilentlyContinue)){throw 'Invalid controller session'}
    $vm=Get-VM -Id $vmId
    $disks=@(Get-VMHardDiskDrive -VM $vm)
    $vhd=Get-VHD -Path $disk
    if($vm.Name -cne 'KernAid-LAB' -or $vm.State -ne 'Running' -or $vm.Heartbeat -notlike 'Ok*' -or
       $vm.Path -ine 'D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB' -or $vm.AutomaticCheckpointsEnabled -or
       $disks.Count -ne 1 -or $disks[0].Path -ine $disk -or $vhd.ParentPath -or !$vhd.Attached -or
       $vhd.DiskIdentifier -ne '68BFADF9-F6B6-4ED1-88AA-1CDAB2835E42' -or
       (Get-VMDvdDrive -VM $vm|Where-Object Path) -or (Get-BenchNic).SwitchName){
        throw 'Expected repaired, isolated Windows lab'
    }
    foreach($folder in $root,"$root\Prove"){
        if((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint -or
           !(Get-Acl -LiteralPath $folder).AreAccessRulesProtected){throw 'Insecure proof folder'}
    }
    if((Get-FileHash -LiteralPath $scriptFile).Hash -cne 'C6E3B5965B9477000AF694C3E02988DABF26F2546E99BF460B2EAD00ADDB8915' -or
       (Get-FileHash -LiteralPath $validator).Hash -cne '14CFD10CC68E5390C7BEAC3C222CFA25ECA1CF3266509FDE969256DFBF9AE5E3'){
        throw 'Unexpected guest test or validator'
    }
}
function Save-Observation($Rows,[string]$Phase) {
    if($Rows.Count -ne 1 -or $Rows[0].RunId -cne $RunId.ToString('D') -or
       $Rows[0].Schema -cne 'KernAid.RC21.Update.v1' -or $Rows[0].Action -cne $Phase){throw 'Ambiguous observation'}
    $Rows[0] | Select-Object Schema,Action,RunId,BindingSHA256,Ok,Stage,Reason,HResult,FailureLine,ElapsedMs,Checks |
        ConvertTo-Json -Depth 6 | Out-File -LiteralPath "$prefix-$Phase.json" -NoClobber
}
Assert-BenchOffline
$switch=Get-VMSwitch -Id $switchId
if($switch.Name -cne 'Default Switch' -or $switch.SwitchType -ne 'Internal'){throw 'Missing internal default switch'}
$cross=Join-Path $PSScriptRoot 'Confirm-RepairTrial.ps1'
if((Get-FileHash -LiteralPath $cross).Hash -cne 'DD2F6A5A7D1591F04CD05A0432BCA8318F5EF3D8B762901C91495CAEBC084B07'){
    throw 'Unexpected functional validator'
}
if($rc22 -or $rc23){
    $expected=if($rc23){$RC23EvidenceSHA256}else{$RC22EvidenceSHA256}
    # The controller verified the chain and the detached VHDX before boot.
    # Require the exact same receipt before a bounded post-repair WUA check.
    $sealed=Get-Item -LiteralPath "$root\Prove\series.json"
    if($sealed.LinkType -or $sealed.Length -gt 256KB -or
       (Get-FileHash -LiteralPath $sealed.FullName).Hash -ine $expected){
        throw 'Power-cut evidence changed'
    }
    $series=Get-Content -Raw -LiteralPath $sealed.FullName | ConvertFrom-Json
    $final=$series.passes[-1]
    if($rc23){
        $trial=$series.media_trial
        if($trial.usb_sha256 -cne $final.usb_sha256 -or $trial.power_cuts -lt 5 -or
           $trial.complete_rollbacks -lt 3 -or $trial.gemrouter_runs -lt 4 -or
           $trial.apply_after.Count -lt 2 -or $trial.remaining_after_recovery_cut.Count -lt 1 -or
           $trial.remaining_after_undo_cut.Count -lt 1 -or $trial.ethernet_closures_without_rewrite -lt 1){
            throw 'Incomplete power-cut coverage on final USB'
        }
        $partial=@($series.passes | Where-Object {
            $_.usb_sha256 -ceq $trial.usb_sha256 -and $_.pending -ceq 'proxy' -and $_.power_cut -and $_.pending_side -ceq 'partial' -and
            $_.total_sectors -gt 1 -and $_.pending_sectors -gt 0 -and $_.pending_sectors -lt $_.total_sectors
        })
        if(!($partial | Where-Object { $_.single_recovery }) -or
           !($partial | Where-Object { $_.full_auto -and $_.gemrouter }) -or
           $series.complete_rollbacks -lt 3){
            throw 'Missing interrupted proxy write, recovery or rollback'
        }
    }
    if($series.pending -or $series.power_cuts -lt 3 -or $series.complete_rollbacks -lt 2 -or
        $final.after -cne $series.final_sha256 -or $final.power_cut -or !$final.gemrouter -or
        !$final.offline_execution -or !$final.full_auto -or
        ($final.rechecked -join ',') -cne 'service-apply,search-apply,ethernet-apply,proxy-apply'){
        throw 'Incomplete power-cut recovery'
    }
}
$repair=& $cross -RunId $RunId -Pass $Pass -RC22Lab:$rc22 -RC23Lab:$rc23
$pre=@(Invoke-Command -Session $Guest -FilePath $scriptFile -ArgumentList 'Offline',$RunId)
Save-Observation $pre Offline
$binding=$pre[0].BindingSHA256
$c=$pre[0].Checks
if($pre[0].Ok -isnot [bool] -or !$pre[0].Ok -or $pre[0].Stage -cne 'Complete' -or
   $pre[0].Reason -cne '' -or $pre[0].HResult -ne 0 -or $binding -cnotmatch '^[0-9A-F]{64}$' -or
   $c.RepairBinding -cne $repair.RepairBinding -or $c.Build -ne 26300 -or $c.PnpCode -ne 0 -or $c.ConfigFlags -ne 0 -or $c.ProxyViews -ne 2 -or
   $c.Unmanaged -isnot [bool] -or !$c.Unmanaged -or $c.WinHTTP -cne 'DIRECT' -or
   $c.Link -cnotin 'Down','LowerLayerDown'){throw 'Offline checks failed'}
Assert-BenchOffline
$nic=Get-BenchNic
$watch=[Diagnostics.Stopwatch]::StartNew()
$job=$null
$completed=$false
try {
    Connect-VMNetworkAdapter -VMNetworkAdapter $nic -SwitchName $switch.Name
    do {
        Start-Sleep -Seconds 2
        $live=Get-BenchNic
        if($live.SwitchId -ne $switchId){throw 'Unexpected diagnostic network'}
        $ready=@($live.IPAddresses | Where-Object {$_ -match '^(172\.(1[6-9]|2\d|3[01])|192\.168|10\.\d{1,3})\.\d{1,3}\.\d{1,3}$'})
    }until($ready.Count -ne 0 -or $watch.Elapsed.TotalSeconds -ge 35)
    if($ready.Count -ne 1 -or $watch.Elapsed.TotalSeconds -gt 40){throw 'DHCP not ready'}
    $job=Invoke-Command -Session $Guest -FilePath $scriptFile -ArgumentList 'Online',$RunId,$binding -AsJob
    $completed=($null -ne (Wait-Job -Job $job -Timeout 130) -and $job.State -eq 'Completed')
}finally{
    try {
        $current=Get-BenchNic
        if($current.SwitchName){Disconnect-VMNetworkAdapter -VMNetworkAdapter $current -Confirm:$false}
    }finally{
        if((Get-BenchNic).SwitchName){throw 'Lab adapter still connected'}
        $watch.Stop()
    }
}
if(!$completed){throw 'No completed WUA job within deadline'}
$online=@(Receive-Job -Job $job)
Remove-Job -Job $job
Save-Observation $online Online
Start-Sleep -Seconds 5
Assert-BenchOffline
$post=@(Invoke-Command -Session $Guest -FilePath $scriptFile -ArgumentList 'VerifyOffline',$RunId,$binding)
Save-Observation $post VerifyOffline
Assert-BenchOffline
$result=& $validator -RunId $RunId -Offline $pre -Online $online -VerifyOffline $post
if(!$result.Verified){throw 'Unverified run'}
[pscustomobject]@{
    RunId=$RunId.ToString('D')
    WindowMs=$watch.ElapsedMilliseconds
    SoftwareCount=$result.SoftwareCount
    SearchMs=$result.SearchMs
    Verified=$true
    Disconnected=$true
} | ConvertTo-Json | Tee-Object -FilePath "$prefix-Result.json"
