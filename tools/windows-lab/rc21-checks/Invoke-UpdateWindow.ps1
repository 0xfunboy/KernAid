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
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$RC23EvidenceSHA256,
    [ValidatePattern('^[0-9A-Fa-f]{64}\z')][string]$RC24EvidenceSHA256,
    [ValidatePattern('^[0-9A-Fa-f]{64}\z')][string]$RC24ReviewSHA256,
    [ValidatePattern('^[0-9A-Fa-f]{64}\z')][string]$RC24DiskSHA256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-BenchSelection($Options){
    $selected=@('RC22EvidenceSHA256','RC23EvidenceSHA256','RC24EvidenceSHA256','RC24ReviewSHA256' |
        Where-Object {$Options.ContainsKey($_)})
    if($selected.Count -gt 1 -or
       [bool]($selected -like 'RC24*') -ne $Options.ContainsKey('RC24DiskSHA256')){throw 'Ambiguous lab selection'}
    if($selected.Count){return $selected[0]}
    return 'RC21'
}
$selection=Get-BenchSelection $PSBoundParameters
$rc22=$selection -eq 'RC22EvidenceSHA256'
$rc23=$selection -eq 'RC23EvidenceSHA256'
$review=$selection -eq 'RC24ReviewSHA256'
$rc24=$review -or $selection -eq 'RC24EvidenceSHA256'
$bank='D:\ailab\TestData\KernAid\Banco'
$root=if($review){"$bank\Trials\Review"}
      elseif($rc24){$bank}
      elseif($rc23){'D:\ailab\TestData\KernAid\Laboratorio'}
      elseif($rc22){'D:\ailab\KernAid-RC22-Lab'}
      else{'D:\ailab\KernAid-RC21-Lab'}
$disk="$root\Work.vhdx"
$installation=if($rc24){'RC24'}else{'RC21'}
$diskId=if($rc24){'D1B34B60-3C63-4B1B-A2E0-55DBFEE0FB76'}else{'68BFADF9-F6B6-4ED1-88AA-1CDAB2835E42'}
$vmId=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$switchId=[guid]'c08cb7b8-9b3c-408e-8e30-5e16a3aeb444'
$nicId="Microsoft:$vmId\FA221343-9700-4E9F-9B05-12C8E2886000"
$scriptFile=Join-Path $PSScriptRoot 'VerifyUpdate.ps1'
$validator=Join-Path $PSScriptRoot 'Confirm-UpdateTrial.ps1'
$prefix="$root\Prove\Update-$($RunId.ToString('N'))"
function Confirm-FreshSeries {
    if($review){
        $scriptPath=Join-Path $PSScriptRoot 'Confirm-RC24Review.ps1'
        $pin='33F8FB4385CB514179201B3CB0A6C2C93C2772B0899820F183DD2773772EDCCB'
        $receipt='after-r7.json'
        $expected=$RC24ReviewSHA256
    }else{
        $scriptPath=Join-Path $PSScriptRoot 'Confirm-RC24Series.ps1'
        $pin='117F18E79B6AAE4AAB64AD3A8FD5CAB1324B28B0760118E4D0B1790434561B52'
        $receipt='series.json'
        $expected=$RC24EvidenceSHA256
    }
    if((Get-FileHash -LiteralPath $scriptPath).Hash -cne $pin){
        throw 'Unexpected RC24 validator'
    }
    $file=Get-Item -LiteralPath "$root\Prove\$receipt"
    if($file.LinkType -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint -or
       $file.Length -lt 1 -or $file.Length -gt 256KB){throw 'Unexpected RC24 receipt'}
    & $scriptPath -SeriesBytes ([IO.File]::ReadAllBytes($file.FullName)) -ExpectedSHA256 $expected -FinalDiskSHA256 $RC24DiskSHA256
}
function Get-BenchNic {
    # Hyper-V objects can retain an earlier attachment. Reacquire by ID even
    # in the disconnect path and never reuse a pre-connect VM instance.
    $currentVm=Get-VM -Id $vmId -ErrorAction Stop
    if($currentVm.Id -ne $vmId){throw 'Unexpected VM while checking lab adapter'}
    $items=@(Get-VMNetworkAdapter -VM $currentVm -ErrorAction Stop)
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
    if($rc24){
        $paths='D:\ailab','D:\ailab\TestData','D:\ailab\TestData\KernAid',$bank,"$bank\Setup","$bank\Prove"
        if($review){$paths+="$bank\Trials",$root,"$root\Prove"}
        foreach($path in ($paths+@($disk))){
            $item=Get-Item -LiteralPath $path
            if($item.LinkType -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked RC24 path'}
        }
        # Check metadata only. The controller owns authentication and the live PS Direct session.
        $profileFile=Get-Item -LiteralPath "$bank\Setup\AiAgent.dpapi.xml"
        if($profileFile.LinkType -or $profileFile.Attributes -band [IO.FileAttributes]::ReparsePoint -or
           $profileFile.PSIsContainer -or $profileFile.Length -lt 1 -or $vm.Generation -ne 2 -or
           $vm.MemoryStartup -notin 4GB,8GB -or $disks.Count -ne 1 -or
           $disks[0].ControllerType -ne 'SCSI' -or $disks[0].ControllerNumber -ne 0 -or
           $disks[0].ControllerLocation -ne 0){throw 'Unexpected RC24 guest or profile'}
    }
    $vhd=Get-VHD -Path $disk
    if($vm.Name -cne 'KernAid-LAB' -or $vm.State -ne 'Running' -or $vm.Heartbeat -notlike 'Ok*' -or
       $vm.Path -ine 'D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB' -or $vm.AutomaticCheckpointsEnabled -or
       $disks.Count -ne 1 -or $disks[0].Path -ine $disk -or $vhd.ParentPath -or !$vhd.Attached -or
       $vhd.DiskIdentifier -ne $diskId -or $vhd.Path -ine $disk -or
       (Get-VMDvdDrive -VM $vm|Where-Object Path) -or (Get-BenchNic).SwitchName){
        throw 'Expected repaired, isolated Windows lab'
    }
    $folders=$root,"$root\Prove"
    if($review){$folders+=$bank,"$bank\Prove"}
    foreach($folder in $folders){
        if((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint -or
           !(Get-Acl -LiteralPath $folder).AreAccessRulesProtected){throw 'Insecure proof folder'}
    }
    if((Get-FileHash -LiteralPath $scriptFile).Hash -cne 'E17713A03FB47228C47D3CA244F2ACF221A1FB466515D39A4E14B3C3E83E6450' -or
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
$cross=Join-Path $PSScriptRoot 'Confirm-RepairTrial.ps1'
if((Get-FileHash -LiteralPath $cross).Hash -cne 'E28A739008E5179D43F84BEBD46C20B622B2336315E3ADD786B10288B46B8AE4'){
    throw 'Unexpected functional validator'
}
if($rc24){
    $proof=Confirm-FreshSeries
}elseif($rc22 -or $rc23){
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
$repair=& $cross -RunId $RunId -Pass $Pass -RC22Lab:$rc22 -RC23Lab:$rc23 -RC24Lab:($rc24 -and !$review) -RC24Review:$review
$pre=@(Invoke-Command -Session $Guest -FilePath $scriptFile -ArgumentList 'Offline',$RunId,'',$installation)
Save-Observation $pre Offline
$binding=$pre[0].BindingSHA256
$c=$pre[0].Checks
if($pre[0].Ok -isnot [bool] -or !$pre[0].Ok -or $pre[0].Stage -cne 'Complete' -or
   $pre[0].Reason -cne '' -or $pre[0].HResult -ne 0 -or $binding -cnotmatch '^[0-9A-F]{64}$' -or
   $c.RepairBinding -cne $repair.RepairBinding -or $c.Build -ne 26300 -or $c.PnpCode -ne 0 -or $c.ConfigFlags -ne 0 -or $c.ProxyViews -ne 2 -or
   $c.Unmanaged -isnot [bool] -or !$c.Unmanaged -or $c.WinHTTP -cne 'DIRECT' -or
   $c.Link -cnotin 'Down','LowerLayerDown'){throw 'Offline checks failed'}
Assert-BenchOffline
if($rc24){$null=Confirm-FreshSeries}
$switch=Get-VMSwitch -Id $switchId
if($switch.Id -ne $switchId -or $switch.Name -cne 'Default Switch' -or $switch.SwitchType -ne 'Internal'){
    throw 'Missing internal default switch'
}
$nic=Get-BenchNic
if($nic.SwitchName){throw 'Lab adapter no longer isolated'}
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
    $job=Invoke-Command -Session $Guest -FilePath $scriptFile -ArgumentList 'Online',$RunId,$binding,$installation -AsJob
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
$post=@(Invoke-Command -Session $Guest -FilePath $scriptFile -ArgumentList 'VerifyOffline',$RunId,$binding,$installation)
Save-Observation $post VerifyOffline
Assert-BenchOffline
$result=& $validator -RunId $RunId -Offline $pre -Online $online -VerifyOffline $post
if(!$result.Verified){throw 'Unverified run'}
$summary=[ordered]@{
    RunId=$RunId.ToString('D')
    WindowMs=$watch.ElapsedMilliseconds
    SoftwareCount=$result.SoftwareCount
    SearchMs=$result.SearchMs
    Verified=$true
    Disconnected=$true
}
if($rc24){
    $null=Confirm-FreshSeries
    $summary.RepairBinding=$repair.RepairBinding
    $summary.EvidenceSHA256=if($review){$RC24ReviewSHA256}else{$RC24EvidenceSHA256}
    $summary.Series=$proof
}
$summary | ConvertTo-Json -Depth 4 | Out-File -LiteralPath "$prefix-Result.json" -NoClobber
$summary | ConvertTo-Json -Depth 4
