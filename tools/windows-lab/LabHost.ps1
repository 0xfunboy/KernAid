#requires -Version 7.2
[CmdletBinding()]
param(
    [ValidateSet('Status','Start','Save','Probe','Suite','Network','Run','Stop')][string]$Action='Status',
    [ValidateRange(4,900)][int]$WaitSeconds=25
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root='D:\ailab'
$road="$root\TestData\KernAid-0.2.0\Roadmap"
$checker="$root\TestData\KernAid\Scripts\KernAid\Get-KernAidLabStatus.ps1"
$vmId=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$nicId='Microsoft:5EC11988-C299-459C-A80C-D6A5723BFDC2\FA221343-9700-4E9F-9B05-12C8E2886000'
$switchId=[guid]'c08cb7b8-9b3c-408e-8e30-5e16a3aeb444'
$expectedGuard='776B74EE7225F6300C7EFDB1362BEA62F37254423223A0F0D1CDB2594899F2E5'
$controlDisc="$road\KernAid-Control-02.iso"
$qaDisc="$road\KernAid-PRIVATE-03-P91.iso"
$pins=@{
    probe='0'*64
    stop='0'*64
    suite='2015C634DEACD3D16E495B74C136C9092A47D8D992734517F996F612850A3B22'
    network='BD7D9B6E584462CD5407B2B416A5EE3129965F2B3EC08F770771B78E38416A4E'
}
if((Get-FileHash -LiteralPath "$PSScriptRoot\Kvp.ps1").Hash -cne '263EAA29554F1CA42ECF61864DE696E659F4E3975DF51B9F19438AB677EC2C27'){throw 'KVP module changed.'}
. "$PSScriptRoot\Kvp.ps1"

function Assert-LabPath([string]$Path) {
    $entry=Get-Item -LiteralPath $Path
    if(!$entry.PSIsContainer){
        if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected file link.'}
        $entry=$entry.Directory
    }
    while($null -ne $entry) {
        if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected directory link.'}
        $entry=$entry.Parent
    }
}
function Get-LabAdapter {
    $target=Get-VM -Id $vmId
    if($target.Name -cne 'KernAid-LAB' -or $target.Path -ne "$root\VMs\KernAid-LAB\Config\KernAid-LAB"){throw 'VM identity changed.'}
    $interfaces=@(Get-VMNetworkAdapter -VM $target)
    if($interfaces.Count -ne 1 -or $interfaces[0].Id -ne $nicId -or $interfaces[0].IsLegacy){throw 'Unexpected adapter.'}
    return $interfaces[0]
}
function Get-LabState {
    foreach($path in $checker,$controlDisc,$qaDisc){Assert-LabPath $path}
    if((Get-FileHash -LiteralPath $checker).Hash -cne $expectedGuard){throw 'Unexpected media guard.'}
    $status=& $checker
    $target=Get-VM -Id $vmId
    $drives=@(Get-VMDvdDrive -VM $target|Sort-Object ControllerLocation)
    $snaps=@(Get-VMSnapshot -VM $target)
    if($target.Name -cne 'KernAid-LAB' -or $snaps.Count -ne 2 -or $status.VHDXCount -ne 3 -or
       [guid]'87704b83-ab55-4eb9-ac8c-e5b9a37788ca' -notin $snaps.Id -or $drives.Count -ne 3 -or
       $drives[0].Path -ne $controlDisc -or $drives[1].Path -ne $qaDisc -or $drives[2].Path -or
       $drives[0].ControllerLocation -ne 1 -or $drives[1].ControllerLocation -ne 2){throw 'Unexpected checkpoint or media.'}
    $nic=Get-LabAdapter
    if($nic.Connected -and $nic.SwitchId -ne $switchId){throw 'Unrecognised switch.'}
    if([string]$target.State -cne $status.State -or [int]$nic.Connected -ne $status.Connected){throw 'VM or adapter state changed during inspection.'}
    return $status
}
function Assert-LabIdleHost {
    # The host-side configuration is readable even when guest KVP is offline.
    # Do not relax the Running check for any publish or remove operation.
    $component='2A34B1C2-FD73-4043-8A5B-DD2159BC743F'
    $id="Microsoft:$vmId\$component"
    $where="InstanceID='Microsoft:$vmId\\$component'"
    $rows=@(Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_KvpExchangeComponentSettingData -Filter $where -OperationTimeoutSec 5 -ErrorAction Stop)
    if($rows.Count -ne 1 -or $rows[0].InstanceID -ne $id -or
       (Read-KernAidKvpItem -Direction Host -Items $rows[0].HostExchangeItems)){
        throw 'Missing or busy host mailbox. Preserve the current lab state.'
    }
}
function Start-LabSession($Before) {
    if($Before.State -notin 'Saved','Off','Running' -or $Before.Connected){throw 'Unexpected lab state before start.'}
    Assert-LabIdleHost
    $target=Get-VM -Id $vmId
    if($target.Id -ne $vmId -or $target.Name -cne 'KernAid-LAB' -or [string]$target.State -cne $Before.State -or
       (Get-LabAdapter).Connected){throw 'VM or adapter state changed before start.'}
    if($Before.State -in 'Saved','Off'){Start-VM -VM $target -Confirm:$false}
    $started=Get-LabState
    if($started.State -ne 'Running' -or $started.Connected -or (Get-KernAidExchange -Direction Host)){
        throw 'The requested offline start could not be verified.'
    }
    Add-LabEvent 'start' 'running offline'
    return $started
}
function Get-LabChannelStatus($State) {
    $job=$null
    $reply=$null
    if($State.State -eq 'Running'){
        $job=[bool](Get-KernAidExchange -Direction Host)
        $reply=[bool](Get-KernAidExchange -Direction Guest)
    }
    [pscustomobject]@{
        VM=$State.Name;State=$State.State;Connected=$State.Connected;DVD=$State.DVD
        JobPresent=$job;GuestResultPresent=$reply
        Agent=if($State.State -ne 'Running'){'Inactive VM'}
              elseif($State.Connected -or $job){'Check the active run or interrupted operation first'}
              else{'Use Probe for a fresh result'}
    }
}
function Get-LabFreeBytes { [IO.DriveInfo]::new('D:\').AvailableFreeSpace }
function Save-LabSession {
    $current=Get-LabState
    $target=Get-VM -Id $vmId
    $config="$root\VMs\KernAid-LAB\Config\KernAid-LAB"
    Assert-LabPath $config
    if($current.State -ne 'Running' -or $current.Connected -or $target.ConfigurationLocation -ne $config -or
       $target.Id -ne $vmId -or $target.Name -cne 'KernAid-LAB' -or
       (Get-LabFreeBytes) -lt ($target.MemoryAssigned+2GB) -or
       (Get-KernAidExchange -Direction Host)){throw 'Only an idle offline VM with space on D may be saved.'}
    # A previous timeout can leave the worker draining a cancelled job.
    # A new READY requires that previous task to have actually finished.
    $probe=Invoke-LabJob 'probe' $WaitSeconds
    if($probe.State -cne 'READY'){throw 'Guest readiness was not confirmed.'}
    $current=Get-LabState
    Add-LabEvent 'save' 'check idle offline state'
    $target=Get-VM -Id $vmId
    if($current.State -ne 'Running' -or $current.Connected -or $target.State -ne 'Running' -or
       $target.Id -ne $vmId -or $target.Name -cne 'KernAid-LAB' -or $target.ConfigurationLocation -ne $config -or
       (Get-LabFreeBytes) -lt ($target.MemoryAssigned+2GB) -or
       (Get-KernAidExchange -Direction Host) -or (Get-LabAdapter).Connected){throw 'Lab changed before save.'}
    Save-VM -VM $target -Confirm:$false
    $saved=Get-LabState
    if($saved.State -ne 'Saved' -or $saved.Connected){throw 'Check Hyper-V state. No forced stop attempted.'}
    Add-LabEvent 'save' 'saved offline'
    return $saved
}
function Add-LabEvent([string]$Name,[string]$Text) {
    $event=[ordered]@{utc=[DateTime]::UtcNow.ToString('o');event=$Name;detail=$Text}
    $event|ConvertTo-Json -Compress|Out-File -LiteralPath $log -Append -Encoding utf8
}
function Close-LabNetwork {
    $nic=Get-LabAdapter
    if($nic.Connected){
        if($nic.SwitchId -ne $switchId){throw 'Network changed externally. Manual review required.'}
        Disconnect-VMNetworkAdapter -VMNetworkAdapter $nic -Confirm:$false
    }
    if((Get-LabAdapter).Connected){throw 'Failed to restore offline state.'}
    Add-LabEvent 'network' 'offline confirmed'
}
function Test-LabDone([string]$Mode,[string]$Stats) {
    if($Mode -eq 'probe' -or $Mode -eq 'stop'){return $Stats -ceq '-'}
    if($Stats -cnotmatch '\A[0-9]{1,10}(?:,[0-9]{1,10}){0,19}\z'){return $false}
    $v=[long[]]($Stats.Split(','))
    if($Mode -eq 'network'){
        return ($v.Count -eq 7 -and $v[0] -eq 0 -and $v[1] -eq 1 -and $v[2] -ge 1 -and $v[2] -le 200 -and
            $v[3] -eq 1 -and $v[4] -eq 1 -and $v[5] -eq 1 -and $v[6] -eq 0)
    }
    if($v.Count -ne 20){return $false}
    foreach($code in $v[0..7]){if($code -ne 0){return $false}}
    # Five samples, integer means rounded down. Every high sample contributes
    # at least 90. The post-test peak must fit the recorded mean.
    return ($v[8] -le 100 -and $v[8] -ge $v[9]+10 -and $v[10] -in 4,5 -and $v[11] -ge 50 -and $v[11] -le 120 -and
        $v[8]*5 -ge $v[10]*90 -and $v[8]*5 -le $v[10]*100+(5-$v[10])*89 -and $v[14] -le $v[9]*5+4 -and
        $v[12] -ge 3500 -and $v[12] -le 5000 -and $v[13] -ge 3500 -and $v[13] -le 5000 -and
        [Math]::Max($v[12],$v[13])*4 -le [Math]::Min($v[12],$v[13])*5 -and
        $v[9] -le $v[14] -and $v[14] -lt 85 -and $v[15] -lt 85 -and
        $v[16] -eq 1 -and $v[17] -ge 2 -and $v[17] -le 4096 -and $v[18] -le $v[17]-2 -and $v[19] -le 256)
}
function Invoke-LabJob([string]$Mode,[int]$Timeout) {
    $before=Get-LabState
    if($before.State -ne 'Running' -or $before.Connected -ne 0 -or (Get-KernAidExchange -Direction Host)){
        throw 'Expected an offline running lab and an empty job slot.'
    }
    $nonce=[guid]::NewGuid().ToString('N')
    $message="v1|$nonce|$Mode|"+$pins[$Mode]
    $connected=$false
    $last=''
    $completed=$null
    $posted=$false
    $progress=-1
    Add-LabEvent 'pending' $message
    try {
        Set-KernAidJob -Value $message -Previous '' -Confirm:$false
        $posted=$true
        $timer=[Diagnostics.Stopwatch]::StartNew()
        do {
            if((Get-KernAidExchange -Direction Host) -cne $message){throw 'The pending job changed.'}
            $response=Get-KernAidExchange -Direction Guest
            if($response -and $response.StartsWith("v1|$nonce|",[StringComparison]::Ordinal) -and $response -cne $last) {
                $last=$response
                $parts=$response.Split('|')
                $stage=$parts[2]
                $stats=$parts[4]
                Add-LabEvent 'reply' $response
                if($stage -ceq 'FAILED'){throw "Guest failed in $Mode, code $($parts[3]). See $log"}
                if($parts[3] -cne '0'){throw 'Unexpected result code.'}
                if($stage -ceq 'WAIT_NET') {
                    if($Mode -ne 'network' -or $connected -or $stats -cne '1,0,0,1,110'){throw 'Invalid network transition.'}
                    # Only the operator's Network or Run action enables this branch.
                    $fresh=Get-LabState
                    $sw=Get-VMSwitch -Id $switchId
                    if($fresh.Connected -ne 0 -or $fresh.State -ne 'Running' -or $sw.SwitchType -ne 'Internal' -or
                        $sw.Name -ne 'Default Switch' -or (Get-KernAidExchange -Direction Host) -cne $message -or
                        (Get-KernAidExchange -Direction Guest) -cne $response){throw 'Network preconditions changed.'}
                    $nic=Get-LabAdapter
                    if($nic.Connected){throw 'Network already connected.'}
                    Add-LabEvent 'network' 'attach temporary Default Switch'
                    $connected=$true
                    Connect-VMNetworkAdapter -VMNetworkAdapter $nic -SwitchName $sw.Name
                    $live=Get-LabAdapter
                    if(!$live.Connected -or $live.SwitchId -ne $switchId){throw 'Adapter did not connect.'}
                } elseif($stage -ceq 'RUNNING') {
                    if($Mode -notin 'network','suite' -or $connected -or $stats -cnotmatch '\A(?:-|[1-8])\z' -or
                       ($Mode -eq 'network' -and $stats -ne '-')){throw 'Unexpected progress.'}
                    $step=if($stats -eq '-'){0}else{[int]$stats}
                    if($step -le $progress){throw 'Repeated or reversed progress.'}
                    $progress=$step
                } else {
                    $expected=if($Mode -eq 'probe'){'READY'}elseif($Mode -eq 'stop'){'STOPPED'}else{'DONE'}
                    if($stage -cne $expected -or ($Mode -eq 'network' -and !$connected) -or !(Test-LabDone $Mode $stats)){
                        throw 'Uncorroborated lab result.'
                    }
                    $end=Get-LabState
                    if($end.State -ne 'Running' -or $end.Connected -ne [int]$connected){throw 'VM state changed during the job.'}
                    $completed=[pscustomobject]@{Action=$Mode;State=$stage;Counters=$stats;Seconds=[Math]::Round($timer.Elapsed.TotalSeconds,2);Report=$log}
                    break
                }
            }
            Start-Sleep -Milliseconds 750
        } while($timer.Elapsed.TotalSeconds -lt $Timeout)
        if(!$completed){throw "No fresh $Mode result before timeout. Check AvviaLab inside KernAid-LAB. See $log"}
    } finally {
        try {
            if($connected){Close-LabNetwork}
        } finally {
            $actual=Get-KernAidExchange -Direction Host
            if($actual -ceq $message){Remove-KernAidJob -Previous $message -Confirm:$false}
            elseif($actual){throw 'New job observed. Preserved for manual review.'}
            elseif($posted){throw 'Published job disappeared before removal. Result discarded.'}
            if(Get-KernAidExchange -Direction Host){throw 'KVP still populated.'}
            Add-LabEvent 'cleanup' 'job absent'
            if((Get-LabAdapter).Connected){throw 'Lab still connected. Inspect the active adapter before another job.'}
            Add-LabEvent 'verified' 'offline and job absent'
        }
    }
    # A pipeline consumer can act on emitted objects before finally runs.
    if($completed){return $completed}
}

if($MyInvocation.InvocationName -eq '.'){return}
$initial=Get-LabState
if($Action -eq 'Status'){
    Get-LabChannelStatus $initial
    return
}
Assert-LabPath "$root\TestData\KernAid\Reports"
$lockPath="$road\lab-kvp.lock"
if(Test-Path -LiteralPath $lockPath){Assert-LabPath $lockPath}
$lease=[IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None')
try {
    $log=Join-Path "$root\TestData\KernAid\Reports" ("KernAid-Channel-"+[guid]::NewGuid().ToString('N')+'.jsonl')
    $initial=Get-LabState
    if($initial.Connected){throw 'Lab must start offline.'}
    $plan=[ordered]@{utc=[DateTime]::UtcNow.ToString('o');target=$vmId;action=$Action;before=$initial
        evidence='Controller and QA media verified by digest. Dedicated KVP link on isolated Hyper-V guest.'
        risk='Temporary KVP, bounded CPU load for Suite. Network or Run enables guest-wide networking temporarily for Microsoft Learn and, from P5, three synthetic GemRouter cases.'
        backup='Clean checkpoint 87704b83-ab55-4eb9-ac8c-e5b9a37788ca. Require an empty job slot before posting.'
        validate='Match nonce and measured results, verify offline state and KVP cleanup.'
        rollback='Disconnect only our attachment, remove only our matching job. If Start was requested leave VM available. No reboot.'}
    if($Action -eq 'Save'){
        $plan.evidence='Save the idle KernAid-LAB guest with both DVDs in place to test a headless resume.'
        $plan.risk='Windows pauses. Session memory is preserved in the private Hyper-V storage on D.'
        $plan.validate='Require a fresh idle Probe, an offline Saved state, then Start and a new Probe before further tests.'
        $plan.rollback='Resume the same VM with Start. Preserve a different state. No checkpoint reversion.'
    }
    $plan|ConvertTo-Json -Compress -Depth 6|Out-File -LiteralPath $log -NoClobber -Encoding utf8
    if($Action -eq 'Save'){Save-LabSession;return}
    if($Action -eq 'Start'){Start-LabSession $initial;return}
    if($Action -eq 'Stop'){Invoke-LabJob 'stop' $WaitSeconds;return}
    Invoke-LabJob 'probe' $WaitSeconds
    if($Action -in 'Run','Suite'){Invoke-LabJob 'suite' 1680}
    if($Action -in 'Run','Network'){Invoke-LabJob 'network' 210}
} finally {$lease.Dispose()}
