#requires -Version 7.2
# Exercise the exact job controller with no Hyper-V access or filesystem writes.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot\..\LabHost.ps1"
$log='mock'
function Assert-LabFixture([bool]$Good){if(!$Good){throw 'Unexpected lab controller result.'}}
function Get-LabState {[pscustomobject]@{State='Running';Connected=[int]$mock.Connected}}
function Add-LabEvent([string]$Name,[string]$Text){$mock.Events.Add($Name)}
function Get-LabAdapter {[pscustomobject]@{Connected=$mock.Connected;SwitchId=$mock.SwitchId}}
function Get-VMSwitch([guid]$Id){
    Assert-LabFixture ($Id -eq $switchId)
    [pscustomobject]@{SwitchType='Internal';Name='Default Switch'}
}
function Connect-VMNetworkAdapter($VMNetworkAdapter,[string]$SwitchName){
    Assert-LabFixture (!$VMNetworkAdapter.Connected -and $SwitchName -ceq 'Default Switch')
    $mock.Connected=$true
    $mock.Connections++
}
function Disconnect-VMNetworkAdapter($VMNetworkAdapter,[bool]$Confirm){
    Assert-LabFixture ($VMNetworkAdapter.Connected -and $VMNetworkAdapter.SwitchId -eq $switchId)
    $mock.Connected=$false
    $mock.Restores++
}
function Set-KernAidJob([string]$Value,[string]$Previous,[bool]$Confirm){
    Assert-LabFixture (!$mock.Job -and !$Previous)
    $mock.Job=$Value
}
function Remove-KernAidJob([string]$Previous,[bool]$Confirm){
    Assert-LabFixture ($mock.Job -ceq $Previous)
    $mock.Job=''
}
function Start-Sleep([int]$Milliseconds){$mock.Polls++;if($mock.Polls -gt 6){throw 'Unbounded polling.'}}
function Get-KernAidExchange([string]$Direction){
    if($Direction -eq 'Host'){return $mock.Job}
    if($mock.Polls -eq 0){return 'v1|00000000000000000000000000000000|DONE|0|-'}
    if($mock.Scenario -eq 'foreign'){
        $mock.Job='v1|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|probe|'+('0'*64)
        throw 'Job overwritten by a second actor.'
    }
    $parts=$mock.Job.Split('|')
    $head="v1|$($parts[1])|"
    if($mock.Scenario -eq 'wrongstep'){return $head+'WAIT_NET|0|1,0,0,1,110'}
    switch($parts[2]){
        probe {return $head+'READY|0|-'}
        stop {return $head+'STOPPED|0|-'}
        suite {return $head+'DONE|0|0,0,0,0,0,0,0,0,97,8,5,85,3750,3760,10,31,1,79,0,1'}
        network {
            if(!$mock.Connected){
                if($mock.Scenario -eq 'skip'){return $head+'DONE|0|0,1,4,1,1,1,0'}
                return $head+'WAIT_NET|0|1,0,0,1,110'
            }
            if($mock.Scenario -eq 'failure'){return $head+'FAILED|51|-'}
            if($mock.Scenario -eq 'conflict'){$mock.SwitchId=[guid]::Empty;throw 'Network changed externally.'}
            if($mock.Scenario -eq 'stale'){return $head+'DONE|0|0,1,4,1,0,1,0'}
            if($mock.Scenario -eq 'missing'){$mock.Job=''}
            if($mock.Scenario -eq 'late-conflict'){$mock.SwitchId=[guid]::Empty}
            return $head+'DONE|0|0,1,4,1,1,1,0'
        }
    }
}
$mock=@{Job='';Polls=0}
$counters='0,0,0,0,0,0,0,0,97,8,5,85,3750,3760,10,31,1,79,0,1'
Assert-LabFixture (Test-LabDone 'suite' $counters)
foreach($bad in '20,8,5','97,0,5','100,8,4'){
    Assert-LabFixture (!(Test-LabDone 'suite' $counters.Replace('97,8,5',$bad)))
}
foreach($bad in '0,79,0,1','1,79,78,1','1,0,0,1','1,79,0,9999999999'){
    Assert-LabFixture (!(Test-LabDone 'suite' $counters.Replace('1,79,0,1',$bad)))
}
$sample=[pscustomobject]@{Name='KernAid-LAB';State='Off';Connected=0;DVD=@()}
$inactive=Get-LabChannelStatus $sample
Assert-LabFixture ($null -eq $inactive.JobPresent -and $null -eq $inactive.GuestResultPresent)
$sample.State='Running'
$idle=Get-LabChannelStatus $sample
Assert-LabFixture (!$idle.JobPresent -and $idle.GuestResultPresent -and $idle.Agent -match 'Probe')
$sample.Connected=1
Assert-LabFixture ((Get-LabChannelStatus $sample).Agent -match 'interrupted')
foreach($test in 'probe','stop','suite','network','wrongstep','skip','failure','stale','conflict','foreign','missing','late-conflict') {
    $mock=@{Scenario=$test;Connected=$false;SwitchId=$switchId;Connections=0;Restores=0;Polls=0;Job='';Events=[Collections.Generic.List[string]]::new()}
    $mode=if($test -eq 'wrongstep'){'suite'}elseif($test -in 'probe','stop','suite'){$test}else{'network'}
    $failed=$false
    $published=[Collections.Generic.List[object]]::new()
    try {Invoke-LabJob $mode 4 | ForEach-Object {$published.Add($_)}}
    catch {
        if($test -in 'probe','stop','suite','network'){throw}
        $failed=$true
    }
    if($test -in 'missing','late-conflict' -and (!$failed -or $published.Count)) {throw "Accepted or published $test before cleanup."}
    Assert-LabFixture ($published.Count -eq [int](!$failed))
    Assert-LabFixture ($failed -eq ($test -notin 'probe','stop','suite','network'))
    if($test -eq 'foreign'){
        Assert-LabFixture ($mock.Job -ceq ('v1|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|probe|'+('0'*64)) -and !$mock.Connections)
        continue
    }
    Assert-LabFixture (!$mock.Job -and $mock.Polls -gt 0)
    Assert-LabFixture ($mock.Events.Contains('verified') -eq ($test -notin 'conflict','late-conflict','missing'))
    if($test -in 'conflict','late-conflict'){
        Assert-LabFixture ($mock.Connected -and $mock.Restores -eq 0)
    }else{
        Assert-LabFixture (!$mock.Connected -and $mock.Connections -eq $mock.Restores)
        Assert-LabFixture ($mock.Connections -eq [int]($test -in 'network','failure','stale','missing'))
    }
}
Write-Output 'PASS host control, nonce isolation, expected switch, offline rollback after errors and preservation of unexpected state.'

function Get-LabFreeBytes { if($mock.Scenario -eq 'space'){9GB}else{20GB} }
function Assert-LabPath([string]$Path) { Assert-LabFixture ($Path -ceq "$root\VMs\KernAid-LAB\Config\KernAid-LAB") }
function Get-LabState { [pscustomobject]@{State=$mock.State;Connected=[int]$mock.Connected} }
function Get-VM([guid]$Id) {
    Assert-LabFixture ($Id -eq $vmId)
    [pscustomobject]@{Name='KernAid-LAB';Id=$Id;State=$mock.State;MemoryAssigned=8GB;ConfigurationLocation=$mock.Config}
}
function Invoke-LabJob([string]$Mode,[int]$Timeout) {
    Assert-LabFixture ($Mode -eq 'probe' -and $Timeout -gt 0)
    $mock.Probes++
    if($mock.Scenario -eq 'draining'){throw 'Previous operation still active.'}
    if($mock.Scenario -eq 'reconnected'){$mock.Connected=$true}
    if($mock.Scenario -eq 'newjob'){$mock.Job='new job'}
    [pscustomobject]@{State='READY'}
}
function Save-VM($VM,[bool]$Confirm) {
    Assert-LabFixture ($VM.Id -eq $vmId -and !$mock.Job -and !$mock.Connected)
    $mock.Saves++
    if($mock.Scenario -ne 'nochange'){$mock.State='Saved'}
}
foreach($test in 'idle','online','path','space','pending','off','nochange','draining','reconnected','newjob') {
    $mock=@{Scenario=$test;Connected=($test -eq 'online');Saves=0;State='Running';Job='';Probes=0;SwitchId=$switchId
        Config="$root\VMs\KernAid-LAB\Config\KernAid-LAB";Events=[Collections.Generic.List[string]]::new()}
    if($test -eq 'path'){$mock.Config='C:\other'}
    if($test -eq 'pending'){$mock.Job='in progress'}
    if($test -eq 'off'){$mock.State='Off'}
    $failed=$false
    try { $state=Save-LabSession }
    catch {if($test -eq 'idle'){throw};$failed=$true}
    Assert-LabFixture ($failed -eq ($test -ne 'idle') -and $mock.Saves -eq [int]($test -in 'idle','nochange'))
    Assert-LabFixture ($mock.Probes -eq [int]($test -in 'idle','nochange','draining','reconnected','newjob'))
    if(!$failed){Assert-LabFixture ($state.State -eq 'Saved' -and !$state.Connected)}
}
Write-Output 'PASS save only an offline, idle, pinned lab with adequate space on D and verify the resulting state.'

function Get-CimInstance {
    [CmdletBinding()]param($Namespace,$ClassName,$Filter,$OperationTimeoutSec)
    $component='2A34B1C2-FD73-4043-8A5B-DD2159BC743F'
    Assert-LabFixture ($Namespace -eq 'root\virtualization\v2' -and $ClassName -eq 'Msvm_KvpExchangeComponentSettingData' -and
        $Filter -ceq "InstanceID='Microsoft:$vmId\\$component'")
    if($mock.Scenario -eq 'missing'){return}
    $items=@()
    if($mock.Scenario -eq 'pending'){
        $items=@('<INSTANCE CLASSNAME="Msvm_KvpExchangeDataItem"><PROPERTY NAME="Name" TYPE="string"><VALUE>KernAid.Lab.v1.Job</VALUE></PROPERTY><PROPERTY NAME="Source" TYPE="uint16"><VALUE>0</VALUE></PROPERTY><PROPERTY NAME="Data" TYPE="string"><VALUE>v1|'+('a'*32)+'|probe|'+('0'*64)+'</VALUE></PROPERTY></INSTANCE>')
    }
    if($mock.Scenario -eq 'reconnected'){$mock.Connected=$true}
    [pscustomobject]@{InstanceID="Microsoft:$vmId\$component";HostExchangeItems=$items}
}
function Start-VM($VM,[bool]$Confirm) {
    Assert-LabFixture ($VM.Id -eq $vmId -and !$mock.Job -and !$mock.Connected)
    $mock.Starts++
    if($mock.Scenario -eq 'newjob'){$mock.Job='other'}
    $mock.State='Running'
}
foreach($test in 'Saved','Off','Running','reconnected','missing','pending','newjob') {
    $mock=@{Scenario=$test;Connected=$false;State='Saved';Starts=0;Config='';SwitchId=$switchId;Job=''
        Events=[Collections.Generic.List[string]]::new()}
    if($test -in 'Running','Off'){$mock.State=$test}
    $failed=$false
    try { $state=Start-LabSession (Get-LabState) }
    catch {if($test -in 'Saved','Off','Running'){throw};$failed=$true}
    Assert-LabFixture ($failed -eq ($test -notin 'Saved','Off','Running'))
    Assert-LabFixture ($mock.Starts -eq [int]($test -in 'Saved','Off','newjob'))
    Assert-LabFixture ($mock.Events.Contains('start') -eq !$failed)
}
Write-Output 'PASS start only with empty pinned KVP settings, offline adapter and checked final state.'
