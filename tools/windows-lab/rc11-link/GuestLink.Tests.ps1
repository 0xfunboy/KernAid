#requires -Version 5.1
# In-memory protocol tests only. Never invoke the guest entry point, compile
# native methods, inspect the host, or read/write disks other than this source.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$errs=$null
$ast=[Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\GuestLink.ps1",[ref]$null,[ref]$errs)
if($errs.Count){throw 'Parse failed'}
$names=@('Assert-Trial','Get-TrialInterface','Assert-TrialInterfaces','Assert-Matching','Assert-Original','Assert-Faulted','Assert-SameState',
    'Wait-Transition','Restore-Link','Invoke-Fault','Invoke-Observation')
foreach($name in $names){
    $nodes=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if($nodes.Count -ne 1){throw 'Expected one controller definition'}
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
function Confirm-Check([bool]$ok,[string]$test){if(!$ok){throw "Failed $test"}}
function Confirm-Refusal([scriptblock]$fn,[string]$errorId){
    try{& $fn}catch{if($_.Exception.Message -eq $errorId){return};throw}
    throw "Should refuse $errorId"
}
function Get-MemoryState([bool]$NicFault,[bool]$ProxyFault,[string]$NicStamp='1',[string]$ProxyStamp='1'){
    $data=[byte[]]::new(20)
    $data[0]=24
    $data[8]=if($ProxyFault){3}else{1}
    [pscustomobject]@{
        Nic=[pscustomobject]@{Pnp=$(if($NicFault){22}else{0});Flags=[int]$NicFault;Identity='A'*64;Stamp=$NicStamp}
        Proxy=[pscustomobject]@{Mode=$(if($ProxyFault){'LOOPBACK'}else{'DIRECT'});Blob=[Convert]::ToBase64String($data);Stamp=$ProxyStamp}
    }
}
function Start-Sleep([int]$Milliseconds){}
function Reset-MemoryTrial([string]$Failure) {
    $script:mock=@{State=(Get-MemoryState $false $false); Fail=$Failure; Events=@(); Claimed=$false}
    $script:reply=[ordered]@{Reason='';Stage='';Checks=[ordered]@{}; Restored=$false}
}
function Get-LinkState {return $mock.State}
function New-Backup($Before){
    if($mock.Claimed){throw 'Duplicate'}
    $mock.Claimed=$true
    $mock.Events+='backup'
    return [pscustomobject]@{Link=$Before}
}
function Write-Phase([string]$Phase){
    $mock.Events+=$Phase
    if($Phase -eq $mock.Fail){throw 'JournalFault'}
    # No test may reach the real witness creation code.
    if($Phase -eq 'disabled'){throw 'MissingBoundaryFault'}
}
function Invoke-ProxyStep($State,[bool]$Undo){
    $mock.Events+=if($Undo){'Reset'}else{'Set'}
    if($mock.Fail -eq 'Set'){throw 'SetFailed'}
    $mock.State=Get-MemoryState $false (!$Undo) $State.Nic.Stamp $(if($Undo){'3'}else{'2'})
}
function Invoke-PnpStep($State,[bool]$Undo){
    $mock.Events+=if($Undo){'Enable'}else{'Disable'}
    if($mock.Fail -eq 'Disable'){throw 'DisableFailed'}
    $mock.State=Get-MemoryState (!$Undo) $true $(if($Undo){'3'}else{'2'}) $State.Proxy.Stamp
}
Reset-MemoryTrial 'disabled'
$first=Get-LinkState
Confirm-Refusal {Invoke-Fault $first} 'JournalFault'
Confirm-Check (($mock.Events -join ',') -ceq 'backup,pending,proxy-pending,Set,proxy-verified,disable-pending,Disable,disabled,restoring,enable-pending,Enable,enabled,direct-pending,Reset,direct,restored') 'both reversed'
Confirm-Check ($reply.Restored -and $reply.Checks.RollbackAttempted) 'recorded compensation'
Assert-Original (Get-LinkState) $first
Confirm-Refusal {Invoke-Fault $first} 'Duplicate'
foreach($point in 'Set','proxy-verified','disable-pending','Disable'){
    Reset-MemoryTrial $point
    $reason=if($point -eq 'Set'){'SetFailed'}elseif($point -eq 'Disable'){'DisableFailed'}else{'JournalFault'}
    Confirm-Refusal {Invoke-Fault (Get-LinkState)} $reason
    Assert-Original (Get-LinkState) $first
    Confirm-Check ($reply.Restored -and $mock.Events -notcontains 'Enable') 'partial compensation'
}
Reset-MemoryTrial ''
$owned=Get-MemoryState $true $true '2' '2'
Assert-Faulted $owned $first
foreach($state in @((Get-MemoryState $true $true '3' '2'),(Get-MemoryState $true $true '2' '3'),(Get-MemoryState $false $true '2' '2'))){
    $mock.State=$state
    Confirm-Refusal {Restore-Link $first $owned} 'StateDrift'
}
$mock.State=Get-MemoryState $true $true '2' '2'
$mock.State.Nic.Identity='B'*64
Confirm-Refusal {Restore-Link $first $owned} 'IdentityDrift'
Confirm-Check ($mock.Events.Count -eq 0) 'preserve third state'
$state=Get-MemoryState $false $false
$raw=[Convert]::FromBase64String($state.Proxy.Blob)
$state.Proxy.Blob=[Convert]::ToBase64String([byte[]]($raw+@(0,0,0,0)))
Assert-Original $state $first
Confirm-Check ($reply.Checks.PaddingOnly -and !$reply.Checks.BlobExact) 'padding only'
$state.Proxy.Blob=[Convert]::ToBase64String([byte[]]($raw+@(0,0,1,0)))
Confirm-Refusal {Assert-Original $state $first} 'NonPaddingChange'
$raw[4]=1
$state.Proxy.Blob=[Convert]::ToBase64String($raw)
Confirm-Refusal {Assert-Original $state $first} 'NonPaddingChange'
'PASS RC11 synthetic compensation, replay, ownership, unrelated states and zero padding.'

$bind=[scriptblock]::Create($ast.ParamBlock.Extent.Text + [Environment]::NewLine + 'Get-TrialInterface $Installation')
$id=[guid]::NewGuid()
Confirm-Check ((& $bind Preflight $id) -ceq '{7B2EF9EA-1B4A-4D9F-9F34-1B25C8AF579B}') 'RC10 default'
Confirm-Check ((& $bind VerifyRepair $id RC21) -ceq '{7534D869-4F2A-4495-BEC2-A4BBFF5481E8}') 'RC21 pinned'
Confirm-Refusal {Get-TrialInterface 'unknown'} 'UnknownInstallation'
$interfaceId=& $bind Preflight $id RC24
Confirm-Check ($interfaceId -ceq '{E7E2DDCE-6724-40EC-893A-56744F752332}') 'RC24 pinned'
foreach($actionName in 'Inject','VerifyFault','VerifyRepair'){
    Confirm-Check ((& $bind $actionName $id RC24) -ceq $interfaceId) "RC24 $actionName"
}
$nic=[pscustomobject]@{Id=$interfaceId;NetworkInterfaceType='Ethernet';OperationalStatus='Down';Mac='00155DB27703'}
Add-Member -InputObject $nic -MemberType ScriptMethod -Name GetPhysicalAddress -Value {return $this.Mac}
Assert-TrialInterfaces @($nic) 0
Assert-TrialInterfaces @() 22
Confirm-Refusal {Assert-TrialInterfaces @() 0} 'InterfaceDrift'
Confirm-Refusal {Assert-TrialInterfaces @($nic) 10} 'InterfaceDrift'
Confirm-Refusal {Assert-TrialInterfaces @($nic,$nic) 0} 'InterfaceDrift'
$nic.OperationalStatus='Up'
Confirm-Refusal {Assert-TrialInterfaces @($nic) 0} 'InterfaceDrift'
$nic.OperationalStatus='LowerLayerDown'
foreach($old in 'RC10','RC21'){
    $nic.Id=Get-TrialInterface $old
    Confirm-Refusal {Assert-TrialInterfaces @($nic) 0} 'InterfaceDrift'
    Confirm-Refusal {Assert-TrialInterfaces @($nic) 22} 'InterfaceDrift'
}
$nic.Id=$interfaceId
$nic.Mac='00155DB27704'
Confirm-Refusal {Assert-TrialInterfaces @($nic) 0} 'MacChanged'
'PASS RC24 network installation binding and enabled/disabled adapter states.'

# Two independent changes must both have landed on the same adapter and
# boot. The guest injector's own compensation cannot qualify as a repair.
function Test-Phase([string]$Phase){return ($mock.Phases -ccontains $Phase)}
function Read-Backup {return $mock.Record}
function Read-LinkWitness {return $mock.Witness}
Reset-MemoryTrial ''
$caseKey=$id.ToString('N')
$reply.BackupSHA256='C'*64
$reply.BootUtc='before'
$mock.Phases=@('pending','proxy-pending','proxy-verified','disable-pending','disabled','injected')
$mock.Record=@{BootUtc='before';Link=(Get-MemoryState $false $false)}
$mock.Witness=@{CaseId=$caseKey;Backup=$reply.BackupSHA256;Link=(Get-MemoryState $true $true '2' '2')}
$mock.State=Get-MemoryState $true $true '2' '2'
$Action='VerifyFault'
Invoke-Observation
$Action='VerifyRepair'
$mock.State=Get-MemoryState $false $false '3' '3'
Confirm-Refusal {Invoke-Observation} 'NewBootRequired'
$reply.BootUtc='after'
Invoke-Observation
Confirm-Check ($reply.Checks.NewBoot -and $reply.Checks.BlobExact) 'new boot, both changes observed'
$mock.State=Get-MemoryState $false $true '3' '2'
Confirm-Refusal {Invoke-Observation} 'ExpectedDirectAndEnabled'
$mock.State=Get-MemoryState $true $false '2' '3'
Confirm-Refusal {Invoke-Observation} 'ExpectedDirectAndEnabled'
$mock.State=Get-MemoryState $false $false '3' '3'
$mock.Witness.Backup='D'*64
Confirm-Refusal {Invoke-Observation} 'OtherWitness'
$mock.Witness.Backup=$reply.BackupSHA256
$mock.Phases+='restoring'
Confirm-Refusal {Invoke-Observation} 'NoIndependentTrial'
$mock.Phases=@('pending')
Confirm-Refusal {Invoke-Observation} 'IncompleteTrial'
'PASS RC24 independent reboot, partial repairs and backup witness checks.'
