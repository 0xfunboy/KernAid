#requires -Version 7.2
# Read-only fixtures. All Hyper-V calls, media hashes and journals are simulated.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-VM {throw 'No VM access in this test.'}
function Get-CimInstance {throw 'No CIM access in this test.'}
function Set-VMDvdDrive {throw 'No actual media changes in this test.'}
. "$PSScriptRoot\..\Stage-RepairDisc.ps1" -Mode Status -Revision 1 -ExpectedIso ('a'*64)

function Assert-RepairFixture([bool]$Value,[string]$Label){
    if(!$Value){throw "Repair media fixture failed for $Label."}
}
function Assert-RepairRefusal([scriptblock]$Call,[string]$Label){
    $rejected=$false
    try {$null=& $Call} catch {$rejected=$true}
    Assert-RepairFixture $rejected $Label
}
function New-RepairFixture {
    $config="$root\VMs\KernAid-LAB"
    $machine=[pscustomobject]@{
        Name='KernAid-LAB';Id=$vmId;State='Running';Generation=2;Path="$config\Config\KernAid-LAB"
        SnapshotFileLocation="$root\VMs\KernAid-LAB\Checkpoints";SmartPagingFilePath="$config\Paging"
        AutomaticStartAction='Nothing';AutomaticCheckpointsEnabled=$false
    }
    @{
        Target=$machine;Records=@{};Writes=[Collections.Generic.List[string]]::new()
        OriginalChecks=0;Connected=$false;Job=$false;Secure='On';TPM=$true;Polls=0
        Media=@($controlDisc,$qaDisc,'');Number=0;Location=3;Fault='';Iso=$digest
        Pins=@($expectedGuard,('B'*64),('C'*64))
        Snapshots=@([guid]'489661fe-c7d0-4a55-9a63-ddc31323b949',[guid]'87704b83-ab55-4eb9-ac8c-e5b9a37788ca')
        Chain=@("$config\Disks\child.avhdx","$config\Disks\prior.avhdx","$config\Disks\KernAid-LAB.vhdx")
    }
}
function Assert-LabPath([string]$Path) {
    if($mock.Fault -eq 'link' -and $Path -eq $candidate){throw 'File link.'}
}
function Get-FileHash([string]$LiteralPath) {
    $hash=if($LiteralPath -eq $checker){$mock.Pins[0]}
          elseif($LiteralPath -eq $controlDisc){$mock.Pins[1]}
          elseif($LiteralPath -eq $qaDisc){$mock.Pins[2]}
          elseif($LiteralPath -eq $candidate){$mock.Iso}
          else{throw 'Unexpected file.'}
    [pscustomobject]@{Hash=$hash}
}
function Get-VM([guid]$Id){
    Assert-RepairFixture ($Id -eq $vmId) 'pinned target'
    $mock.Target
}
function Get-LabAdapter {[pscustomobject]@{Connected=$mock.Connected}}
function Start-Sleep([int]$Milliseconds){
    Assert-RepairFixture ($Milliseconds -eq 250 -and $mock.Polls -lt 16) 'bounded wait'
    $mock.Polls++
    if($mock.Fault -eq 'delayed' -and $mock.Polls -eq 2){$mock.Media[2]=''}
    if($mock.Fault -eq 'slow' -and $mock.Polls -eq 12){$mock.Media[2]=''}
    if($mock.Fault -eq 'otherDisc'){$mock.Media[2]='other.iso'}
    if($mock.Fault -eq 'otherPlan'){$mock.Records['eject']='changed'}
    if($mock.Fault -eq 'otherPhase'){$mock.Records.Remove('eject')}
    if($mock.Fault -eq 'otherJob'){$mock.Job=$true}
}
function Assert-LabIdleHost {if($mock.Job){throw 'Host job in progress.'}}
function Get-VMFirmware($VM){[pscustomobject]@{SecureBoot=$mock.Secure}}
function Get-VMSecurity($VM){[pscustomobject]@{TpmEnabled=$mock.TPM}}
function Get-VMSnapshot($VM){foreach($id in $mock.Snapshots){[pscustomobject]@{Id=$id}}}
function Get-VMHardDiskDrive($VM){[pscustomobject]@{ControllerLocation=0;ControllerNumber=0;Path=$mock.Chain[0]}}
function Get-VHD([string]$Path){
    $index=[array]::IndexOf($mock.Chain,$Path)
    if($index -lt 0){throw 'Unknown disk.'}
    [pscustomobject]@{DiskIdentifier='13AEC5CC-AD4C-4A23-AA88-90D931DBB429';Size=100GB
        VhdType=if($index -eq 2){'Dynamic'}else{'Differencing'}
        ParentPath=if($index -lt 2){$mock.Chain[$index+1]}else{''}}
}
function Get-VMDvdDrive($VM){
    foreach($n in 2,0,1){
        [pscustomobject]@{Path=$mock.Media[$n];ControllerNumber=$mock.Number
            ControllerLocation=if($n -eq 2){$mock.Location}else{$n+1}}
    }
}
function Get-LabState {
    if($mock.Media[2] -or $mock.Fault -eq 'guard'){throw 'Guard refused.'}
    $mock.OriginalChecks++
    [pscustomobject]@{State='Running';Connected=0}
}
function Read-RepairRecord([string]$Name){return $mock.Records[$Name]}
function Write-RepairRecord([string]$Name,[string]$Plan){
    if($mock.Fault -eq 'receipt' -and $Name -eq 'mounted'){throw 'Receipt failed.'}
    if($mock.Fault -eq 'newJob' -and $Name -eq 'plan'){$mock.Job=$true}
    if($mock.Fault -eq 'replacement' -and $Name -eq 'eject'){$mock.Media[2]='other.iso'}
    $mock.Records.Add($Name,$Plan)
}
function Set-VMDvdDrive($VMDvdDrive,$Path,[bool]$Confirm){
    Assert-RepairFixture ($VMDvdDrive.ControllerLocation -eq 3 -and $VMDvdDrive.ControllerNumber -eq 0 -and
        $VMDvdDrive.Path -eq $mock.Media[2] -and !$mock.Job -and !$mock.Connected) 'change preconditions'
    if($null -eq $Path){
        Assert-RepairFixture ($mock.Records.ContainsKey('eject') -and $VMDvdDrive.Path -eq $candidate) 'eject intent'
        $mock.Writes.Add('eject')
        if($mock.Fault -in 'delayed','slow','stuck','otherDisc','otherPlan','otherPhase','otherJob'){return}
        $mock.Media[2]=''
        if($mock.Fault -eq 'lostEject'){throw 'Interrupted eject.'}
    }else{
        Assert-RepairFixture ($mock.Records.ContainsKey('plan') -and !$VMDvdDrive.Path -and $Path -eq $candidate) 'mount intent'
        $mock.Writes.Add('mount')
        $mock.Media[2]=$Path
        if($mock.Fault -eq 'lostMount'){throw 'Interrupted mount.'}
        if($mock.Fault -eq 'changed'){$mock.Media[2]='different.iso'}
    }
}

$mock=New-RepairFixture
Assert-RepairFixture ($candidate -ceq "$road\KernAid-Repair-01.iso" -and $kit -ceq "$road\Repair-01") 'fixed paths'
$initial=Invoke-RepairDisc Status
Invoke-RepairDisc Mount -WhatIf
Assert-RepairFixture (!$initial.Mounted -and $initial.Phase -eq 'New' -and !$mock.Records.Count -and !$mock.Writes.Count) 'preview'
$loaded=Invoke-RepairDisc Mount
$during=Invoke-RepairDisc Status
Assert-RepairFixture ($loaded.Mounted -and $during.Phase -eq 'mounted' -and $mock.Writes.Count -eq 1) 'mount'
Assert-RepairRefusal {Invoke-RepairDisc Mount} 'occupied slot'
Invoke-RepairDisc Eject -WhatIf
Assert-RepairFixture ($mock.Writes.Count -eq 1 -and $mock.Records.Count -eq 2) 'preview eject'
$empty=Invoke-RepairDisc Eject
Assert-RepairFixture (!$empty.Mounted -and $empty.Phase -eq 'empty' -and $mock.OriginalChecks -eq 4 -and
    ($mock.Writes -join ',') -ceq 'mount,eject' -and $mock.Media[0] -eq $controlDisc -and $mock.Media[1] -eq $qaDisc) 'verified restoration'
Assert-RepairRefusal {Invoke-RepairDisc Mount} 'reuse'
$mock.Media[2]=$candidate
Assert-RepairRefusal {Invoke-RepairDisc Eject} 'unowned later mount'

foreach($case in 'wrongVM','off','firmware','TPM','snapshot','disk','controller','location','control','qa','occupied','unowned',
    'digest','guard','link','network','job','newJob','guardHash'){
    $mock=New-RepairFixture
    switch($case){
        wrongVM {$mock.Target.Name='Other'}
        off {$mock.Target.State='Off'}
        firmware {$mock.Secure='Off'}
        TPM {$mock.TPM=$false}
        snapshot {$mock.Snapshots[0]=[guid]::Empty}
        disk {$mock.Chain[1]='C:\unrelated.vhdx'}
        controller {$mock.Number=1}
        location {$mock.Location=4}
        control {$mock.Media[0]=$qaDisc}
        qa {$mock.Media[1]=$controlDisc}
        occupied {$mock.Media[2]='other.iso'}
        unowned {$mock.Media[2]=$candidate}
        digest {$mock.Iso='F'*64}
        guardHash {$mock.Pins[0]='D'*64}
        network {$mock.Connected=$true}
        job {$mock.Job=$true}
        default {$mock.Fault=$case}
    }
    Assert-RepairRefusal {Invoke-RepairDisc Mount} $case
    Assert-RepairFixture (!$mock.Writes.Count) "no writes on $case"
}
foreach($case in 'changed','receipt','lostMount','lostEject','replacement','plan','chain','network','qaHash'){
    $mock=New-RepairFixture
    $mock.Fault=$case
    if($case -in 'changed','receipt','lostMount'){
        Assert-RepairRefusal {Invoke-RepairDisc Mount} $case
        if($case -eq 'receipt'){
            Assert-RepairFixture (!$mock.Media[2] -and $mock.Records.ContainsKey('empty')) 'automatic rollback'
        }elseif($case -eq 'changed'){
            Assert-RepairFixture ($mock.Media[2] -eq 'different.iso' -and $mock.Writes.Count -eq 1) 'foreign replacement'
        }else{
            $recovered=Invoke-RepairDisc Eject
            Assert-RepairFixture (!$recovered.Mounted -and $mock.Writes.Count -eq 2) 'interrupted mount recovery'
        }
        continue
    }
    $null=Invoke-RepairDisc Mount
    switch($case){
        plan {$mock.Records['plan']='changed'}
        chain {$mock.Chain[0]=$mock.Chain[0].Replace('child','external')}
        network {$mock.Connected=$true}
        qaHash {$mock.Pins[2]='F'*64}
    }
    Assert-RepairRefusal {Invoke-RepairDisc Eject} $case
    if($case -eq 'lostEject'){
        $recovered=Invoke-RepairDisc Eject
        Assert-RepairFixture (!$recovered.Mounted -and $mock.Writes.Count -eq 2) 'interrupted eject recovery'
    }else{
        Assert-RepairFixture ($mock.Media[2] -and $mock.Writes.Count -eq 1) "conflict preserved on $case"
    }
}
foreach($case in 'delayed','slow','stuck','otherDisc','otherPlan','otherPhase','otherJob'){
    $mock=New-RepairFixture
    $mock.Fault=$case
    $null=Invoke-RepairDisc Mount
    if($case -eq 'slow'){
        $done=Invoke-RepairDisc Eject
        Assert-RepairFixture (!$done.Mounted -and $done.Phase -eq 'empty' -and $mock.Polls -eq 12 -and
            @($mock.Writes|Where-Object {$_ -eq 'eject'}).Count -eq 1) 'slow ejection, single write'
    }elseif($case -eq 'delayed'){
        $done=Invoke-RepairDisc Eject
        Assert-RepairFixture (!$done.Mounted -and $done.Phase -eq 'empty' -and $mock.Polls -eq 2) 'delayed ejection'
    }else{
        Assert-RepairRefusal {Invoke-RepairDisc Eject} $case
        $expected=if($case -eq 'stuck'){16}else{1}
        Assert-RepairFixture ($mock.Polls -eq $expected -and !$mock.Records.ContainsKey('empty')) "preserve $case"
        if($case -eq 'stuck'){
            $mock.Polls=0
            $mock.Fault='delayed'
            $done=Invoke-RepairDisc Eject
            Assert-RepairFixture (!$done.Mounted -and $done.Phase -eq 'empty' -and $mock.Polls -eq 2) 'read-only pending recovery'
        }
    }
    Assert-RepairFixture (($mock.Writes -join ',') -ceq 'mount,eject') "one eject for $case"
}
Write-Output 'PASS repair DVD identity, dry runs, isolated slot, durable intent order, conflict refusal, compensation, bounded ejection polling and interruption recovery.'
