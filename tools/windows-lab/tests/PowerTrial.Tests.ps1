#requires -Version 7.2
# Synthetic inventory and in-memory records only. Never invoke Hyper-V.
if($MyInvocation.InvocationName -eq '.'){throw 'Run the power fixture as a script.'}
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-VM {throw 'Unexpected VM lookup.'}
function Start-VM {throw 'No startup allowed.'}
function Stop-VM {throw 'No power cut allowed.'}
function Get-CimInstance {throw 'Unexpected CIM query.'}
function Get-CimAssociatedInstance {throw 'Unexpected CIM query.'}
function Invoke-CimMethod {throw 'Unexpected CIM operation.'}
function Set-VMDvdDrive {throw 'No media changes allowed.'}
. "$PSScriptRoot\..\Invoke-LabPowerTrial.ps1" -Action Cycle -Revision 11 -ExpectedIso ('a'*64) -Session ('b'*32)
function Assert-PowerFact([bool]$Test,[string]$Label){
    if(!$Test){throw "Power fixture failed. $Label"}
}
function Assert-PowerRefusal([scriptblock]$Run,[string]$Label){
    try {$null=& $Run} catch {return}
    throw "Accepted an invalid power trial. $Label"
}
function New-PowerFixture {
    $base="$root\VMs\KernAid-LAB"
    $machine=[pscustomobject]@{
        Name='KernAid-LAB';Id=$vmId;State='Running';Generation=2;Path="$base\Config\KernAid-LAB"
        SnapshotFileLocation="$root\VMs\KernAid-LAB\Checkpoints";SmartPagingFilePath="$base\Paging"
        AutomaticStartAction='Nothing';AutomaticCheckpointsEnabled=$false;Uptime=[TimeSpan]::FromMinutes(17)
    }
    @{
        Machine=$machine;Records=@{};Events=[Collections.Generic.List[string]]::new()
        Monitor=[pscustomobject]@{Session=$Session;Stage='INTERRUPTED';Code=70;Flags=16383}
        Manifest=[ordered]@{
            Session=$Session;Revision=11;Interruption=$true;PowerLoss=$true;Path=$candidate;Iso=$digest
            Service='KernAidLabT'+$Session.Substring(0,12);Binary='KaSvc'+$Session.Substring(0,12)+'.exe'
            AppHash='B'*64;ServiceHash='c'*64
        }
        Images=@($controlDisc,$qaDisc,$candidate);Guard=$expectedGuard;Job=$false;Connected=$false
        Chain=@("$base\Disks\child.avhdx","$base\Disks\parent.avhdx","$base\Disks\KernAid-LAB.vhdx")
        Snapshots=@([guid]'489661fe-c7d0-4a55-9a63-ddc31323b949',[guid]'87704b83-ab55-4eb9-ac8c-e5b9a37788ca')
        Disc=@{};Problem='';Focused=$false;Polls=0;Reads=0;AppHash='B'*64;ServiceHash='C'*64
    }
}
function Assert-LabPath([string]$Path) {if($sample.Problem -eq 'link'){throw 'Unexpected link.'}}
function Get-FileHash([string]$LiteralPath) {
    $hash=if($LiteralPath -eq $checker){$sample.Guard}
        elseif($LiteralPath -eq $candidate){$digest}
        elseif($LiteralPath -eq "$kit\media\AvviaProva.exe"){$sample.AppHash}
        elseif($LiteralPath -eq "$kit\media\KaSvcbbbbbbbbbbbb.exe"){$sample.ServiceHash}
        elseif($LiteralPath -in $controlDisc,$qaDisc,"$kit\media.json","$kit\sources.json"){'D'*64}
        else {throw 'Unexpected hash lookup.'}
    [pscustomobject]@{Hash=$hash}
}
function Get-VM([guid]$Id){
    Assert-PowerFact ($Id -eq $vmId) 'pinned target'
    $sample.Machine
}
function Get-LabAdapter {[pscustomobject]@{Connected=$sample.Connected}}
function Assert-LabIdleHost {if($sample.Job){throw 'Host job in progress.'}}
function Get-VMFirmware($VM){[pscustomobject]@{SecureBoot='On'}}
function Get-VMSecurity($VM){[pscustomobject]@{TpmEnabled=$true}}
function Get-VMSnapshot($VM){foreach($id in $sample.Snapshots){[pscustomobject]@{Id=$id}}}
function Get-VMHardDiskDrive($VM){[pscustomobject]@{ControllerLocation=0;ControllerNumber=0;Path=$sample.Chain[0]}}
function Get-VHD([string]$Path){
    $i=[array]::IndexOf($sample.Chain,$Path)
    if($i -lt 0){throw 'Unexpected disk.'}
    [pscustomobject]@{DiskIdentifier='13AEC5CC-AD4C-4A23-AA88-90D931DBB429';Size=100GB
        VhdType=if($i -eq 2){'Dynamic'}else{'Differencing'}
        ParentPath=if($i -lt 2){$sample.Chain[$i+1]}else{''}}
}
function Get-VMDvdDrive($VM){
    foreach($n in 0..2){[pscustomobject]@{Path=$sample.Images[$n];ControllerNumber=0;ControllerLocation=$n+1}}
}
function Read-RepairRecord([string]$Name){return $sample.Disc[$Name]}
function Assert-PowerConsoleIdle {if($sample.Focused){throw 'Console busy.'}}
function Read-PowerManifest {$sample.Manifest | ConvertTo-Json -Compress}
function Read-PowerGate {$sample.Reads++;$sample.Monitor}
function Read-PowerReceipt([string]$Name) {return $sample.Records[$Name]}
function Write-PowerReceipt([string]$Name,[string]$Text) {
    if($sample.Problem -eq "write-$Name"){throw 'Synthetic receipt failure.'}
    $sample.Records.Add($Name,$Text)
    $sample.Events.Add($Name)
    if($Name -eq 'pending'){
        switch($sample.Problem){
            stale {$sample.Monitor.Stage='FINISHED'}
            busy {$sample.Focused=$true}
            changed {$sample.Connected=$true}
            restarted {$sample.Machine.Uptime=[TimeSpan]::FromSeconds(5)}
            tampered {$sample.Records['pending']='{}'}
        }
    }
    if($Name -eq 'start' -and $sample.Problem -eq 'changedStart'){$sample.Job=$true}
}
function Stop-VM {
    [CmdletBinding(SupportsShouldProcess)]param($VM,[switch]$TurnOff)
    $sample.Events.Add('powerOff')
    Assert-PowerFact ($VM -eq $sample.Machine -and $VM.State -eq 'Running' -and $TurnOff -and
        !$sample.Connected -and !$sample.Job -and !$sample.Focused -and $sample.Reads -eq 2 -and
        ($sample.Events -join ',') -ceq 'plan,pending,powerOff') 'safe stop inputs'
    if($sample.Problem -eq 'stopLost'){throw 'Lost power acknowledgement.'}
    if($sample.Problem -eq 'stuck'){return}
    $VM.State=if($sample.Problem -eq 'delayed'){'Stopping'}else{'Off'}
    $VM.Uptime=[TimeSpan]::Zero
    if($sample.Problem -eq 'offLost'){throw 'Interrupted while Off.'}
    if($sample.Problem -eq 'changedOff'){$sample.Images[2]='other.iso'}
}
function Start-VM {
    [CmdletBinding(SupportsShouldProcess)]param($VM)
    $sample.Events.Add('powerOn')
    Assert-PowerFact ($VM -eq $sample.Machine -and $VM.State -eq 'Off' -and !$sample.Connected -and
        !$sample.Job -and !$sample.Focused -and ($sample.Events -join ',') -ceq 'plan,pending,powerOff,off,start,powerOn') 'safe start inputs'
    if($sample.Problem -eq 'startLost'){throw 'Lost startup acknowledgement.'}
    $VM.State=if($sample.Problem -eq 'delayed'){'Starting'}else{'Running'}
    $VM.Uptime=if($sample.Problem -eq 'badTime'){[TimeSpan]::FromMinutes(18)}else{[TimeSpan]::FromSeconds(1)}
    if($sample.Problem -eq 'changedAfter'){$sample.Connected=$true}
}
function Start-Sleep([int]$Milliseconds) {
    if($Milliseconds -ne 250 -or ++$sample.Polls -gt 60){throw 'Unexpected polling.'}
    if($sample.Machine.State -eq 'Stopping'){$sample.Machine.State='Off'}
    elseif($sample.Machine.State -eq 'Starting'){$sample.Machine.State='Running'}
}
function Initialize-PowerFixture {
    $sample=New-PowerFixture
    $sample.Disc['plan']=$sample.Disc['mounted']=(Get-RepairDiscState).Plan
    return $sample
}

Assert-PowerFact ($powerRequest -ceq 'Cycle' -and $receiptBase -ceq "D:\ailab\TestData\KernAid\Reports\KernAid-Power-$Session") 'pinned request and paths'
$sample=Initialize-PowerFixture
Invoke-PowerTrial Cycle -WhatIf
Assert-PowerFact (!$sample.Events.Count -and !$sample.Records.Count) 'preview changed state'
foreach($fault in 'normal','delayed'){
    $sample=Initialize-PowerFixture
    $sample.Problem=$fault
    $done=Invoke-PowerTrial Cycle
    Assert-PowerFact (($sample.Events -join ',') -ceq 'plan,pending,powerOff,off,start,powerOn,running' -and
        $done.Offline -and $done.OffObserved -and !$done.Resume -and $done.State -ceq 'Running' -and
        $done.AfterTicks -lt $done.BeforeTicks -and $done.Report -ceq "$receiptBase-running.json" -and
        $done.PlanHash -ceq (Get-PowerDigest $sample.Records['plan'])) 'verified single power cycle'
    Assert-PowerRefusal {Invoke-PowerTrial Cycle} 'second cycle'
    Assert-PowerRefusal {Invoke-PowerTrial Resume} 'resume completed trial'
    Assert-PowerFact ($sample.Events.Count -eq 7) 'repeated writes'
}
foreach($case in 'vm','path','network','job','console','disc','guard','chain','snapshot','off','ordinary','interruption',
    'power','iso','session','phase','flags','code','source','app','binary','rev','copy','plan','link','write-plan'){
    $sample=Initialize-PowerFixture
    switch($case){
        vm {$sample.Machine.Name='Other'}
        path {$sample.Machine.Path='C:\other'}
        network {$sample.Connected=$true}
        job {$sample.Job=$true}
        console {$sample.Focused=$true}
        disc {$sample.Images[2]=$qaDisc}
        guard {$sample.Guard='D'*64}
        chain {$sample.Chain[1]='C:\outside.avhdx'}
        snapshot {$sample.Snapshots[0]=[guid]::Empty}
        off {$sample.Machine.State='Off'}
        ordinary {$sample.Manifest.PowerLoss=$false}
        interruption {$sample.Manifest.Interruption=$false}
        power {$sample.Manifest.PowerLoss='true'}
        iso {$sample.Manifest.Iso='E'*64}
        session {$sample.Manifest.Session='e'*32}
        phase {$sample.Monitor.Stage='RECOVERED'}
        flags {$sample.Monitor.Flags=8191}
        code {$sample.Monitor.Code=71}
        source {$sample.Monitor.Session='e'*32}
        app {$sample.AppHash='E'*64}
        binary {$sample.ServiceHash='E'*64}
        rev {$sample.Manifest.Revision=9}
        copy {$sample.Manifest.Path='D:\other.iso'}
        plan {$sample.Disc['plan']='changed'}
        default {$sample.Problem=$case}
    }
    Assert-PowerRefusal {Invoke-PowerTrial Cycle} $case
    Assert-PowerFact (!$sample.Events.Count) "writes for $case"
}
foreach($case in 'stale','busy','changed','restarted','tampered','write-pending','stopLost','stuck','changedOff',
    'changedStart','startLost','changedAfter','badTime','write-running'){
    $sample=Initialize-PowerFixture
    $sample.Problem=$case
    Assert-PowerRefusal {Invoke-PowerTrial Cycle} $case
    $expected=if($case -eq 'write-pending'){1}
        elseif($case -in 'stale','busy','changed','restarted','tampered'){2}
        elseif($case -in 'stopLost','stuck','changedOff'){3}
        elseif($case -eq 'changedStart'){5}
        else {6}
    Assert-PowerFact ($sample.Events.Count -eq $expected) "wrong interruption boundary $case"
    Assert-PowerRefusal {Invoke-PowerTrial Cycle} "repeat $case"
    Assert-PowerRefusal {Invoke-PowerTrial Resume} "resume $case"
    Assert-PowerFact ($sample.Events.Count -eq $expected) "duplicate transition $case"
}
foreach($case in 'offLost','write-off','write-start'){
    $sample=Initialize-PowerFixture
    $sample.Problem=$case
    Assert-PowerRefusal {Invoke-PowerTrial Cycle} $case
    Assert-PowerFact ($sample.Machine.State -ceq 'Off') 'fixture must be off'
    Assert-PowerRefusal {Get-RepairTransaction} 'default guard still requires Running'
    $sample.Problem=''
    $count=$sample.Events.Count
    Invoke-PowerTrial Resume -WhatIf
    $saved=$sample.Records['pending']
    $sample.Records['pending']=$saved.Replace($Session,('f'*32))
    Assert-PowerRefusal {Invoke-PowerTrial Resume} 'foreign pending'
    $sample.Records['pending']=$saved
    $sample.Job=$true
    Assert-PowerRefusal {Invoke-PowerTrial Resume} 'busy after interruption'
    $sample.Job=$false
    Assert-PowerFact ($sample.Events.Count -eq $count) 'unsafe resume'
    $done=Invoke-PowerTrial Resume
    Assert-PowerFact ($done.Resume -and $done.OffObserved -and $sample.Events.Count -eq 7 -and
        $sample.Machine.State -ceq 'Running') "guarded resume $case"
}
'PASS power trial fixtures. Offline inventory, operator checks, exact guest gate, durable intent, no replay, startup-only recovery and fresh uptime.'
