#requires -Version 7.5
# Import just the boot guards. No lock, credentials, lab files or VM access.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile("$PSScriptRoot\Test-RC24Access.ps1",[ref]$null,[ref]$errors)
if($errors.Count){throw 'Invalid access script'}
$defs=$ast.EndBlock.Statements
foreach($name in 'Get-OfflineGuest','Assert-ColdBoot','Assert-ReferenceCopy','Start-GuardedGuest'){
    $nodes=@($defs|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name})
    if($nodes.Count -ne 1){throw "Missing or ambiguous $name"}
    . ([scriptblock]::Create($nodes[0].Extent.Text))
}
$id=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$bios='06946421-77DB-4B33-9942-639E7FFD9AEB'
$disk='Work';$pristine='Pristine';$manifest='Manifest'
$referencePin='d9e7486bfd4e6531dd3ae1e5fbcbab0c8a9d2186c65f92f7ade2d0d06e6a073f'
$bootPath='HD(1,GPT,6E59F922-E357-49AA-A37E-A85460B6828A,0x800,0xA0000)/\EFI\Microsoft\Boot\bootmgfw.efi'
foreach($pin in $referencePin,$bootPath){if(!$ast.Extent.Text.Contains("'$pin'")){throw 'Wrong startup pin'}}
function New-Fixture {
    @{Starts=0;Busy='';Free=4300;Change='';Boot=$bootPath;ReadOnly=$true;Digest=$referencePin;Content=$referencePin
      ReferenceAttached=$false;Checks=0;Connected=$false;WorkAttached=$false
      Vm=@{Name='KernAid-LAB';Id=$id;Generation=2;State='Off';MemoryStartup=4GB;Heartbeat='None'
           Path='D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB';AutomaticCheckpointsEnabled=$false
           SnapshotFileLocation='D:\ailab\VMs\KernAid-LAB\Checkpoints';AutomaticStartAction='Nothing'}}
}
function Assert-PlainItem($Path){if($Path -notin $pristine,$manifest){throw 'Wrong reference'}}
function Get-VM($Id){if($Id -ne $case.Vm.Id){throw 'Wrong VM'};$case.Checks++;$case.Vm.Clone()}
function Get-VMNetworkAdapter($VM){
    @{Id="Microsoft:$id\FA221343-9700-4E9F-9B05-12C8E2886000";MacAddress='00155DB27703';SwitchName=if($case.Connected){'active'}else{''}}
}
function Get-VMHardDiskDrive($VM){@{Path=$disk;ControllerType='SCSI';ControllerNumber=0;ControllerLocation=0}}
function Get-VMFirmware($VM){@{SecureBoot='On';SecureBootTemplate='MicrosoftWindows';BootOrder=@(@{FirmwarePath=$case.Boot})}}
function Get-VMSecurity($VM){@{TpmEnabled=$true}}
function Get-VMSnapshot($VM){}
function Get-VMDvdDrive($VM){}
function Get-CimInstance($ClassName,$Namespace,$Filter,$OperationTimeoutSec){
    switch($ClassName){
        'Msvm_VirtualSystemSettingData' {@{BiosGuid=$bios}}
        'Win32_PerfFormattedData_BalancerStats_HyperVDynamicMemoryBalancer' {@{AvailableMemoryForBalancing=$case.Free}}
        default {throw 'Unexpected query'}
    }
}
function Get-Process($Name){foreach($pattern in $Name){if($case.Busy -like $pattern){$case.Busy}}}
function Get-VHD($Path){
    if($Path -eq $pristine){return @{Path=$pristine;ParentPath='';Attached=$case.ReferenceAttached}}
    @{Path=$disk;Size=100GB;DiskIdentifier='D1B34B60-3C63-4B1B-A2E0-55DBFEE0FB76'
      ParentPath='';VhdType='Dynamic';Attached=$case.WorkAttached}
}
function Get-Item($LiteralPath,[switch]$Force){@{Length=64;IsReadOnly=$case.ReadOnly}}
function Get-Content($LiteralPath,[switch]$Raw){$case.Digest}
function Open-ReferenceCopy {[IO.MemoryStream]::new()}
function Get-FileHash($InputStream,$Algorithm){
    switch($case.Change){
        'memory' {$case.Free=4299}
        'network' {$case.Connected=$true}
        'reference' {$case.ReferenceAttached=$true}
    }
    @{Hash=$case.Content}
}
function Start-VM($VM,[bool]$Confirm){
    $case.Starts++
    if($VM.Id -ne $id -or $VM.State -ne 'Off' -or $Confirm){throw 'Wrong start'}
    $case.Vm.State='Running'
}
function Start-Sleep($Seconds){$case.Vm.Heartbeat='OkApplicationsHealthy'}
$case=New-Fixture
if((Get-OfflineGuest).State -ne 'Off' -or $case.Starts){throw 'Unexpected start'}
$result=Start-GuardedGuest
if($result.State -ne 'Running' -or $case.Starts -ne 1 -or $case.Checks -lt 4){throw 'Missing guarded startup'}
$changes=@(
    {$case.Free=4299},{$case.Boot='Other'},{$case.Vm.MemoryStartup=8GB},{$case.Vm.State='Saved'},
    {$case.Vm.State='Running'},{$case.ReferenceAttached=$true},{$case.WorkAttached=$true},{$case.ReadOnly=$false},
    {$case.Content='b'*64},{$case.Digest='f'*64},{$case.Busy='qemu-system-aarch64'},{$case.Busy='vmconnect'},
    {$case.Change='memory'},{$case.Change='network'},{$case.Change='reference'}
)
foreach($change in $changes){
    $case=New-Fixture
    & $change
    try{$null=Start-GuardedGuest}catch{if($case.Starts){throw};continue}
    throw "Accepted unsafe start $change"
}
"PASS RC24 cold boot and $($changes.Count) rejected starts."
