#requires -Version 7.2
# Exercise the exact image script in a new private sandbox. Synthetic byte
# fixtures only. Do not autoload or fall through to any Hyper-V operation.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$road='D:\ailab\TestData\KernAid-0.2.0\Roadmap'
$entry=Get-Item -LiteralPath $road
while($entry){
    if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link.'}
    $entry=$entry.Parent
}
$folder=Join-Path $road ("IntegrityFixtures-"+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $folder){throw 'Need fresh fixtures.'}
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','ContainerInherit, ObjectInherit','None','Allow'))
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($folder),$acl)
$module="$folder\IntegrityImage.ps1"
Copy-Item -LiteralPath "$PSScriptRoot\IntegrityImage.ps1" -Destination $module
@'
[CmdletBinding()]param([string]$Action='Status')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$road=$PSScriptRoot
$vmId=[guid]'5719841b-78dc-40d1-a112-48ba2996bfc4'
$expectedGuard='0'*64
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
function Get-LabFreeBytes {return 100GB}
function Get-LabState {return $true}
function Get-LabChannelStatus($state){return [pscustomobject]@{State='Running';Connected=$false;JobPresent=$false;GuestResultPresent=$false;DVD=@()}}
function Assert-LabIdleHost {}
function Get-VM($Id) {return [pscustomobject]@{Id=$vmId;Name='KernAid-LAB';Heartbeat='Ok'} }
function Get-VMHardDiskDrive($VM){return [pscustomobject]@{Path="$root\VMs\KernAid-LAB\Disks\2.avhdx";ControllerType='SCSI';ControllerLocation=0;Id='111'} }
function Get-VHD($Path){
  $f=[IO.Path]::GetDirectoryName($Path)
  $parent=switch([IO.Path]::GetFileName($Path)){
   'KernAid-LAB.vhdx' {$null}
   '1.avhdx' {"$f\KernAid-LAB.vhdx"}
   '2.avhdx' {"$f\1.avhdx"}
   default {throw 'unrecognized disk'}
  }
  return [pscustomobject]@{Path=$Path;Attached=$false;VhdFormat='VHDX';VhdType=if($parent){'Differencing'}else{'Dynamic'};Size=4096L;ParentPath=$parent}
}
function Test-VHD($Path){return $true}
function Get-VMDvdDrive($VM,$VMSnapshot){return [pscustomobject]@{Path=$null}}
function Get-VMSnapshot($VM){return @([pscustomobject]@{Id='A'},[pscustomobject]@{Id='B'})}
function Export-VM($VM,$Path,$CaptureLiveState,$Confirm,$ErrorAction){
 if($CaptureLiveState -cne 'CaptureDataConsistentState'){throw 'Invalid capture'}
 $null=New-Item -ItemType Directory -Path "$Path\KernAid-LAB\Virtual Machines"
 [io.file]::WriteAllText("$Path\KernAid-LAB\Virtual Machines\$vmId.vmcx","cfg")
 Copy-Item "$root\VMs\KernAid-LAB\Disks" -Destination "$Path\KernAid-LAB\Virtual Hard Disks" -Recurse
}
foreach($cmd in 'Get-VHD','Test-VHD','Get-VM','Get-VMSnapshot','Get-VMDvdDrive','Get-VMHardDiskDrive','Export-VM'){
    if((Get-Command $cmd).CommandType -ne 'Function'){throw 'Missing a mock. No execution allowed.'}
}
'@| Out-File -LiteralPath "$folder\LabHost.ps1" -NoClobber
$null=New-Item "$folder\VMs\KernAid-LAB\Disks" -ItemType Directory
foreach($file in @('KernAid-LAB.vhdx','1.avhdx','2.avhdx')){[io.file]::WriteAllText("$folder\VMs\KernAid-LAB\Disks\$file",$file)}
$null=New-Item "$folder\lab-kvp.lock" -ItemType File
$run=[guid]::NewGuid().ToString('N')
function Assert-IntegrityRejection([scriptblock]$Test,[string]$Expected) {
    try { $null=& $Test } catch {
        if($_.Exception.Message -like $Expected){return}
        throw
    }
    throw "Accepted an invalid operation. Expected $Expected"
}
$vault="$folder\Integrity-$run"
foreach($step in 'Backup','RestoreDrill'){
    $p=& $module -Action $step -Run $run -WhatIf
    if($step -eq 'Backup' -and (Test-Path -LiteralPath $vault)){throw 'Preview modified the destination.'}
    Assert-IntegrityRejection {& $module -Action $step -Run $run -Issued $p.Issued -Approval ('0'*64)} 'Approved plan*'
    Assert-IntegrityRejection {& $module -Action $step -Run $run -Issued ($p.Issued-1200) -Approval $p.Approval} 'Expired*'
    $success=& $module -Action $step -Run $run -Approval $p.Approval -Issued $p.Issued
    if($success.BootValidated -or $success.ServicingAllowed -or $success.SeparatePhysicalMedia -or
        $success.Files -ne 4 -or !$success.DiskChainValidated){throw 'False recovery claim.'}
    $check=if($step -eq 'Backup'){'Verify'}else{'VerifyDrill'}
    $verify=& $module -Action $check -Run $run
    if($verify.Digest -cne $success.Digest){throw 'Manifest is inconsistent.'}
    Assert-IntegrityRejection {& $module -Action $step -Run $run -Issued $p.Issued -Approval $p.Approval} '*already*'
}
# Even an authentic vault does not belong to another lab controller.
$mock="$folder\LabHost.ps1"
$original=[io.file]::ReadAllText($mock)
if(!$original.Contains("Id='111'")){throw 'Wrong test fixture.'}
try {
    [io.file]::WriteAllText($mock,$original.Replace("Id='111'","Id='222'"))
    Assert-IntegrityRejection {& $module -Action VerifyDrill -Run $run} 'Recovery source differs*'
}finally{[io.file]::WriteAllText($mock,$original)}
# Reseal a deliberately inconsistent synthetic record. DPAPI alone does
# not prove that the correct plan or file list was persisted.
$enc=[Text.UTF8Encoding]::new($false,$true)
$entropy=$enc.GetBytes("KernAid.Integrity.1/5719841b-78dc-40d1-a112-48ba2996bfc4/$run")
foreach($name in 'Image-Pending','Drill'){
    $record="$vault\$name.bin"
    $safe=[io.file]::ReadAllBytes($record)
    try {
        $obj=$enc.GetString([Security.Cryptography.ProtectedData]::Unprotect($safe,$entropy,'CurrentUser'))|ConvertFrom-Json
        if($name -eq 'Image-Pending'){$obj.Plan.Risk='changed'}else{$obj.Files[0].Hash='0'*64}
        $modified=$enc.GetBytes((ConvertTo-Json -InputObject $obj -Depth 10 -Compress))
        [io.file]::WriteAllBytes($record,[Security.Cryptography.ProtectedData]::Protect($modified,$entropy,'CurrentUser'))
        Assert-IntegrityRejection {& $module -Action VerifyDrill -Run $run} 'Approval receipt mismatch*'
    }finally{[io.file]::WriteAllBytes($record,$safe)}
}
$null=& $module -Action VerifyDrill -Run $run
$drill="$vault\Drill\KernAid-LAB\Virtual Hard Disks\1.avhdx"
[io.file]::WriteAllText($drill,'modified')
Assert-IntegrityRejection {& $module -Action VerifyDrill -Run $run} 'Recovery contents*'
$null=& $module -Action Verify -Run $run
$source="$vault\Image\KernAid-LAB\Virtual Hard Disks\1.avhdx"
[io.file]::WriteAllText($source,'modified')
Assert-IntegrityRejection {& $module -Action Verify -Run $run} 'Recovery contents*'
'PASS synthetic rehearsal, single use, expiry, controller drift, altered plan, manifest, source and copy. No VM access.'
