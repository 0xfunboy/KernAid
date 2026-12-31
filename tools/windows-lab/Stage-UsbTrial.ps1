#requires -Version 7.2
# Disposable copy only, never a physical drive or the source .img.
# Place the only VHD in a new Roadmap\USB-Trials\<trial> folder, separate
# from all build inputs. Hyper-V grants access to the VHD parent at attach.
# & .\tools\windows-lab\Stage-UsbTrial.ps1 -Mode Attach -Path $copy -ExpectedVhd $originalHash -WhatIf
# Use the same arguments for Frame, Status and Detach, even after guest writes.
# Close the guest application and Explorer windows and let writes finish before Detach.
# LabHost and Get-LabFrame intentionally reject a second disk. Leave them unchanged.
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Status','Attach','Frame','Detach')][string]$Mode='Status',
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string]$ExpectedVhd
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$usbWhatIf=$WhatIfPreference
$usbVhd=$Path
$usbDigest=$ExpectedVhd.ToUpperInvariant()
. "$PSScriptRoot\LabHost.ps1"
$usbDirectory=[IO.Path]::GetDirectoryName($usbVhd)
$usbLock="$road\lab-kvp.lock"
$dedicated=([IO.Path]::GetDirectoryName($usbDirectory) -ceq "$road\USB-Trials" -and
    [IO.Path]::GetFileName($usbDirectory) -cmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,60}\z')
# Keep the first closed P19 journal readable. It cannot authorize attachments.
if((!$dedicated -and $usbVhd -cne "$road\USB\Full-PRIVATE-RC4-P19.vhd") -or
   [IO.Path]::GetFileName($usbVhd) -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,112}\.vhd\z' -or
   [IO.Path]::GetFullPath($usbVhd) -cne $usbVhd){throw 'Expected one fixed .vhd copy under a dedicated lab USB trial folder.'}

function Open-UsbTrialLock {
    Assert-LabPath $usbLock
    return [IO.File]::Open($usbLock,'Open','ReadWrite','None')
}
function Assert-UsbTrialLock([IO.FileStream]$Lease) {
    if(!$Lease -or !$Lease.CanWrite -or !$Lease.CanRead -or $Lease.Name -cne $usbLock){
        throw 'Hold the lab lease through the entire operation.'
    }
}
function Assert-UsbConsoleIdle {
    $consoles=[Diagnostics.Process]::GetProcessesByName('vmconnect')
    try {
        if(!$consoles.Count){return}
        if(!('KernAidUsbFocus' -as [type])){
            Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class KernAidUsbFocus { [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); }'
        }
        $front=[KernAidUsbFocus]::GetForegroundWindow()
        if($front -eq [IntPtr]::Zero){throw 'Unknown guest console focus.'}
        foreach($p in $consoles){
            if($p.MainWindowHandle -eq $front){throw 'A VM console is in use.'}
        }
    } finally {foreach($p in $consoles){$p.Dispose()}}
}

# The separate plan is immutable. No path, disk, command or VM is selected by a record.
function Read-UsbRecord([ValidateSet('plan','attached','detaching','detached')][string]$Name) {
    $record="$usbVhd.$Name.json"
    if(!(Test-Path -LiteralPath $record)){return}
    Assert-LabPath $record
    $item=Get-Item -LiteralPath $record
    if($item.PSIsContainer -or $item.LinkType -or $item.Length -gt 16384){throw 'Unexpected USB trial record.'}
    return [IO.File]::ReadAllText($record)
}
function Write-UsbRecord([ValidateSet('plan','attached','detaching','detached')][string]$Name,[string]$Plan) {
    Assert-LabPath $usbDirectory
    $stream=[IO.File]::Open("$usbVhd.$Name.json",'CreateNew','Write','None')
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes($Plan)
        $stream.Write($bytes,0,$bytes.Length)
        $stream.Flush($true)
    } finally {$stream.Dispose()}
    if((Read-UsbRecord $Name) -cne $Plan){throw 'USB trial record could not be verified.'}
}

function Get-UsbTrialState([IO.FileStream]$Lease) {
    Assert-UsbTrialLock $Lease
    foreach($file in $checker,$controlDisc,$qaDisc,$usbVhd){Assert-LabPath $file}
    if((Get-FileHash -LiteralPath $checker).Hash -cne $expectedGuard){throw 'Unrecognised lab guard.'}
    $vm=Get-VM -Id $vmId
    $homeDir="$root\VMs\KernAid-LAB"
    if($vm.Id -ne $vmId -or $vm.Name -cne 'KernAid-LAB' -or $vm.State -ne 'Running' -or
       $vm.Generation -ne 2 -or $vm.Path -ne "$homeDir\Config\KernAid-LAB" -or
       $vm.SnapshotFileLocation -ne "$root\VMs\KernAid-LAB\Checkpoints" -or $vm.SmartPagingFilePath -ne "$homeDir\Paging" -or
       $vm.AutomaticStartAction -ne 'Nothing' -or $vm.AutomaticCheckpointsEnabled -or
       (Get-VMFirmware -VM $vm).SecureBoot -ne 'On' -or !(Get-VMSecurity -VM $vm).TpmEnabled){
        throw 'Unexpected guest, startup policy or state.'
    }
    $snapshots=@(Get-VMSnapshot -VM $vm)
    if($snapshots.Count -ne 2 -or [guid]'489661fe-c7d0-4a55-9a63-ddc31323b949' -notin $snapshots.Id -or
       [guid]'87704b83-ab55-4eb9-ac8c-e5b9a37788ca' -notin $snapshots.Id){throw 'Changed lab checkpoints.'}
    $controllers=@(Get-VMSCSIController -VM $vm)
    $disks=@(Get-VMHardDiskDrive -VM $vm | Sort-Object ControllerLocation)
    $dvds=@(Get-VMDvdDrive -VM $vm | Sort-Object ControllerLocation)
    if($controllers.Count -ne 1 -or $controllers[0].ControllerNumber -ne 0 -or $disks.Count -notin 1,2 -or
       $disks[0].ControllerLocation -ne 0 -or $dvds.Count -ne 3){throw 'Unexpected SCSI inventory.'}
    foreach($drive in ($disks+$dvds)){
        if($drive.ControllerType -ne 'SCSI' -or $drive.ControllerNumber -ne 0){throw 'Unexpected device controller.'}
    }
    if($dvds[0].ControllerLocation -ne 1 -or $dvds[0].Path -ne $controlDisc -or
       $dvds[1].ControllerLocation -ne 2 -or $dvds[1].Path -ne $qaDisc -or
       $dvds[2].ControllerLocation -ne 3 -or $dvds[2].Path){throw 'Unexpected optical media.'}
    $attached=$disks.Count -eq 2
    $slot=$null
    if($attached){
        $slot=$disks[1]
        if($slot.ControllerLocation -ne 4 -or $slot.Path -ne $usbVhd -or $slot.VMId -ne $vmId -or
           $slot.Id -ne "$($controllers[0].Id)\4\D"){throw 'Unrelated disk. Preserve for inspection.'}
    } else {
        # Verify the original pinned guard before any attachment and after removal.
        $before=Get-LabState
        if($before.State -ne 'Running' -or $before.Connected){throw 'Offline running guest required.'}
    }
    $chain=@()
    $diskPath=$disks[0].Path
    while($diskPath){
        if($chain.Count -ge 3 -or $diskPath -in $chain -or [IO.Path]::GetDirectoryName($diskPath) -ne "$homeDir\Disks"){
            throw 'Unexpected system disk chain.'
        }
        Assert-LabPath $diskPath
        $node=Get-VHD -Path $diskPath
        if($node.DiskIdentifier -ne '13AEC5CC-AD4C-4A23-AA88-90D931DBB429' -or $node.Size -ne 100GB -or
           $node.VhdFormat -ne 'VHDX' -or ($chain.Count -lt 2 -and $node.VhdType -ne 'Differencing')){
            throw 'Changed system disk.'
        }
        $chain+=$diskPath
        $diskPath=$node.ParentPath
    }
    if($chain.Count -ne 3 -or $chain[-1] -ne "$homeDir\Disks\KernAid-LAB.vhdx" -or $node.VhdType -ne 'Dynamic'){
        throw 'Unexpected base disk.'
    }
    $item=Get-Item -LiteralPath $usbVhd
    if($item.PSIsContainer -or $item.LinkType -or $item.FullName -cne $usbVhd){throw 'Expected a separate disposable file.'}
    if($item.Attributes -band [IO.FileAttributes]'SparseFile,Compressed,Encrypted'){
        throw 'Use an uncompressed, unencrypted, fully allocated VHD copy for this trial.'
    }
    $copy=Get-VHD -Path $usbVhd
    if($copy.Path -ne $usbVhd -or $copy.VhdFormat -ne 'VHD' -or $copy.VhdType -ne 'Fixed' -or
       $copy.ParentPath -or $copy.Attached -ne $attached -or $null -ne $copy.DiskNumber -or
       $copy.LogicalSectorSize -ne 512 -or $copy.Size -le 0 -or $item.Length -ne ($copy.Size+512) -or
       !$copy.DiskIdentifier -or [guid]$copy.DiskIdentifier -in [guid]::Empty,[guid]'13AEC5CC-AD4C-4A23-AA88-90D931DBB429'){
        throw 'Expected a dedicated fixed VHD with a unique ID and the correct attachment state.'
    }
    $plan=[ordered]@{
        vm=$vmId;adapter=$nicId;guard=$expectedGuard;controller=$controllers[0].Id;slot=4;chain=$chain
        control=$controlDisc;controlHash=(Get-FileHash -LiteralPath $controlDisc).Hash
        qa=$qaDisc;qaHash=(Get-FileHash -LiteralPath $qaDisc).Hash
        copy=$usbVhd;sha256Before=$usbDigest;identity=$copy.DiskIdentifier;size=$copy.Size;created=$item.CreationTimeUtc.Ticks
        evidence='Trial of a disposable fixed VHD converted from the independently verified USB image.'
        risk='Windows in the guest can write to this copy, which appears as a virtual SCSI disk.'
        preconditions='Running isolated KernAid-LAB, both original DVDs, idle mailbox, reserved SCSI 0:4 empty before attach.'
        backup='Original raw image kept separately, both original VM checkpoints retained. No writes to the original.'
        validate='Verify pre-attach SHA-256, disk identity, chain, checkpoints, slots, DVD hashes, offline NIC and idle mailbox.'
        rollback='Close guest applications and detach only the exact copy, then verify the original guard. Preserve conflicts and all files.'
    } | ConvertTo-Json -Compress -Depth 4
    $phase='new'
    foreach($record in 'plan','attached','detaching','detached'){
        $saved=Read-UsbRecord $record
        if($null -eq $saved){continue}
        if($saved -cne $plan -or ($record -ne 'plan' -and $phase -eq 'new') -or
           ($record -eq 'detached' -and $phase -ne 'detaching')){throw 'USB records conflict with the current inventory.'}
        $phase=$record
    }
    if(($attached -and $phase -in 'new','detached') -or (!$attached -and $phase -eq 'attached')){
        throw 'Unowned or externally changed USB trial. Preserve for inspection.'
    }
    Assert-LabIdleHost
    if((Get-LabAdapter).Connected -or (Get-KernAidExchange -Direction Host)){throw 'Connected or busy guest.'}
    Assert-UsbConsoleIdle
    [pscustomobject]@{Plan=$plan;Phase=$phase;Attached=$attached;Machine=$vm;Slot=$slot}
}

function Confirm-UsbTrial([IO.FileStream]$Lease,[string]$Plan,[string]$Phase,[bool]$Attached) {
    $fresh=Get-UsbTrialState $Lease
    if($fresh.Plan -cne $Plan -or $fresh.Phase -cne $Phase -or $fresh.Attached -ne $Attached){
        throw 'The USB trial state changed. No further changes attempted.'
    }
    return $fresh
}

function Get-UsbTrialGuest([IO.FileStream]$Lease) {
    $current=Get-UsbTrialState $Lease
    if(!$current.Attached -or $current.Phase -cne 'attached' -or
       $current.Machine.Heartbeat -notin 'OkApplicationsUnknown','OkApplicationsHealthy'){
        throw 'Expected a healthy guest with the verified test copy attached.'
    }
    return Get-KernAidKvpVm
}

# Dot-source -Mode Status, open the lease, inspect a fresh frame before each
# action and release the lease in finally. This function never sends input.
function Get-UsbTrialKeyboard([Parameter(Mandatory)][IO.FileStream]$Lease) {
    $guest=Get-UsbTrialGuest $Lease
    $keyboard=@(Get-CimAssociatedInstance -InputObject $guest -ResultClassName Msvm_Keyboard -OperationTimeoutSec 5)
    if($keyboard.Count -ne 1 -or $keyboard[0].SystemName -ne $vmId -or $keyboard[0].EnabledState -ne 2 -or
       $keyboard[0].DeviceID -ne 'Microsoft:DE6CDC86-E1FB-4940-801B-C3C1A26C4DA4'){
        throw 'Unexpected virtual keyboard.'
    }
    Assert-UsbConsoleIdle
    return $keyboard[0]
}

function Save-UsbTrialFrame([IO.FileStream]$Lease) {
    $destination="$road\build"
    Assert-LabPath $destination
    $guest=Get-UsbTrialGuest $Lease
    $realized=@(Get-CimAssociatedInstance -InputObject $guest -ResultClassName Msvm_VirtualSystemSettingData |
        Where-Object {$_.InstanceID -eq "Microsoft:$vmId" -and $_.VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized'})
    if($realized.Count -ne 1){throw 'Expected one active console.'}
    $svc=Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemManagementService
    $w=1024
    $h=768
    $frame=Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{
        TargetSystem=$realized[0];WidthPixels=[uint16]$w;HeightPixels=[uint16]$h
    } -OperationTimeoutSec 8
    if($frame.ReturnValue -ne 0 -or $frame.ImageData.Length -ne ($w*$h*2+4)){throw 'Invalid virtual screen.'}
    $bytes=[byte[]]$frame.ImageData
    if([Array]::FindIndex[byte]($bytes,4,[Predicate[byte]]{param($value)$value -ne 0}) -lt 0){
        throw 'Black guest frame. Do not send input blindly.'
    }
    $null=Get-UsbTrialGuest $Lease
    Add-Type -AssemblyName System.Drawing
    $format=[Drawing.Imaging.PixelFormat]::Format16bppRgb565
    $bitmap=[Drawing.Bitmap]::new($w,$h,$format)
    try {
        $rect=[Drawing.Rectangle]::new(0,0,$w,$h)
        $data=$bitmap.LockBits($rect,[Drawing.Imaging.ImageLockMode]::WriteOnly,$format)
        try {
            if($data.Stride -ne $w*2){throw 'Unexpected display stride.'}
            [Runtime.InteropServices.Marshal]::Copy($bytes,4,$data.Scan0,$w*$h*2)
        } finally {$bitmap.UnlockBits($data)}
        $outputPath=Join-Path $destination ('KernAid-Guest-'+[guid]::NewGuid().ToString('N')+'.png')
        $stream=[IO.File]::Open($outputPath,'CreateNew','Write','None')
        try {$bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png)} finally {$stream.Dispose()}
        return $outputPath
    } finally {$bitmap.Dispose()}
}

function Disconnect-UsbTrial([IO.FileStream]$Lease,[string]$Plan) {
    $state=Get-UsbTrialState $Lease
    if($state.Plan -cne $Plan -or $state.Phase -notin 'plan','attached','detaching'){throw 'No matching open trial.'}
    if($state.Phase -ne 'detaching'){
        if(!$state.Attached){throw 'No owned attachment to remove.'}
        Write-UsbRecord 'detaching' $Plan
        $fresh=Confirm-UsbTrial $Lease $Plan 'detaching' $true
        Remove-VMHardDiskDrive -VMHardDiskDrive $fresh.Slot -Confirm:$false
    }
    # Never repeat Remove on an uncertain return. An interrupted final receipt
    # can be completed only when the original inventory is already restored.
    $null=Confirm-UsbTrial $Lease $Plan 'detaching' $false
    Write-UsbRecord 'detached' $Plan
    return Confirm-UsbTrial $Lease $Plan 'detached' $false
}

function Invoke-UsbTrial {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Request,[IO.FileStream]$Lease)
    $state=Get-UsbTrialState $Lease
    $plan=$state.Plan
    if($Request -eq 'Attach'){
        if(!$dedicated -or @(Get-ChildItem -LiteralPath $usbDirectory -Force).Count -ne 1){
            throw 'Isolate the trial copy in a new folder. Hyper-V may change access to this folder.'
        }
        if($state.Attached -or $state.Phase -ne 'new'){throw 'An unused disposable copy and empty slot are required.'}
        # Allow metadata reads but exclude writers and replacement while hashing.
        $inputFile=[IO.File]::Open($usbVhd,'Open','Read','Read')
        try {
            if((Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash -cne $usbDigest){throw 'Unexpected VHD digest.'}
            if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"Attach disposable $usbVhd to SCSI 0:4")){return}
            Write-UsbRecord 'plan' $plan
            $fresh=Confirm-UsbTrial $Lease $plan 'plan' $false
        } finally {$inputFile.Dispose()}
        Add-VMHardDiskDrive -VM $fresh.Machine -ControllerType SCSI -ControllerNumber 0 -ControllerLocation 4 -Path $usbVhd -Confirm:$false
        try {
            $null=Confirm-UsbTrial $Lease $plan 'plan' $true
            Write-UsbRecord 'attached' $plan
            $state=Confirm-UsbTrial $Lease $plan 'attached' $true
        } catch {
            # Only compensate for our own successful Add on an identical inventory.
            $null=Disconnect-UsbTrial $Lease $plan
            throw
        }
    } elseif($Request -eq 'Detach'){
        if(!$state.Attached -and $state.Phase -ne 'detaching'){throw 'No active USB trial.'}
        if(!$PSCmdlet.ShouldProcess('KernAid-LAB',"Detach $usbVhd after closing guest applications")){return}
        $state=Disconnect-UsbTrial $Lease $plan
    } elseif($Request -eq 'Frame'){
        if(!$PSCmdlet.ShouldProcess('KernAid-LAB','Save an offline guest image under the private lab tree')){return}
        return Save-UsbTrialFrame $Lease
    }
    [pscustomobject]@{VM='KernAid-LAB';Slot=4;Attached=$state.Attached;Phase=$state.Phase;Path=$usbVhd
        OriginalSHA256=$usbDigest;Connected=0;JobPresent=$false}
}

if($MyInvocation.InvocationName -eq '.'){return}
$lease=Open-UsbTrialLock
try {Invoke-UsbTrial $Mode $lease -WhatIf:$usbWhatIf} finally {$lease.Dispose()}
