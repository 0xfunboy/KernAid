#requires -Version 7.2
# Explicitly restore a whole known branch, never one service from a shared
# checkpoint. The VM must already be Off. Preserve the observed differencing
# disk and the authenticated base before asking Hyper-V to switch branches.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('RollbackTrial','Recovery')][string]$Purpose,
    [Parameter(Mandatory)][ValidateCount(1,2)][guid[]]$CaseId,
    [Parameter(Mandatory)][guid]$CheckpointId,
    [Parameter(Mandatory)][string]$ParentVhdx,
    [Parameter(Mandatory)][string]$ParentSha256,
    [Parameter(Mandatory)][ValidateCount(1,2)][string[]]$BootEvidence,
    [switch]$RetainSnapshot,
    [guid]$ResumeRetainedId=[guid]::Empty
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(!$IsWindows -or ![Environment]::Is64BitProcess){throw 'Use PowerShell 7 x64.'}
$vmid=[guid]'5ec11988-c299-459c-a80c-d6a5723bfdc2'
$lab='D:\ailab\KernAid-RC13-Lab'
$receipts="$lab\Prove\P94"
$Action='Recover'
$ids=@($CaseId|ForEach-Object {$_.ToString('N')})
. "$PSScriptRoot\IntegrityGuards.ps1"
function Get-P94BootHash([string]$Path) {
    $BootEvidence=$Path
    Read-IntegrityEvidence
}
function Get-P94OfflineVM {
    $vm=Get-VM -Id $vmid
    $cp=@(Get-VMSnapshot -VM $vm|Where-Object Id -eq $CheckpointId)
    if($vm.Name -cne 'KernAid-LAB' -or $vm.State -ne 'Off' -or $vm.Generation -ne 2 -or
       $vm.Path -ine 'D:\ailab\VMs\KernAid-LAB\Config\KernAid-LAB' -or $cp.Count -ne 1 -or $cp[0].State -ne 'Off' -or
       (Get-VMFirmware -VM $vm).SecureBoot -ne 'On' -or !(Get-VMSecurity -VM $vm).TpmEnabled){throw 'Expected isolated powered-off VM and offline checkpoint'}
    $live=@(Get-VMNetworkAdapter -VM $vm)
    $saved=@(Get-VMNetworkAdapter -VMSnapshot $cp[0])
    if($live.Count -ne 1 -or $saved.Count -ne 1){throw 'Unexpected VM adapters'}
    foreach($nic in $live[0],$saved[0]){
        if($nic.SwitchName -or $nic.MacAddress -ne '00155DB27703'){throw 'Network isolation required before and after rollback'}
    }
    $media=@(Get-VMDvdDrive -VMSnapshot $cp[0]|Where-Object Path)
    if($media.Count -gt 1 -or ($media.Count -and $media[0].Path -ine 'D:\ailab\ISO\26300.9457.260913-1737.26h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_it-it.iso')){
        throw 'Unexpected checkpoint media'
    }
    $vm
}
function Assert-P94Offline([bool]$Measure) {
    $vm=Get-P94OfflineVM
    $work=Assert-IntegrityBackup $Measure
    $active=Get-VMHardDiskDrive -VM $vm
    if($active.ControllerType -ne 'SCSI' -or $active.ControllerNumber -ne 0 -or $active.ControllerLocation -ne 0 -or
        (Get-VHD -Path $work).Attached){throw 'Working disk must be detached'}
    $work
}
function Read-P94Branch([string]$Working) {
    $rows=@()
    foreach($item in Get-ChildItem -LiteralPath $receipts -File -Filter 'P94-*-issued.json'){
        if($item.Name -cnotmatch '\AP94-([0-9a-f]{32})-issued\.json\z'){continue}
        $id=$Matches[1]
        $issued=Read-P94Marker $item.FullName
        if($issued.WorkingVhdx -ine $Working){continue}
        $prefix="$receipts\P94-$id"
        if($issued.Schema -cne 'KernAid.Integrity.Issued.v2' -or $issued.CaseId -cne $id -or
           [guid]$issued.VMId -ne $vmid -or [guid]$issued.CheckpointId -ne $CheckpointId -or
           $issued.ParentVhdx -ine $ParentVhdx -or $issued.ParentSha256 -ine $ParentSha256 -or $issued.BootSha256 -cnotin $bootHashes -or
           $issued.RequestSha256 -cnotmatch '\A[a-f0-9]{64}\z' -or $issued.Action -cnotin 'Scannow','RestoreHealth' -or
           $issued.Target -cnotin 'ProtectedFiles','ComponentStore' -or ($issued.Action -ceq 'Scannow') -ne ($issued.Target -ceq 'ProtectedFiles')){
            throw 'Inconsistent issued receipt on this branch'
        }
        $firstFile="$prefix-$($issued.Action).json"
        $first=Read-P94Marker $firstFile
        if($first.CaseId -cne $id -or $first.Target -cne $issued.Target -or $first.RequestSha256 -cne $issued.RequestSha256 -or
            $first.Action -cne $issued.Action -or $first.RepairRequested -isnot [bool]){throw 'Wrong case receipt'}
        if(!$first.RepairRequested -and $first.State -ceq 'NoChange'){continue}
        if($id -cnotin $ids -or !$first.RepairRequested -or $first.Binding -cnotmatch '\A[0-9a-f]{64}\z'){throw 'Include every confirmed operation on the branch'}
        $last=$first
        $lastFile=$firstFile
        if($first.State -cin 'AwaitingColdBoot','RestartRequired'){
            $lastFile="$prefix-Resume.json"
            $last=Read-P94Marker $lastFile
            if($last.CaseId -cne $id -or $last.Action -cne 'Resume' -or $last.Target -cne $issued.Target -or
               $last.RequestSha256 -cne $issued.RequestSha256 -or $last.Binding -cne $first.Binding -or
               $last.RepairRequested -or $last.State -cnotin 'Verified','RecoveryRequired'){throw 'Changed or incomplete post-boot evidence'}
        }elseif($first.State -cnotin 'RecoveryRequired','Interrupted'){throw 'No explicit recovery condition'}
        if($last.State -ceq 'Verified'){
            $recorded=Read-P94Marker "$prefix-recorded.json"
            if(!$last.PostBootVerified -or $last.RequiresCheckpointRecovery -or $recorded.CaseId -cne $id -or
               $recorded.Schema -cne 'KernAid.Integrity.Recorded.v2' -or $recorded.State -cne $first.State -or
               $recorded.AppSHA256 -cne $issued.AppSHA256 -or $recorded.ReceiptSHA256 -ine (Get-FileHash -LiteralPath $firstFile).Hash){
                throw 'No verified repair and matching chat acknowledgement'
            }
        }elseif(!$last.RequiresCheckpointRecovery -or $last.PostBootVerified){throw 'Ambiguous recovery state'}
        $rows+=[ordered]@{CaseId=$id;Action=$issued.Action;Target=$issued.Target;State=$last.State;Binding=$first.Binding
            ChatSHA256=(Get-FileHash -LiteralPath $firstFile).Hash;OutcomeSHA256=(Get-FileHash -LiteralPath $lastFile).Hash
            PendingSHA256=(Get-FileHash -LiteralPath $item.FullName).Hash}
    }
    $errors=@($rows|Where-Object State -ne 'Verified')
    if($rows.Count -ne $ids.Count -or (($rows.Action|Sort-Object -Unique|Measure-Object).Count -ne $rows.Count) -or
       ($Purpose -ceq 'RollbackTrial' -and $errors.Count) -or ($Purpose -ceq 'Recovery' -and !$errors.Count)){
        throw 'Require every verified outcome for a rollback trial, or a confirmed failure for recovery'
    }
    $rows|Sort-Object CaseId
}
function Copy-P94Child([string]$Source,[string]$Destination) {
    $inputFile=[IO.File]::Open($Source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        $free=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($Destination)).AvailableFreeSpace
        $needed=$inputFile.Length+2GB
        if($free -lt $needed){throw "Insufficient space to preserve the working disk. Need $needed bytes including reserve, available $free. Rollback not started."}
        $archive=[IO.File]::Open($Destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try{
            $inputFile.CopyTo($archive,4MB)
            $archive.Flush($true)
            if($archive.Length -ne $inputFile.Length){throw 'Incorrect archived length'}
            $archive.Position=0
            $inputFile.Position=0
            $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($inputFile))
            if($digest -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($archive))){throw 'Archive does not match'}
        }finally{$archive.Dispose()}
    }finally{$inputFile.Dispose()}
    $digest
}
# Retention is a local VM rollback trial. It is not an independent backup.
function Assert-P94Snapshots([object[]]$Current,[guid[]]$Original,[guid]$Retained,[string]$Label) {
    if($Retained -eq [guid]::Empty -or $Retained -in $Original -or $CheckpointId -notin $Original -or
       $Current.Count -ne ($Original.Count+1)){throw 'Unexpected checkpoint set'}
    foreach($wanted in @($Original)+@($Retained)){
        if(@($Current|Where-Object Id -eq $wanted).Count -ne 1){throw 'Missing or duplicate checkpoint'}
    }
    $held=@($Current|Where-Object Name -ceq $Label)
    if($held.Count -ne 1 -or $held[0].Id -ne $Retained -or $held[0].State -ne 'Off'){throw 'Lost or changed retained checkpoint'}
    $held[0]
}
function Assert-P94StoredChain($KeptDrive,$OriginalDrive,$ActiveDrive,$KeptImage,$CurrentImage,[string]$Digest,[bool]$Restored) {
    foreach($drive in $KeptDrive,$OriginalDrive,$ActiveDrive){
        if($drive.ControllerType -ne 'SCSI' -or $drive.ControllerLocation -ne 0 -or $drive.ControllerNumber -ne 0){throw 'Unexpected retained storage slot'}
    }
    foreach($image in $KeptImage,$CurrentImage){
        if($image.VhdType -ne 'Differencing' -or $image.VhdFormat -ne 'VHDX' -or $image.Size -ne 100GB -or $image.Attached){
            throw 'Unexpected differencing image'
        }
    }
    $expected=if($Restored){$ParentVhdx}else{$working}
    if($OriginalDrive.Path -ine $ParentVhdx -or $KeptDrive.Path -ine $working -or $KeptImage.ParentPath -ine $ParentVhdx -or
       $ActiveDrive.Path -ieq $working -or $CurrentImage.ParentPath -ine $expected -or
       $Digest -cnotmatch '\A[0-9A-F]{64}\z' -or $Digest -cne $workingHash){throw 'Retained disk changed or wrong branch selected'}
}
function Assert-P94Retention([bool]$Restored) {
    $hostVm=Get-P94OfflineVM
    $all=@(Get-VMSnapshot -VM $hostVm)
    $snapshot=Assert-P94Snapshots $all $originalIds $heldId $label
    $source=@($all|Where-Object Id -eq $CheckpointId)
    $initial=@(Get-VMHardDiskDrive -VMSnapshot $source[0])
    $savedDisks=@(Get-VMHardDiskDrive -VMSnapshot $snapshot)
    $activeDisks=@(Get-VMHardDiskDrive -VM $hostVm)
    $nic=@(Get-VMNetworkAdapter -VMSnapshot $snapshot)
    if($initial.Count -ne 1 -or $savedDisks.Count -ne 1 -or $activeDisks.Count -ne 1 -or $nic.Count -ne 1 -or
       $nic[0].SwitchName -or $nic[0].MacAddress -ne '00155DB27703'){throw 'Retained VM layout changed'}
    $leaf=$activeDisks[0].Path
    $directory=Split-Path -LiteralPath $ParentVhdx
    if($leaf -notmatch '\AD:\\ailab\\KernAid-RC1[123]-Lab\\[a-z0-9_-]+\.avhdx\z' -or
       (Split-Path -LiteralPath $leaf) -ine $directory -or !(Get-Acl -LiteralPath $directory).AreAccessRulesProtected){
        throw 'Unexpected working location'
    }
    foreach($path in $directory,$ParentVhdx,$working,$leaf){
        if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked retained disk'}
    }
    $image=Get-VHD -Path $ParentVhdx
    if($image.VhdFormat -ne 'VHDX' -or $image.VhdType -notin 'Dynamic','Fixed' -or $image.ParentPath -or
       $image.Size -ne 100GB -or $image.DiskIdentifier -ne '4633B91D-BCB8-4B20-8B05-0DE4DA1F3336' -or
       !(Test-VHD -Path $working) -or !(Test-VHD -Path $leaf)){throw 'Invalid retained chain'}
    Assert-P94StoredChain $savedDisks[0] $initial[0] $activeDisks[0] (Get-VHD -Path $working) (Get-VHD -Path $leaf) (Get-FileHash -LiteralPath $working).Hash $Restored
    if((ConvertTo-Json -InputObject @(Read-P94Branch $working) -Compress) -cne (ConvertTo-Json -InputObject $outcomes -Compress)){
        throw 'Changed branch evidence'
    }
    $leaf
}
function Invoke-P94SnapshotTrial {
    if($Purpose -cne 'RollbackTrial'){throw 'Checkpoint retention is restricted to an explicit rollback trial'}
    $hostVm=Get-P94OfflineVM
    $location='D:\ailab\Checkpoints\KernAid-LAB'
    if($hostVm.SnapshotFileLocation -ine $location -or $hostVm.AutomaticCheckpointsEnabled -or
       (Get-Item -LiteralPath $location).Attributes -band [IO.FileAttributes]::ReparsePoint -or
       [IO.DriveInfo]::new('D:\').AvailableFreeSpace -lt 2GB){throw 'Unexpected checkpoint location, automatic checkpointing or less than 2 GiB available'}
    $label='KernAid-P94-retained-'+$token
    $previous=@(Get-VMSnapshot -VM $hostVm)
    $originalIds=@($previous|ForEach-Object {[guid]$_.Id})
    if($CheckpointId -notin $originalIds -or $label -in $previous.Name -or !(Test-VHD -Path $working)){
        throw 'Unexpected original checkpoint set or differential disk'
    }
    $workingHash=(Get-FileHash -LiteralPath $working).Hash
    $intent=[ordered]@{Schema='KernAid.Integrity.RetentionIntent.v1';VMId=$vmid;CheckpointId=$CheckpointId;Purpose=$Purpose
        ParentVhdx=$ParentVhdx;ParentSha256=$ParentSha256;BootSha256=$bootHashes;WorkingVhdx=$working
        WorkingSHA256=$workingHash;RetainedName=$label;OriginalIds=$originalIds;Outcomes=$outcomes;ExternalBackup=$false
        Risk='Add an offline checkpoint, then roll back the entire branch. Both states share the same parent and disk.'
        Validation='Verify both checkpoints, all previous IDs, retained content and the two distinct disk chains.'
        Recovery='Keep both checkpoints, the original parent and the entire retained branch. Never remove or merge them.'}
    Write-IntegrityMarker $intent "$base-retain-intent.json"
    if((Assert-P94Offline $false) -ine $working){throw 'Changed source before retention'}
    Checkpoint-VM -VM $hostVm -SnapshotName $label -ErrorAction Stop | Out-Null
    $held=@()
    # Management enumeration may lag the completed create operation. Never
    # issue a second checkpoint if the initial read has not converged.
    for($i=0;$i -lt 30;$i++){
        $current=Get-P94OfflineVM
        $held=@(Get-VMSnapshot -VM $current|Where-Object Name -ceq $label)
        if($held.Count -gt 1){throw 'Ambiguous retained checkpoint'}
        if($held.Count -eq 1 -and $current.ParentSnapshotId -eq $held[0].Id){break}
        $held=@()
        Start-Sleep -Milliseconds 500
    }
    if($held.Count -ne 1){throw 'Checkpoint creation not confirmed. Inspect offline and retain all states.'}
    $heldId=[guid]$held[0].Id
    Complete-P94Retention
}
function Assert-P94Intent($Record,$Actual,[guid]$Retained,[guid]$Active,[guid]$Parent,[long]$ChildBytes) {
    if($Record.Schema -cne 'KernAid.Integrity.RetentionIntent.v1' -or
       [guid]$Record.VMId -ne $vmid -or [guid]$Record.CheckpointId -ne $CheckpointId -or
       $Record.Purpose -cne 'RollbackTrial' -or $Record.ExternalBackup -isnot [bool] -or $Record.ExternalBackup -or
       $Record.RetainedName -cne $label -or $Record.ParentVhdx -ine $ParentVhdx -or
       $Record.ParentSha256 -ine $ParentSha256 -or $Record.WorkingVhdx -ine $working -or
       $Record.WorkingSHA256 -cnotmatch '\A[0-9A-F]{64}\z' -or
       $Retained -eq [guid]::Empty -or $Active -ne $Retained -or $Parent -ne $CheckpointId -or
       $ChildBytes -ne 4MB -or (@($Record.BootSha256) -join ',') -cne ($bootHashes -join ',') -or
       (ConvertTo-Json -InputObject @($Record.Outcomes) -Compress) -cne (ConvertTo-Json -InputObject @($Actual) -Compress)){
        throw 'Retention intent, disk or evidence changed'
    }
}
function Resume-P94Retention {
    if($Purpose -ne 'RollbackTrial' -or !$RetainSnapshot -or [IO.DriveInfo]::new('D:\').AvailableFreeSpace -lt 2GB){
        throw 'Only an offline retention trial may resume'
    }
    foreach($suffix in '.avhdx','-pending.json','-result.json'){
        if(Test-Path -LiteralPath "$base$suffix"){throw 'Transaction already advanced. Do not retry the switch.'}
    }
    $prior=Read-P94Marker "$base-retain-intent.json"
    $hostVm=Get-P94OfflineVM
    if($hostVm.SnapshotFileLocation -ine 'D:\ailab\Checkpoints\KernAid-LAB' -or $hostVm.AutomaticCheckpointsEnabled -or
       (Get-Item -LiteralPath $hostVm.SnapshotFileLocation).Attributes -band [IO.FileAttributes]::ReparsePoint){
        throw 'Changed checkpoint storage'
    }
    $label='KernAid-P94-retained-'+$token
    $heldId=$ResumeRetainedId
    $originalIds=[guid[]]$prior.OriginalIds
    $snapshot=Assert-P94Snapshots @(Get-VMSnapshot -VM $hostVm) $originalIds $heldId $label
    $drives=@(Get-VMHardDiskDrive -VMSnapshot $snapshot)
    $children=@(Get-VMHardDiskDrive -VM $hostVm)
    if($drives.Count -ne 1 -or $children.Count -ne 1 -or ($drives[0].Path -notmatch '\AD:\\ailab\\KernAid-RC1[123]-Lab\\[a-z0-9_-]+\.avhdx\z') -or
       (Split-Path -LiteralPath $drives[0].Path) -ine (Split-Path -LiteralPath $ParentVhdx)){throw 'Unexpected retained disk'}
    $working=$drives[0].Path
    $workingHash=$prior.WorkingSHA256
    $outcomes=@(Read-P94Branch $working)
    Assert-P94Intent $prior $outcomes $heldId $hostVm.ParentSnapshotId $snapshot.ParentSnapshotId (Get-VHD -Path $children[0].Path).FileSize
    $intent=[ordered]@{}
    foreach($field in $prior.PSObject.Properties){$intent[$field.Name]=$field.Value}
    Complete-P94Retention
}
function Complete-P94Retention {
    $temporary=Assert-P94Retention $false
    if((Get-FileHash -LiteralPath $ParentVhdx).Hash -ine $ParentSha256){throw 'Changed parent after retention'}
    $intent.Schema='KernAid.Integrity.RetentionPending.v1'
    $intent.RetainedCheckpointId=$heldId
    $intent.TemporaryWorkingVhdx=$temporary
    Write-IntegrityMarker $intent "$base-pending.json"
    if((Assert-P94Retention $false) -ine $temporary){throw 'Unexpected new branch before rollback'}
    $source=@(Get-VMSnapshot -VM (Get-P94OfflineVM)|Where-Object Id -eq $CheckpointId)
    if($source.Count -ne 1 -or $source[0].State -ne 'Off'){throw 'Missing offline source'}
    Restore-VMSnapshot -VMSnapshot $source[0] -Confirm:$false -ErrorAction Stop
    for($i=0;$i -lt 30;$i++){
        $current=Get-P94OfflineVM
        if($current.ParentSnapshotId -eq $CheckpointId){break}
        Start-Sleep -Milliseconds 500
    }
    if($current.ParentSnapshotId -ne $CheckpointId){throw 'Restore not confirmed. Inspect offline.'}
    $fresh=Assert-P94Offline $true
    if($fresh -ieq $working -or $fresh -ieq $temporary -or (Assert-P94Retention $true) -ine $fresh){
        throw 'Inspect offline. Restored chain or retained checkpoint is not confirmed.'
    }
    $result=[pscustomobject]@{Schema='KernAid.Integrity.RetentionResult.v1';VMId=$vmid;CheckpointId=$CheckpointId
        State='RestoredOffline';RequiresBootVerification=$true;ExternalBackup=$false;Retention='LocalCheckpoint'
        RetainedCheckpointId=$heldId;RetainedName=$label;RetainedVhdx=$working;RetainedSHA256=$workingHash
        ParentVhdx=$ParentVhdx;ParentSHA256=$ParentSha256;NewWorkingVhdx=$fresh;Outcomes=$outcomes}
    Write-IntegrityMarker $result "$base-result.json"
    $result
}
if($Purpose -cnotin 'Recovery','RollbackTrial' -or $CaseId -contains [guid]::Empty -or
   ($ids|Sort-Object -Unique|Measure-Object).Count -ne $ids.Count){throw 'Expected distinct explicit cases'}
foreach($path in $receipts,"$lab\Controller"){Assert-P94File $path}
$caseLock=[IO.File]::Open("$lab\Controller\P94-lock",[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
try{
    $bootHashes=@($BootEvidence|ForEach-Object {Get-P94BootHash $_})
    $token=($ids|Sort-Object) -join '-'
    $base="$receipts\Rollback-$token"
    if($ResumeRetainedId -ne [guid]::Empty){Resume-P94Retention;return}
    $working=Assert-P94Offline $true
    $outcomes=@(Read-P94Branch $working)
    foreach($suffix in '.avhdx','-retain-intent.json','-pending.json','-result.json'){
        if(Test-Path -LiteralPath "$base$suffix"){throw 'Previous rollback archive or transaction present. Inspect before proceeding.'}
    }
    if($RetainSnapshot){Invoke-P94SnapshotTrial;return}
    $digest=Copy-P94Child $working "$base.avhdx"
    $backup=Get-VHD -Path "$base.avhdx"
    if($backup.VhdType -ne 'Differencing' -or $backup.ParentPath -ine $ParentVhdx -or $backup.Size -ne 100GB -or
       $backup.Attached -or !(Test-VHD -Path "$base.avhdx")){throw 'Archived VHDX chain cannot be validated. No rollback.'}
    if((Assert-P94Offline $false) -ine $working -or (Get-FileHash -LiteralPath $working).Hash -cne $digest -or
       (Get-FileHash -LiteralPath "$base.avhdx").Hash -cne $digest -or
       (ConvertTo-Json -InputObject @(Read-P94Branch $working) -Compress) -cne (ConvertTo-Json -InputObject $outcomes -Compress)){throw 'Working branch changed'}
    $snap=@(Get-VMSnapshot -VM (Get-VM -Id $vmid)|Where-Object Id -eq $CheckpointId)
    if($snap.Count -ne 1 -or $snap[0].State -ne 'Off'){throw 'Missing checkpoint'}
    Write-IntegrityMarker ([ordered]@{Schema='KernAid.Integrity.Rollback.v2';VMId=$vmid;CheckpointId=$CheckpointId;Purpose=$Purpose
        ParentVhdx=$ParentVhdx;ParentSha256=$ParentSha256;BootSha256=$bootHashes;WorkingVhdx=$working
        Archive="$base.avhdx";ArchiveSHA256=$digest;Outcomes=$outcomes;Risk='Revert all changes since the checkpoint'
        Validation='A new offline differencing disk with the verified parent. Boot verification is separate.'
        Recovery='Keep both the original parent and the matching verified differencing archive.'}) "$base-pending.json"
    if((Assert-P94Offline $false) -ine $working){throw 'Changed disk at rollback boundary'}
    Restore-VMSnapshot -VMSnapshot $snap[0] -Confirm:$false -ErrorAction Stop
    $fresh=Assert-P94Offline $true
    if($working -ieq $fresh -or (Get-FileHash -LiteralPath "$base.avhdx").Hash -cne $digest -or !(Test-VHD -Path "$base.avhdx")){
        throw 'Rollback needs inspection. Archive and pending marker preserved.'
    }
    $result=[pscustomobject]@{Schema='KernAid.Integrity.RollbackResult.v2';VMId=$vmid;CheckpointId=$CheckpointId
        State='RestoredOffline';RequiresBootVerification=$true;Archive="$base.avhdx";ArchiveSHA256=$digest
        ParentVhdx=$ParentVhdx;ParentSHA256=$ParentSha256;NewWorkingVhdx=$fresh;Outcomes=$outcomes}
    Write-IntegrityMarker $result "$base-result.json"
    $result
}finally{$caseLock.Dispose()}
