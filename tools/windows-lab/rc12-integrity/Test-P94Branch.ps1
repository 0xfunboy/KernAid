#requires -Version 7.2
# Load only local path and record helpers. No VM, key, credential or application.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root='D:\ailab\KernAid-RC13-Lab\tmp'
$folder=$PSScriptRoot
Set-StrictMode -Version Latest
foreach($file in 'IntegrityGuards.ps1','Restore-P94.ps1','Invoke-P94.ps1'){
    $tokens=$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile("$folder\$file",[ref]$tokens,[ref]$errors)
    if($errors){throw $errors[0]}
    foreach($fn in 'Read-P94Marker','Read-P94Branch','Write-IntegrityMarker','Assert-P94File','Assert-KernAidPlain','New-KernAidPrivateFolder','Copy-P94Child','Assert-P94Snapshots','Assert-P94StoredChain','Assert-P94Intent'){
        $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn},$true)
        if($node){. ([scriptblock]::Create($node.Extent.Text))}
    }
}
$receipts="$root\Rollback-test-$([guid]::NewGuid().ToString('N'))"
New-KernAidPrivateFolder $receipts
Assert-P94File $receipts
$vmid=[guid]::NewGuid();$CheckpointId=[guid]::NewGuid()
$ParentVhdx='example.vhdx'
$ParentSha256='b'*64
$bootHashes=@('a'*64)
$Purpose='RollbackTrial'
$Working='candidate.avhdx'
$ids=@()
foreach($operation in 'Scannow','RestoreHealth'){
    $id=[guid]::NewGuid().ToString('N')
    $ids+=$id
    $prefix="$receipts\P94-$id"
    $target=if($operation -eq 'Scannow'){'ProtectedFiles'}else{'ComponentStore'}
    $issued=[ordered]@{Schema='KernAid.Integrity.Issued.v2';VMId=$vmid;ParentSha256=$ParentSha256;ParentVhdx=$ParentVhdx;WorkingVhdx=$Working;Target=$target;Action=$operation;CheckpointId=$CheckpointId;BootSHA256=$bootHashes[0];CaseId=$id;RequestSha256='a'*64;AppSHA256='b'*64}
    $result=[ordered]@{CaseId=$id;Target=$target;RequestSha256='a'*64;Action=$operation;State='AwaitingColdBoot';RepairRequested=$true;Binding='f'*64}
    $post=[ordered]@{CaseId=$id;Target=$target;RequestSha256='a'*64;Action='Resume';State='Verified';RepairRequested=$false;PostBootVerified=$true;RequiresCheckpointRecovery=$false;Binding='f'*64}
    Write-IntegrityMarker $issued "$prefix-issued.json"
    Write-IntegrityMarker $result "$prefix-$operation.json"
    Write-IntegrityMarker $post "$prefix-Resume.json"
    Write-IntegrityMarker ([ordered]@{Schema='KernAid.Integrity.Recorded.v2';CaseId=$id;State=$result.State;AppSHA256=$issued.AppSHA256;ReceiptSHA256=(Get-FileHash -LiteralPath "$prefix-$operation.json").Hash}) "$prefix-recorded.json"
    $answer=@(Read-P94Branch $Working)
    if($answer.Count -ne $ids.Count){throw 'Wrong case count'}
}
$both=$ids;$ids=@($ids[1]);$blocked=$false
try{Read-P94Branch $Working}catch{$blocked=$true}
if(!$blocked){throw 'Incomplete request accepted'}
$ids=$both;$Purpose='Recovery';$blocked=$false
try{Read-P94Branch $Working}catch{$blocked=$true}
if(!$blocked){throw 'Invalid purpose'}
$Purpose='RollbackTrial'
$Working='another.avhdx';$blocked=$false
try{Read-P94Branch $Working}catch{$blocked=$true}
if(!$blocked){throw 'Wrong branch accepted'}
$Working='candidate.avhdx'
$source="$prefix-Resume.json"
if([IO.DriveInfo]::new('D:\').AvailableFreeSpace -lt (2GB+1MB)){
    $blocked=$false
    try{$null=Copy-P94Child $source "$receipts\mirror"}catch{
        if($_.Exception.Message -notlike 'Insufficient space*'){throw}
        $blocked=$true
    }
    if(!$blocked -or (Test-Path -LiteralPath "$receipts\mirror")){throw 'Wrong low-space guard'}
    "PASS complete and partial case guards, wrong purpose and branch refusal, archive refused for low space"
}else{
    $hash=Copy-P94Child $source "$receipts\mirror"
    if($hash -cne (Get-FileHash -LiteralPath $source).Hash){throw 'Wrong copied hash'}
    $blocked=$false
    try{Copy-P94Child $source "$receipts\mirror"}catch{$blocked=$true}
    if(!$blocked){throw 'Reused archive name'}
    "PASS one and two complete cases, missing case, wrong purpose and branch refusal, archive hash and no replacement"
}
function Assert-RejectedRetention([scriptblock]$Operation){
    $refused=$false
    try{$null=& $Operation}catch{$refused=$true}
    if(!$refused){throw 'Unsafe retention accepted'}
}
$workingHash='B'*64
$heldId=[guid]::NewGuid()
$other=[guid]::NewGuid()
$originalIds=@($CheckpointId,$other)
$label='retained'
$original=[pscustomobject]@{Id=$CheckpointId;Name='base';State='Off'}
$earlier=[pscustomobject]@{Id=$other;Name='previous';State='Off'}
$kept=[pscustomobject]@{Id=$heldId;Name=$label;State='Off'}
$list=@($original,$earlier,$kept)
if((Assert-P94Snapshots $list $originalIds $heldId $label).Id -ne $heldId){throw 'Retention ID mismatch'}
Assert-RejectedRetention {Assert-P94Snapshots @($original,$kept) $originalIds $heldId $label}
Assert-RejectedRetention {Assert-P94Snapshots @($original,$original,$kept) $originalIds $heldId $label}
Assert-RejectedRetention {Assert-P94Snapshots $list $originalIds ([guid]::NewGuid()) $label}
Assert-RejectedRetention {Assert-P94Snapshots $list $originalIds $heldId 'different'}
$kept.State='Running'
Assert-RejectedRetention {Assert-P94Snapshots $list $originalIds $heldId $label}
$kept.State='Off'
$keptDrive=[pscustomobject]@{Path=$Working;ControllerType='SCSI';ControllerNumber=0;ControllerLocation=0}
$sourceDrive=[pscustomobject]@{Path=$ParentVhdx;ControllerType='SCSI';ControllerNumber=0;ControllerLocation=0}
$activeDrive=[pscustomobject]@{Path='new.avhdx';ControllerType='SCSI';ControllerNumber=0;ControllerLocation=0}
$keptImage=[pscustomobject]@{ParentPath=$ParentVhdx;VhdType='Differencing';VhdFormat='VHDX';Size=100GB;Attached=$false}
$activeImage=[pscustomobject]@{ParentPath=$Working;VhdType='Differencing';VhdFormat='VHDX';Size=100GB;Attached=$false}
$chain=@($keptDrive,$sourceDrive,$activeDrive,$keptImage,$activeImage)
Assert-P94StoredChain @chain $workingHash $false
Assert-RejectedRetention {Assert-P94StoredChain @chain $workingHash $true}
$activeImage.ParentPath=$ParentVhdx
Assert-P94StoredChain @chain $workingHash $true
Assert-RejectedRetention {Assert-P94StoredChain @chain $workingHash $false}
Assert-RejectedRetention {Assert-P94StoredChain @chain ('A'*64) $true}
$keptImage.Attached=$true
Assert-RejectedRetention {Assert-P94StoredChain @chain $workingHash $true}
$keptImage.Attached=$false
$activeDrive.Path=$Working
Assert-RejectedRetention {Assert-P94StoredChain @chain $workingHash $true}
$activeDrive.Path='fresh.avhdx'
$keptDrive.Path='wrong.avhdx'
Assert-RejectedRetention {Assert-P94StoredChain @chain $workingHash $true}
"PASS retained checkpoint set and pre/post chains, 11 expected refusals"
$candidate=@([pscustomobject]@{Action='Scannow';State='Verified'})
$start=[pscustomobject]@{Schema='KernAid.Integrity.RetentionIntent.v1';VMId=$vmid;CheckpointId=$CheckpointId
    Purpose='RollbackTrial';ExternalBackup=$false;ParentVhdx=$ParentVhdx;ParentSha256=$ParentSha256
    RetainedName=$label;WorkingVhdx=$Working;WorkingSHA256=$workingHash;BootSha256=$bootHashes;Outcomes=$candidate}
Assert-P94Intent $start $candidate $heldId $heldId $CheckpointId 4MB
Assert-RejectedRetention {Assert-P94Intent $start $candidate $heldId $heldId $CheckpointId 6MB}
Assert-RejectedRetention {Assert-P94Intent $start $candidate $heldId $CheckpointId $CheckpointId 4MB}
Assert-RejectedRetention {Assert-P94Intent $start $candidate $heldId $heldId $heldId 4MB}
Assert-RejectedRetention {Assert-P94Intent $start @() $heldId $heldId $CheckpointId 4MB}
$start.WorkingSHA256='changed'
Assert-RejectedRetention {Assert-P94Intent $start $candidate $heldId $heldId $CheckpointId 4MB}
"PASS retained intent and five invalid resumes"
